use std::fs;
#[cfg(unix)]
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(all(unix, test, not(target_os = "linux")))]
#[allow(dead_code)]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(windows, test))]
mod windows;

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(windows)]
use windows as platform;

#[cfg(windows)]
pub use platform::configure_dns;

#[cfg(target_os = "macos")]
pub fn configure_dns(params: &ServiceInstallParams) -> Result<()> {
    let domain = hypha_config::normalize_dns_domain(&params.dns_domain)?;
    reconcile_resolvers(
        Path::new("/etc/resolver"),
        params.dns_listen.map(|address| (domain.as_str(), address)),
    )
}

#[cfg(target_os = "macos")]
fn reconcile_resolvers(dir: &std::path::Path, target: Option<(&str, SocketAddr)>) -> Result<()> {
    if let Some((domain, address)) = target {
        let contents = format!(
            "{RESOLVER_MARKER}\nnameserver {}\nport {}\n",
            address.ip(),
            address.port()
        );
        write_resolver(dir, domain, contents.as_bytes())?;
    }
    for (domain, _) in managed_resolvers(dir)? {
        if Some(domain.as_str()) != target.map(|(domain, _)| domain) {
            fs::remove_file(dir.join(domain))?;
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
const RESOLVER_MARKER: &str = "# Managed by Hypha Mesh VPN";

#[cfg(target_os = "macos")]
fn is_managed_resolver(contents: &[u8]) -> bool {
    contents.split(|byte| *byte == b'\n').next() == Some(RESOLVER_MARKER.as_bytes())
}

#[cfg(target_os = "macos")]
fn managed_resolvers(dir: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(error) => return Err(error.into()),
    };
    let mut managed = vec![];
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            let bytes = fs::read(entry.path())?;
            if is_managed_resolver(&bytes) {
                managed.push((
                    entry
                        .file_name()
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("invalid managed resolver name"))?,
                    bytes,
                ));
            }
        }
    }
    managed.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(managed)
}

#[cfg(target_os = "macos")]
fn write_resolver(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    ensure!(
        Path::new(name)
            .file_name()
            .is_some_and(|value| value == name),
        "invalid resolver file name"
    );
    fs::create_dir_all(dir)?;
    let destination = dir.join(name);
    match fs::symlink_metadata(&destination) {
        Ok(metadata) => {
            ensure!(
                metadata.is_file() && is_managed_resolver(&fs::read(&destination)?),
                "user resolver already exists at {}",
                destination.display()
            );
            return write_definition(&destination, bytes, 0o644);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    let mut temporary = tempfile::NamedTempFile::new_in(dir)?;
    temporary.write_all(bytes)?;
    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    temporary.as_file().sync_all()?;
    temporary.persist_noclobber(&destination).with_context(|| {
        format!(
            "could not create managed resolver at {}",
            destination.display()
        )
    })?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn restore_resolvers(dir: &Path, snapshot: &[(String, Vec<u8>)]) -> Result<()> {
    for (name, contents) in snapshot {
        write_resolver(dir, name, contents)?;
    }
    for (name, _) in managed_resolvers(dir)? {
        if !snapshot.iter().any(|(old, _)| *old == name) {
            fs::remove_file(dir.join(name))?;
        }
    }
    Ok(())
}

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct DnsSnapshot {
    #[cfg(target_os = "macos")]
    resolvers: Vec<(String, Vec<u8>)>,
    #[cfg(windows)]
    rules: Vec<windows::NrptRule>,
    #[cfg(target_os = "linux")]
    #[serde(default)]
    resolved: Option<Vec<u8>>,
}

impl DnsSnapshot {
    pub(crate) fn capture() -> Result<Self> {
        Ok(Self {
            #[cfg(target_os = "macos")]
            resolvers: managed_resolvers(Path::new("/etc/resolver"))?,
            #[cfg(windows)]
            rules: windows::nrpt_rules()?,
            #[cfg(target_os = "linux")]
            resolved: linux::resolved_snapshot()?,
        })
    }

    pub(crate) fn restore(&self) -> Result<()> {
        #[cfg(target_os = "macos")]
        return restore_resolvers(Path::new("/etc/resolver"), &self.resolvers);
        #[cfg(windows)]
        return windows::restore_nrpt_rules(&self.rules);
        #[cfg(target_os = "linux")]
        return linux::restore_resolved(self.resolved.as_deref());
    }
}

pub(crate) fn activate_dns(params: &ServiceInstallParams, ready: bool) -> Result<()> {
    finish_dns(ready, || configure_dns(params), clear_dns)
}

fn finish_dns(
    ready: bool,
    configure: impl FnOnce() -> Result<()>,
    clear: impl FnOnce() -> Result<()>,
) -> Result<()> {
    if ready {
        match configure() {
            Ok(()) => return Ok(()),
            Err(error) => eprintln!("Tunnel ready. MagicDNS resolver setup failed: {error:#}"),
        }
    }
    clear().context("could not remove the previous Hypha MagicDNS resolver")
}

#[cfg(target_os = "linux")]
pub use linux::configure_dns;

pub struct ServiceInstallParams {
    pub hyphad_bin: PathBuf,
    pub config_path: PathBuf,
    pub socket_path: PathBuf,
    pub api_listen: Option<SocketAddr>,
    pub dns_listen: Option<SocketAddr>,
    pub dns_domain: String,
}

/// Resolves the `hyphad` executable path (sibling of current `hyphactl` binary by default).
pub fn resolve_hyphad_path(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    let exe = std::env::current_exe().context("cannot determine current executable path")?;
    let bin_name = hypha_updater::daemon_bin_name();
    if let Some(dir) = exe.parent() {
        let sibling = dir.join(bin_name);
        if sibling.exists() {
            return Ok(sibling);
        }
    }
    Ok(PathBuf::from(bin_name))
}

fn build_daemon_args(p: &ServiceInstallParams) -> Vec<String> {
    let mut args = vec![
        "--config".into(),
        p.config_path.display().to_string(),
        "--socket".into(),
        p.socket_path.display().to_string(),
    ];
    if let Some(api) = p.api_listen {
        args.push("--api-listen".into());
        args.push(api.to_string());
    }
    if let Some(dns) = p.dns_listen {
        args.push("--dns-listen".into());
        args.push(dns.to_string());
    }
    args
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Definition {
    raw: Vec<u8>,
    command: Vec<String>,
    #[serde(default)]
    security: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Registration {
    definition: Option<Definition>,
    loaded: bool,
    enabled: bool,
    #[serde(default)]
    reload_pending: bool,
    // An instance ID also detects a dependency or manager restart between observations.
    instances: Vec<String>,
    #[serde(default)]
    unique_instances: bool,
}

impl Registration {
    fn matches_restored(&self, before: &Self) -> bool {
        self.definition == before.definition
            && self.loaded == before.loaded
            && self.enabled == before.enabled
            && !self.reload_pending
            && self.instances.is_empty() == before.instances.is_empty()
    }

    fn kept_instances(&self, before: &Self) -> bool {
        self.unique_instances && before.unique_instances && self.instances == before.instances
    }

    fn ensure_owner(&self, path: &Path) -> Result<()> {
        ensure!(
            !self.reload_pending,
            "the system service definition requires a manager reload"
        );
        if let Some(definition) = &self.definition {
            let owner = argument(&definition.command, "--config")
                .map(Path::new)
                .context("registered Hypha service has no explicit configuration path")?;
            ensure!(
                owner.is_absolute() && same_path(owner, path),
                "registered Hypha service belongs to a different configuration: {}",
                owner.display()
            );
        }
        Ok(())
    }
}

fn same_path(left: &Path, right: &Path) -> bool {
    left == right
        || matches!((left.canonicalize(), right.canonicalize()), (Ok(a), Ok(b)) if a == b)
        || matches!((left.parent(), right.parent()), (Some(a), Some(b)) if left.file_name() == right.file_name()
            && matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b))
}

fn argument<'a>(command: &'a [String], flag: &str) -> Option<&'a str> {
    let mut values = command
        .iter()
        .skip(1)
        .enumerate()
        .take_while(|(_, value)| *value != "--")
        .filter_map(|(i, value)| {
            if value == flag {
                command.get(i + 2).map(String::as_str)
            } else {
                value.strip_prefix(flag)?.strip_prefix('=')
            }
        });
    let first = values.next()?;
    values.next().is_none().then_some(first)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Candidate {
    marker: String,
    command: Vec<String>,
    raw: Vec<u8>,
}

impl Candidate {
    fn matches(&self, definition: &Definition) -> bool {
        definition.command == self.command
            && String::from_utf8_lossy(&definition.raw).contains(&self.marker)
            && (self.raw.is_empty() || definition.raw == self.raw)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ServiceChange {
    before: Registration,
    candidate: Candidate,
}

impl ServiceChange {
    pub(crate) fn previous_socket(&self) -> Option<PathBuf> {
        Some(argument(&self.before.definition.as_ref()?.command, "--socket")?.into())
    }

    pub(crate) fn was_running(&self) -> bool {
        !self.before.instances.is_empty()
    }

    #[cfg(all(test, unix))]
    pub(crate) fn before(&self) -> &Registration {
        &self.before
    }
}

pub(crate) trait ServiceManager {
    fn observe(&self) -> Result<Registration>;
    fn replace(&self, before: &Registration, candidate: &Candidate) -> Result<()>;
    fn restore(&self, current: &Registration, before: &Registration) -> Result<()>;
}

pub(crate) fn manager() -> impl ServiceManager {
    platform::manager()
}

#[derive(Debug, Clone)]
pub(crate) struct ActiveServiceInfo {
    pub config_path: Option<PathBuf>,
}

/// Inspects whether a Hypha system service is currently registered and extracts its CLI arguments.
pub(crate) fn active_service_info() -> Result<Option<ActiveServiceInfo>> {
    let reg = manager()
        .observe()
        .context("failed to inspect the Hypha system service")?;
    let Some(def) = reg.definition.as_ref() else {
        return Ok(None);
    };
    let config_path = argument(&def.command, "--config").map(PathBuf::from);
    Ok(Some(ActiveServiceInfo { config_path }))
}

pub(crate) fn update_state_dir() -> Result<PathBuf> {
    platform::state_dir()
}

/// Update adapters only operate on the existing registration.
pub(crate) fn stop_for_update() -> Result<()> {
    #[cfg(windows)]
    return platform::stop_task_for_update();
    #[cfg(target_os = "linux")]
    return platform::update_lifecycle("stop");
    #[cfg(target_os = "macos")]
    return platform::lifecycle("stop");
}

pub(crate) fn start_after_update() -> Result<()> {
    #[cfg(target_os = "linux")]
    return platform::update_lifecycle("start");
    #[cfg(not(target_os = "linux"))]
    return platform::lifecycle("start");
}

pub(crate) struct UpdateRegistration {
    pub daemon: PathBuf,
    pub config: Option<PathBuf>,
    pub socket: Option<PathBuf>,
    pub running: bool,
}

pub(crate) fn update_registration() -> Result<Option<UpdateRegistration>> {
    #[cfg(target_os = "linux")]
    return platform::update_registration();
    #[cfg(not(target_os = "linux"))]
    {
        let registration = manager().observe()?;
        let Some(definition) = registration.definition else {
            return Ok(None);
        };
        ensure!(
            !registration.reload_pending,
            "the service manager has unapplied registration changes"
        );
        let daemon = definition
            .command
            .first()
            .context("registered service has no executable")?;
        let config = argument(&definition.command, "--config").map(PathBuf::from);
        let socket = argument(&definition.command, "--socket").map(PathBuf::from);
        Ok(Some(UpdateRegistration {
            daemon: daemon.into(),
            config,
            socket,
            running: !registration.instances.is_empty(),
        }))
    }
}

pub(crate) fn apply(manager: &impl ServiceManager, change: &ServiceChange) -> Result<()> {
    ensure!(
        manager.observe()? == change.before,
        "system service changed before replacement"
    );
    manager.replace(&change.before, &change.candidate)?;
    let actual = manager.observe()?;
    ensure!(
        actual.loaded
            && actual.enabled
            && !actual.reload_pending
            && actual
                .definition
                .as_ref()
                .is_some_and(|definition| change.candidate.matches(definition)),
        "system service did not register the expected definition"
    );
    Ok(())
}

/// The caller must have restored the original config before observing any
/// instances here. Even the old definition can have loaded the candidate file.
pub(crate) fn restore(
    manager: &impl ServiceManager,
    change: &ServiceChange,
    candidate_may_have_been_published: bool,
    verify_config: impl FnOnce() -> Result<()>,
    identity_mismatch: impl Fn() -> bool,
) -> Result<Registration> {
    let current = recovery_state(manager, change)?;
    let instance_may_have_loaded_candidate = change.was_running()
        && ((candidate_may_have_been_published && !current.kept_instances(&change.before))
            || identity_mismatch());
    if current.matches_restored(&change.before) && !instance_may_have_loaded_candidate {
        return Ok(current);
    }

    verify_config()?;
    manager.restore(&current, &change.before)?;
    let restored = recovery_state(manager, change)?;
    ensure!(
        restored.matches_restored(&change.before),
        "system service recovery could not verify the original definition and running state"
    );
    ensure!(
        restored
            .instances
            .iter()
            .all(|instance| !current.instances.contains(instance)),
        "system service recovery could not verify that the previous instances stopped"
    );
    ensure!(
        !change.was_running() || !identity_mismatch(),
        "the restarted service IPC does not report the original configuration identity"
    );
    Ok(restored)
}

pub(crate) fn verify_restored_instance(
    manager: &impl ServiceManager,
    change: &ServiceChange,
    expected: &Registration,
) -> Result<()> {
    ensure!(
        recovery_state(manager, change)? == *expected,
        "system service changed while verifying the restored instance; retry recovery"
    );
    Ok(())
}

fn recovery_state(manager: &impl ServiceManager, change: &ServiceChange) -> Result<Registration> {
    let current = manager
        .observe()
        .context("system service replacement outcome is uncertain")?;
    ensure!(
        current.definition == change.before.definition
            || current
                .definition
                .as_ref()
                .is_some_and(|definition| change.candidate.matches(definition)),
        "registered service does not match the original or this activation; recovery is pending"
    );
    Ok(current)
}

#[cfg(unix)]
fn permission_error(as_admin: bool, operation: &str) -> Result<()> {
    ensure!(
        as_admin,
        "administrator privileges are required. Please run with sudo: sudo hyphactl {operation}"
    );
    Ok(())
}

pub fn require_admin(operation: &str) -> Result<()> {
    #[cfg(unix)]
    return permission_error(unsafe { libc::geteuid() } == 0, operation);
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::IsUserAnAdmin;
        ensure!(
            unsafe { IsUserAnAdmin() } != 0,
            "Run as Administrator: hyphactl {operation}"
        );
        Ok(())
    }
}

#[cfg(unix)]
fn sudo_user_config(user: &str) -> Option<PathBuf> {
    let user = std::ffi::CString::new(user).ok()?;
    let mut pw = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buffer = [0u8; 16384];
    let mut result = std::ptr::null_mut();
    // getpwnam_r returns pointers into the caller's scratch buffer.
    let code = unsafe {
        libc::getpwnam_r(
            user.as_ptr(),
            pw.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if code != 0 || result.is_null() {
        return None;
    }
    let home = unsafe { std::ffi::CStr::from_ptr((*result).pw_dir) }
        .to_str()
        .ok()?;
    let relative = if cfg!(target_os = "macos") {
        "Library/Application Support/hypha/node.toml"
    } else {
        ".config/hypha/node.toml"
    };
    Some(Path::new(home).join(relative))
}

#[cfg(unix)]
fn missing_root_config(config: PathBuf, user_config: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = user_config.filter(|path| path.is_file()) {
        anyhow::bail!("the root config {} does not exist. Use the original user's identity: sudo hyphactl --config {} service install", config.display(), crate::output::shell_quote(&path));
    }
    Ok(config)
}

pub fn installation_config(config: PathBuf, explicit: bool) -> Result<PathBuf> {
    #[cfg(unix)]
    if !explicit && !config.is_file() && unsafe { libc::geteuid() } == 0 {
        return missing_root_config(
            config,
            std::env::var("SUDO_USER")
                .ok()
                .and_then(|user| sudo_user_config(&user)),
        );
    }
    #[cfg(not(unix))]
    let _ = explicit;
    Ok(config)
}

pub fn registered_config(fallback: PathBuf, explicit: bool) -> Result<PathBuf> {
    if explicit {
        return Ok(fallback);
    }
    Ok(active_service_info()?
        .and_then(|info| info.config_path)
        .unwrap_or(fallback))
}

#[derive(Serialize)]
pub struct ServiceStatus {
    pub registered: bool,
    pub enabled: bool,
    pub running: bool,
    pub state: String,
    pub pid: Option<u32>,
    pub config_path: Option<PathBuf>,
    pub socket_path: Option<PathBuf>,
    pub binary_path: Option<PathBuf>,
    pub log_path: Option<PathBuf>,
    pub dns_addr: Option<SocketAddr>,
    pub dns_domain: Option<String>,
    pub recovery_pending: Option<bool>,
    pub ipc_healthy: bool,
    pub ipc_error: Option<String>,
}

pub async fn inspect_service() -> Result<ServiceStatus> {
    #[cfg(target_os = "linux")]
    let (registration, transition) = linux::manager().observe_status()?;
    #[cfg(not(target_os = "linux"))]
    let (registration, transition) = (manager().observe()?, None::<String>);
    let command = registration
        .definition
        .as_ref()
        .map(|definition| definition.command.as_slice())
        .unwrap_or_default();
    let config_path = argument(command, "--config").map(PathBuf::from);
    let socket_path = argument(command, "--socket").map(PathBuf::from);
    let dns_addr = argument(command, "--dns-listen")
        .map(str::parse)
        .transpose()?;
    let journal_path = platform::state_dir()?.join("activation.json");
    let local_pending = config_path
        .as_ref()
        .is_some_and(|path| hypha_config::ActivationPaths(path).journal().is_file());
    let recovery_pending = if local_pending {
        Some(true)
    } else {
        journal_path.try_exists().ok()
    };
    let running = !registration.instances.is_empty();
    let mut report = ServiceStatus {
        state: transition.unwrap_or_else(|| {
            if running {
                "running"
            } else if registration.definition.is_some() {
                "stopped"
            } else {
                "not installed"
            }
            .into()
        }),
        registered: registration.definition.is_some(),
        enabled: registration.enabled && registration.definition.is_some(),
        running,
        pid: registration
            .instances
            .first()
            .and_then(|id| id.split(':').next()?.parse().ok()),
        binary_path: command.first().map(PathBuf::from),
        log_path: argument(command, "--log-file")
            .map(PathBuf::from)
            .or_else(default_log_path),
        dns_addr,
        dns_domain: config_path
            .as_ref()
            .and_then(|path| hypha_config::NodeConfig::load(path).ok())
            .map(|node| node.dns_domain),
        config_path,
        socket_path,
        recovery_pending,
        ipc_healthy: false,
        ipc_error: None,
    };
    if let Some(socket) = &report.socket_path {
        match tokio::time::timeout(
            std::time::Duration::from_secs(2),
            hypha_client::send_control_request(socket, &hypha_protocol::ControlRequest::Status),
        )
        .await
        {
            Ok(Ok(hypha_protocol::ControlResponse::Status { .. })) => report.ipc_healthy = true,
            Ok(Ok(other)) => report.ipc_error = Some(format!("unexpected IPC response: {other:?}")),
            Ok(Err(error)) => report.ipc_error = Some(format!("{error:#}")),
            Err(_) => report.ipc_error = Some("IPC readiness probe timed out".into()),
        }
    }
    Ok(report)
}

fn default_log_path() -> Option<PathBuf> {
    if cfg!(target_os = "macos")
        || (cfg!(target_os = "linux") && Path::new("/etc/unraid-version").is_file())
    {
        return Some("/var/log/hypha.log".into());
    }
    None
}

pub async fn service_status(json: bool) -> Result<()> {
    let report = inspect_service().await?;
    if json {
        return crate::output::print_json(&report);
    }
    println!(
        "Hypha service: {} (enabled: {})",
        report.state, report.enabled
    );
    if let Some(pid) = report.pid {
        println!("  PID: {pid}");
    }
    for (name, field) in [
        ("Config", &report.config_path),
        ("IPC", &report.socket_path),
        ("Executable", &report.binary_path),
        ("Log", &report.log_path),
    ] {
        if let Some(path) = field {
            println!("  {name}: {}", path.display());
        }
    }
    #[cfg(target_os = "linux")]
    if report.log_path.is_none() {
        println!("  Log: journalctl -u hypha.service");
    }
    println!(
        "  IPC health: {}",
        if report.ipc_healthy {
            "ready"
        } else {
            "unavailable"
        }
    );
    if let Some(error) = report.ipc_error {
        println!("  {error}");
    }
    if let Some(address) = report.dns_addr {
        println!(
            "  MagicDNS: *.{} via {address}",
            report.dns_domain.as_deref().unwrap_or("hypha")
        );
    }
    println!(
        "  Activation recovery: {}",
        match report.recovery_pending {
            Some(true) => "pending",
            Some(false) => "clear",
            None => "requires administrator access to inspect",
        }
    );
    Ok(())
}

pub(crate) struct SystemService {
    root: PathBuf,
    _lock: fs::File,
}

impl SystemService {
    pub(crate) fn lock() -> Result<Self> {
        let root = platform::state_dir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, MetadataExt};
            match fs::DirBuilder::new().mode(0o700).create(&root) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                Err(error) => {
                    return Err(error).context("cannot create system Hypha service state directory")
                }
            }
            let metadata = fs::symlink_metadata(&root)?;
            ensure!(
                metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o077 == 0,
                "unsafe system Hypha service state directory"
            );
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            fs::create_dir_all(&root)?;
            let metadata = fs::symlink_metadata(&root)?;
            ensure!(
                metadata.is_dir() && metadata.file_attributes() & 0x400 == 0,
                "unsafe system Hypha service state directory"
            );
        }
        #[cfg(windows)]
        hypha_updater::journal::restrict_private_dir(&root)?;
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("lock"))?;
        lock.try_lock()
            .context("another system service operation is in progress")?;
        Ok(Self { root, _lock: lock })
    }

    pub(crate) fn state_dir(&self) -> &Path {
        &self.root
    }

    pub(crate) fn journal(&self) -> PathBuf {
        self.root.join("activation.json")
    }

    pub(crate) fn ensure_idle(&self) -> Result<()> {
        ensure!(
            !self.journal().try_exists()?,
            "a desktop service activation still needs recovery. Run hyphactl --config <node.toml> service install --recover as administrator"
        );
        Ok(())
    }

    pub(crate) fn check_owner(&self, path: &Path) -> Result<()> {
        platform::manager().observe()?.ensure_owner(path)
    }

    pub(crate) fn prepare(&self, params: &ServiceInstallParams) -> Result<ServiceChange> {
        let before = platform::manager().observe()?;
        before.ensure_owner(&params.config_path)?;
        let marker = format!("Hypha activation {:032x}", rand::random::<u128>());
        let candidate = platform::candidate(&self.root, params, marker)?;
        Ok(ServiceChange { before, candidate })
    }

    pub(crate) fn apply(&self, change: &ServiceChange) -> Result<()> {
        apply(&platform::manager(), change)
    }

    pub(crate) fn restore(&self, change: &ServiceChange, config_changed: bool) -> Result<()> {
        let manager = manager();
        let restored = restore(&manager, change, config_changed, || Ok(()), || false)?;
        verify_restored_instance(&manager, change, &restored)
    }

    pub(crate) fn check_recovery(&self, change: &ServiceChange) -> Result<()> {
        recovery_state(&platform::manager(), change).map(|_| ())
    }

    pub(crate) fn lifecycle(&self, operation: &str, if_installed: bool) -> Result<()> {
        self.ensure_idle()?;
        if if_installed && manager().observe()?.definition.is_none() {
            return Ok(());
        }
        platform::lifecycle(operation)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn prune_daemons(&self, change: &ServiceChange) -> Result<()> {
        self.ensure_idle()?;
        let mut keep: Vec<_> = change.candidate.command.first().into_iter().collect();
        if let Some(previous) = change
            .before
            .definition
            .as_ref()
            .and_then(|definition| definition.command.first())
        {
            keep.push(previous);
        }
        macos::remove_stale_daemons(&self.root, &keep)
    }

    pub(crate) fn uninstall(&self, path: &Path, force: bool) -> Result<bool> {
        self.ensure_idle()?;
        let manager = platform::manager();
        let current = manager.observe()?;
        current.ensure_owner(path)?;
        if current.definition.is_some() {
            ensure!(path.is_file() || force, "configuration {} is missing. Use service uninstall --force after verifying this is the intended service", path.display());
            let dns = DnsSnapshot::capture()?;
            let removal = (|| -> Result<()> {
                manager.restore(
                    &current,
                    &Registration {
                        definition: None,
                        loaded: false,
                        enabled: !cfg!(target_os = "linux") && !cfg!(windows),
                        reload_pending: false,
                        instances: vec![],
                        unique_instances: false,
                    },
                )?;
                let remaining = manager.observe()?;
                ensure!(
                    remaining.definition.is_none()
                        && !remaining.loaded
                        && remaining.instances.is_empty(),
                    "system service removal could not be verified"
                );
                clear_dns()?;
                Ok(())
            })();
            if let Err(error) = removal {
                let recovery = (|| -> Result<()> {
                    let actual = manager.observe()?;
                    ensure!(
                        actual.definition.is_none() || actual.definition == current.definition,
                        "service registration changed during uninstall"
                    );
                    if actual != current {
                        manager.restore(&actual, &current)?;
                    }
                    dns.restore()
                })();
                return Err(match recovery {
                    Ok(()) => error,
                    Err(restore) => {
                        error.context(format!("service uninstall recovery failed: {restore:#}"))
                    }
                });
            }
            return Ok(true);
        }
        Ok(false)
    }
}

fn run_command(command: &mut Command) -> Result<Output> {
    command
        .output()
        .with_context(|| format!("could not run {:?}", command.get_program()))
}

fn require_success(command: &mut Command) -> Result<Output> {
    let output = run_command(command)?;
    ensure!(
        output.status.success(),
        "{:?} failed ({}): {}",
        command.get_program(),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output)
}

#[cfg(unix)]
fn read_definition(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                metadata.is_file(),
                "unexpected service definition at {}",
                path.display()
            );
            Ok(Some(fs::read(path)?))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
fn write_definition(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let parent = path.parent().context("missing service directory")?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

pub(crate) fn clear_dns() -> Result<()> {
    #[cfg(target_os = "macos")]
    return reconcile_resolvers(Path::new("/etc/resolver"), None);
    #[cfg(windows)]
    return windows::clear_dns();
    #[cfg(target_os = "linux")]
    return linux::clear_resolved();
}

#[cfg(test)]
pub(crate) fn test_service_change(
    path: &Path,
    socket: &Path,
    instance: Option<&str>,
) -> ServiceChange {
    ServiceChange {
        before: Registration {
            definition: instance.map(|_| Definition {
                raw: b"original definition".to_vec(),
                command: vec![
                    "hyphad".into(),
                    "--config".into(),
                    path.display().to_string(),
                    "--socket".into(),
                    socket.display().to_string(),
                ],
                security: "original security".into(),
            }),
            loaded: instance.is_some(),
            enabled: instance.is_some(),
            reload_pending: false,
            instances: instance.into_iter().map(str::to_owned).collect(),
            unique_instances: true,
        },
        candidate: Candidate {
            marker: "test activation".into(),
            command: vec![],
            raw: vec![],
        },
    }
}

#[cfg(all(test, unix))]
impl Registration {
    pub(crate) fn set_test_instance(&mut self, instance: &str) {
        self.instances = vec![instance.into()];
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn degraded_dns_commit_clears_old_suffix_and_preserves_user_resolver() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let address = "127.0.0.1:15353".parse().unwrap();
        reconcile_resolvers(dir, Some(("old.test", address))).unwrap();
        let original = managed_resolvers(dir).unwrap();
        let user = dir.join("user.test");
        fs::write(&user, "nameserver 192.0.2.1\n").unwrap();
        std::os::unix::fs::symlink(dir.join("old.test"), dir.join("alias.test")).unwrap();

        finish_dns(
            false,
            || unreachable!("DNS failed to bind"),
            || reconcile_resolvers(dir, None),
        )
        .unwrap();
        assert!(!dir.join("old.test").exists());
        restore_resolvers(dir, &original).unwrap();
        assert_eq!(managed_resolvers(dir).unwrap(), original);

        finish_dns(
            true,
            || reconcile_resolvers(dir, Some(("user.test", address))),
            || reconcile_resolvers(dir, None),
        )
        .unwrap();
        assert!(!dir.join("old.test").exists());
        assert_eq!(fs::read_to_string(&user).unwrap(), "nameserver 192.0.2.1\n");
        assert!(dir.join("alias.test").is_symlink());

        reconcile_resolvers(dir, Some(("new.test", address))).unwrap();
        restore_resolvers(dir, &original).unwrap();
        assert!(!dir.join("new.test").exists());
        assert_eq!(managed_resolvers(dir).unwrap(), original);
    }
}

#[cfg(all(test, unix))]
mod permission_tests {
    use super::*;

    #[test]
    fn permission_hint_and_sudo_config_are_explicit() {
        assert!(permission_error(true, "service start").is_ok());
        assert!(permission_error(false, "service start")
            .unwrap_err()
            .to_string()
            .contains("sudo hyphactl service start"));
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("root.toml");
        let user = directory.path().join("original user's node.toml");
        assert_eq!(
            missing_root_config(root.clone(), Some(user.clone())).unwrap(),
            root
        );
        fs::write(&user, "identity").unwrap();
        let error = missing_root_config(root, Some(user.clone()))
            .unwrap_err()
            .to_string();
        assert!(error.contains(&crate::output::shell_quote(&user)));
        assert!(sudo_user_config("invalid\0user").is_none());
    }
}

#[cfg(windows)]
pub(crate) fn elevated_update_command(
    exe: &Path,
    args: &[std::ffi::OsString],
    json: bool,
) -> Result<Command> {
    windows::elevated_update_command(exe, args, json)
}

#[cfg(windows)]
pub(crate) fn desktop_running() -> bool {
    windows::desktop_running()
}

#[cfg(windows)]
pub(crate) fn update_display_version(version: &str) -> Result<()> {
    windows::update_display_version(version)
}
