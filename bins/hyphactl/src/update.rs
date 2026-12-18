#[cfg(unix)]
use std::process::Command;
#[cfg(unix)]
mod unprivileged;
use std::{
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{bail, ensure, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use hypha_protocol::{ControlRequest, ControlResponse};
use hypha_updater::{
    commit::{CommitOptions, InstallPlatform},
    health::DaemonHealth,
    manifest::{Channel, Eligibility},
    stage::{cache_dir, CheckOptions, CheckResult, Preferences},
    strategy::{InstallLayout, UpdateStrategy},
};

use crate::service::{self, SystemService};

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum UpdateChannel {
    Stable,
    Beta,
}
impl From<UpdateChannel> for Channel {
    fn from(value: UpdateChannel) -> Self {
        match value {
            UpdateChannel::Stable => Self::Stable,
            UpdateChannel::Beta => Self::Beta,
        }
    }
}

#[derive(Args)]
pub(crate) struct Source {
    #[arg(long, value_enum)]
    channel: Option<UpdateChannel>,
    /// Append a mirror base URL to the signed mirrors
    #[arg(long)]
    mirror: Vec<String>,
}

#[derive(Subcommand)]
pub(crate) enum UpdateCommands {
    /// Check a signed v2 manifest and report the platform update strategy
    Check {
        #[command(flatten)]
        source: Source,
    },
    /// Download and verify a release before installation
    Download {
        #[command(flatten)]
        source: Source,
    },
    /// Download as the current user, then run the offline installation with elevation
    Apply {
        #[command(flatten)]
        source: Source,
        #[arg(short = 'y', long)]
        yes: bool,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        no_restart: bool,
    },
    /// Reverify the raw cache and install offline with administrator privileges
    InstallStaged {
        #[arg(long)]
        staged_dir: PathBuf,
        #[arg(long, value_enum)]
        channel: Option<UpdateChannel>,
        #[arg(long)]
        no_restart: bool,
        #[arg(long)]
        force: bool,
        #[arg(long, hide = true)]
        expected_seq: Option<u64>,
    },
    /// Show or change the preferred update channel
    Channel {
        #[arg(value_enum)]
        channel: Option<UpdateChannel>,
    },
    /// Verify a manifest and optionally its archive without networking
    Verify {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        sig: PathBuf,
        #[arg(long)]
        archive: Option<PathBuf>,
    },
    /// Recover an interrupted update offline
    Recover,
    #[cfg(unix)]
    #[command(hide = true)]
    Prepare {
        #[arg(long)]
        work_dir: PathBuf,
        #[arg(long)]
        download: bool,
    },
    #[cfg(windows)]
    #[command(hide = true)]
    CleanupBackups,
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub(crate) async fn run(
    action: UpdateCommands,
    config: &Path,
    socket: Option<&Path>,
    json: bool,
) -> Result<()> {
    let config = config.to_path_buf();
    let socket = socket.map(Path::to_path_buf);
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        run_blocking(action, &config, socket.as_deref(), json, runtime)
    })
    .await?
}

fn run_blocking(
    action: UpdateCommands,
    config: &Path,
    socket: Option<&Path>,
    json: bool,
    runtime: tokio::runtime::Handle,
) -> Result<()> {
    #[cfg(unix)]
    if let UpdateCommands::Prepare { work_dir, download } = &action {
        return unprivileged::prepare(work_dir, *download, json);
    }
    let explicit_recovery = match &action {
        UpdateCommands::InstallStaged { .. } | UpdateCommands::Recover => true,
        #[cfg(windows)]
        UpdateCommands::CleanupBackups => true,
        _ => false,
    };
    if !explicit_recovery
        && hypha_updater::commit::recovery_pending(&service::update_state_dir()?).unwrap_or(false)
    {
        service::require_admin("update recover")?;
        recover(config, socket, runtime.clone())?;
    }
    match action {
        UpdateCommands::Verify {
            manifest,
            sig,
            archive,
        } => {
            let release = hypha_updater::release::verify_files(&manifest, &sig)?;
            if let Some(archive) = archive {
                let name = archive.file_name().context("archive has no filename")?;
                let asset = release
                    .targets
                    .values()
                    .find(|target| name == std::ffi::OsStr::new(&target.filename))
                    .context("archive is not in the signed manifest")?;
                asset.verify_archive(&archive)?;
            }
            if json {
                crate::output::print_json(&release)
            } else {
                println!("Verified Hypha v{}", release.version);
                Ok(())
            }
        }
        UpdateCommands::Channel { channel } => {
            let cache = cache_dir()?;
            let mut value = Preferences::load(&cache)?;
            if let Some(channel) = channel {
                value.channel = channel.into();
                value.save(&cache)?;
            }
            if json {
                crate::output::print_json(&value)
            } else {
                println!("{:?}", value.channel);
                Ok(())
            }
        }
        #[cfg(windows)]
        UpdateCommands::CleanupBackups => {
            service::require_admin("update recover")?;
            let path = service::update_state_dir()?;
            for _ in 0..60 {
                let pending = (|| {
                    let _system = SystemService::lock()?;
                    hypha_updater::commit::cleanup_deferred(&path)
                })();
                if matches!(pending, Ok(false)) {
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            Ok(())
        }
        UpdateCommands::Recover => recover(config, socket, runtime),
        #[cfg(unix)]
        UpdateCommands::Prepare { .. } => unreachable!(),
        UpdateCommands::InstallStaged {
            staged_dir,
            channel,
            no_restart,
            force,
            expected_seq,
        } => {
            service::require_admin("update install-staged --staged-dir <path>")?;
            ignore_hangup();
            let layout = match strategy()? {
                UpdateStrategy::SelfReplace { layout } => layout,
                other => bail!("{}", strategy_hint(&other).unwrap_or_default()),
            };
            let system = SystemService::lock()?;
            system.ensure_idle()?;
            let platform = NativePlatform::new(config, socket, runtime)?;
            let target_key = hypha_updater::strategy::target_key(
                std::env::consts::OS,
                std::env::consts::ARCH,
                layout.has_desktop(),
            )?;
            let channel = channel.map(Channel::from).unwrap_or_else(|| {
                if staged_dir.join(Channel::Stable.filenames().0).is_file() {
                    Channel::Stable
                } else {
                    Channel::Beta
                }
            });
            let release = hypha_updater::commit_staged(
                &CommitOptions {
                    staged_dir: &staged_dir,
                    state_dir: system.state_dir(),
                    layout: &layout,
                    target_key,
                    current_version: VERSION,
                    channel,
                    force,
                    expected_sequence: expected_seq,
                    no_restart,
                },
                &platform,
            )?;
            #[cfg(windows)]
            if system.state_dir().join("update-cleanup.json").is_file() {
                use std::os::windows::process::CommandExt;
                let _ = std::process::Command::new(layout.cli_path())
                    .args(["update", "cleanup-backups"])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .creation_flags(0x08000000)
                    .spawn();
            }
            if json {
                crate::output::print_json(
                    &serde_json::json!({"status":"installed", "version":release.version, "layout":layout}),
                )
            } else {
                println!("Installed Hypha v{}", release.version);
                Ok(())
            }
        }
        UpdateCommands::Check { source } => {
            let update = PreparedUpdate::check(source, false)?;
            print_check(&update.checked, json)
        }
        UpdateCommands::Download { source } => {
            let update = PreparedUpdate::check(source, false)?;
            if !downloadable(&update.checked, json)? {
                return Ok(());
            }
            let staged = update.download(json)?;
            if json {
                crate::output::print_json(&staged)?;
            } else {
                println!("Staged v{} at {}", staged.version, staged.dir.display());
            }
            #[cfg(unix)]
            if let Some(worker) = update.worker {
                worker.keep();
            }
            Ok(())
        }
        UpdateCommands::Apply {
            source,
            yes,
            force,
            dry_run,
            no_restart,
        } => {
            let strategy = strategy()?;
            if !dry_run {
                if let Some(hint) = strategy_hint(&strategy) {
                    if json {
                        return crate::output::print_json(&strategy);
                    }
                    println!("{hint}");
                    return Ok(());
                }
                #[cfg(unix)]
                ensure!(
                    unprivileged::is_root() || Path::new("/usr/bin/sudo").is_file(),
                    "sudo unavailable; use update download and run install-staged as administrator"
                );
                #[cfg(unix)]
                if !unprivileged::is_root() {
                    eprintln!(
                        "Offline installation will require sudo authorization after download."
                    );
                }
                #[cfg(windows)]
                if !hypha_updater::is_windows_administrator() {
                    eprintln!(
                        "Offline installation will require administrator authorization after download."
                    );
                }
            }
            let update = PreparedUpdate::check(source, force)?;
            let checked = &update.checked;
            if dry_run || !downloadable(checked, json)? {
                return if dry_run {
                    print_check(checked, json)
                } else {
                    Ok(())
                };
            }
            if !yes {
                ensure!(
                    io::stdin().is_terminal(),
                    "use --yes for noninteractive updates"
                );
                eprint!("Install Hypha v{}? [y/N] ", checked.manifest.version);
                io::stderr().flush()?;
                let mut answer = String::new();
                io::stdin().read_line(&mut answer)?;
                if !matches!(answer.trim(), "y" | "Y" | "yes") {
                    bail!("update cancelled");
                }
            }
            let staged = update.download(json)?;
            let UpdateStrategy::SelfReplace { layout } = &checked.strategy else {
                unreachable!()
            };
            ignore_hangup();
            elevate_install(
                layout,
                &staged.dir,
                checked.manifest.channel,
                checked.manifest.release_seq,
                force,
                no_restart,
                json,
                config,
                socket,
            )?;
            #[cfg(windows)]
            if json {
                crate::output::print_json(
                    &serde_json::json!({"status":"installed", "version":staged.version, "layout":layout}),
                )?;
            }
            if let Some(path) = layout.desktop_path() {
                if desktop_running(&path) {
                    eprintln!("Exit and reopen Hypha to load the updated desktop app.");
                }
            }
            Ok(())
        }
    }
}

fn strategy() -> Result<UpdateStrategy> {
    hypha_updater::detect_strategy(&std::env::current_exe()?)
}

fn strategy_hint(strategy: &UpdateStrategy) -> Option<&str> {
    match strategy {
        UpdateStrategy::SelfReplace { .. } => None,
        UpdateStrategy::ExternalManaged { upgrade_hint, .. } => Some(upgrade_hint),
        UpdateStrategy::Blocked { action_hint, .. } => Some(action_hint),
        UpdateStrategy::UnraidPlugin { .. } => {
            Some("Open Unraid Plugins and select Update for Hypha.")
        }
    }
}

struct PreparedUpdate {
    checked: CheckResult,
    #[cfg(unix)]
    worker: Option<unprivileged::Worker>,
}

impl PreparedUpdate {
    fn check(source: Source, force: bool) -> Result<Self> {
        let options = check_options(source, force)?;
        #[cfg(unix)]
        if unprivileged::is_root() {
            let worker = unprivileged::Worker::new(options)?;
            let checked = worker.check()?;
            return Ok(Self {
                checked,
                worker: Some(worker),
            });
        }
        Ok(Self {
            checked: hypha_updater::check(&options)?,
            #[cfg(unix)]
            worker: None,
        })
    }

    fn download(&self, json: bool) -> Result<hypha_updater::stage::Staged> {
        #[cfg(unix)]
        if let Some(worker) = &self.worker {
            return worker.download(&self.checked, json);
        }
        download(&self.checked, &cache_dir()?, json)
    }
}

fn check_options(source: Source, force: bool) -> Result<CheckOptions> {
    let cache = cache_dir()?;
    let channel = source
        .channel
        .map(Channel::from)
        .unwrap_or(Preferences::load(&cache)?.channel);
    let state = service::update_state_dir()?;
    if hypha_updater::commit::recovery_pending(&state).unwrap_or(false) {
        bail!(
            "an interrupted update requires recovery; run hyphactl update recover as administrator"
        );
    }
    let last_sequence = match hypha_updater::journal::last_sequence(&state) {
        Ok(seq) => seq,
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::PermissionDenied) =>
        {
            0
        }
        Err(error) => return Err(error),
    };
    Ok(CheckOptions {
        current_version: VERSION.into(),
        channel,
        last_sequence,
        force,
        strategy: strategy()?,
        mirrors: source.mirror,
        manifest_urls: None,
    })
}

fn downloadable(check: &CheckResult, json: bool) -> Result<bool> {
    if check.eligibility == Eligibility::Available {
        if let Some(hint) = strategy_hint(&check.strategy) {
            bail!("{hint}");
        }
        return Ok(true);
    }
    print_check(check, json)?;
    Ok(false)
}

fn print_check(check: &CheckResult, json: bool) -> Result<()> {
    if json {
        return crate::output::print_json(check);
    }
    println!(
        "Installed {VERSION}, release {} ({:?})",
        check.manifest.version, check.manifest.channel
    );
    println!("Published {}", check.manifest.published_at);
    if let Some(asset) = check.target() {
        println!(
            "{} · {:.1} MB · SHA-256 {}",
            asset.filename,
            asset.size as f64 / 1_000_000.,
            asset.sha256
        );
    }
    if let Some(notes) = &check.manifest.notes {
        println!("{notes}");
    }
    if let Some(url) = &check.manifest.notes_url {
        println!("{url}");
    }
    if let Eligibility::MigrationRequired { notice } = &check.eligibility {
        println!("{notice}");
    }
    if let Some(hint) = strategy_hint(&check.strategy) {
        println!("{hint}");
    }
    Ok(())
}

fn download(check: &CheckResult, cache: &Path, json: bool) -> Result<hypha_updater::stage::Staged> {
    let tty = io::stderr().is_terminal() && !json;
    let mut last = None;
    let result = hypha_updater::stage(check, cache, &mut |p| {
        if tty {
            eprint!(
                "\r{:.1} / {:.1} MB ({:.0}%) · {:.1} MB/s · mirror {}   ",
                p.downloaded as f64 / 1_000_000.,
                p.total as f64 / 1_000_000.,
                100. * p.downloaded as f64 / p.total as f64,
                p.speed_bps as f64 / 1_000_000.,
                p.mirror_index + 1
            );
        } else if last != Some(p.mirror_index) {
            eprintln!("Downloading update from mirror {}", p.mirror_index + 1);
        }
        last = Some(p.mirror_index);
        true
    });
    if tty {
        eprintln!();
    }
    result
}

fn ignore_hangup() {
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }
}

fn elevate_install(
    layout: &InstallLayout,
    staged: &Path,
    channel: Channel,
    expected_seq: u64,
    force: bool,
    no_restart: bool,
    json: bool,
    config: &Path,
    socket: Option<&Path>,
) -> Result<()> {
    let mut args: Vec<std::ffi::OsString> = vec![
        "--config".into(),
        std::path::absolute(config)?.into(),
        "update".into(),
        "install-staged".into(),
        "--staged-dir".into(),
        staged.into(),
        "--expected-seq".into(),
        expected_seq.to_string().into(),
        "--channel".into(),
        match channel {
            Channel::Stable => "stable",
            Channel::Beta => "beta",
        }
        .into(),
    ];
    if let Some(socket) = socket {
        args.extend(["--socket".into(), socket.into()]);
    }
    for (flag, enabled) in [
        ("--force", force),
        ("--no-restart", no_restart),
        ("--json", json),
    ] {
        if enabled {
            args.push(flag.into());
        }
    }
    let exe = layout.cli_path();
    #[cfg(unix)]
    let mut command = {
        let mut command = if unprivileged::is_root() {
            Command::new(exe)
        } else {
            let mut command = Command::new("/usr/bin/sudo");
            command.arg("--").arg(exe);
            command
        };
        command.args(args);
        command
    };
    #[cfg(windows)]
    let mut command = service::elevated_update_command(&exe, &args, json)?;
    ensure!(
        command.status()?.success(),
        "offline update installation failed"
    );
    Ok(())
}

fn desktop_running(path: &Path) -> bool {
    #[cfg(unix)]
    {
        Command::new("/bin/ps")
            .args(["-ax", "-o", "comm="])
            .output()
            .ok()
            .is_some_and(|out| {
                String::from_utf8_lossy(&out.stdout).lines().any(|line| {
                    Path::new(line.trim()) == path
                        || Path::new(line.trim()).file_name() == path.file_name()
                })
            })
    }
    #[cfg(windows)]
    {
        let _ = path;
        service::desktop_running()
    }
}

struct NativePlatform {
    daemon: Option<PathBuf>,
    socket: Option<PathBuf>,
    identity: Option<hypha_protocol::NodeId>,
    runtime: tokio::runtime::Handle,
}

impl NativePlatform {
    fn new(config: &Path, socket: Option<&Path>, runtime: tokio::runtime::Handle) -> Result<Self> {
        let Some(service::UpdateRegistration {
            daemon,
            config: stored_config,
            socket: stored_socket,
            ..
        }) = service::update_registration()?
        else {
            return Ok(Self {
                daemon: None,
                socket: None,
                identity: None,
                runtime,
            });
        };
        ensure!(
            daemon.is_absolute(),
            "registered daemon path must be absolute"
        );
        let config = stored_config.as_deref().unwrap_or(config);
        let cfg = hypha_config::NodeConfig::load(config)?;
        let socket = hypha_config::resolve_socket_path(
            stored_socket.or_else(|| socket.map(Path::to_path_buf)),
            Some(&cfg),
        );
        Ok(Self {
            daemon: Some(daemon),
            socket: Some(socket),
            identity: Some(cfg.cert()?.node_id),
            runtime,
        })
    }
}

impl InstallPlatform for NativePlatform {
    fn running(&self) -> Result<bool> {
        Ok(service::update_registration()?.is_some_and(|registration| registration.running))
    }
    fn stop(&self) -> Result<()> {
        service::stop_for_update()
    }
    fn start(&self) -> Result<()> {
        service::start_after_update()
    }
    fn registered_daemon(&self) -> Option<&Path> {
        self.daemon.as_deref()
    }
    fn probe(&self) -> Result<DaemonHealth> {
        let path = self.socket.as_ref().context("daemon socket is unknown")?;
        let reply = self.runtime.block_on(async {
            tokio::time::timeout(
                Duration::from_millis(250),
                hypha_client::send_control_request(path, &ControlRequest::Status),
            )
            .await?
        })?;
        let ControlResponse::Status {
            daemon_version,
            paused,
            readiness,
            self_id,
            ..
        } = reply
        else {
            bail!("daemon did not return Status");
        };
        ensure!(
            Some(self_id) == self.identity,
            "local IPC returned a different node identity"
        );
        Ok(DaemonHealth {
            version: daemon_version,
            tunnel_ready: readiness.is_some_and(|r| r.tunnel_ready),
            paused,
        })
    }
    fn verify_bundle(&self, bundle: &Path) -> Result<()> {
        #[cfg(target_os = "macos")]
        ensure!(
            Command::new("/usr/bin/codesign")
                .args(["--verify", "--deep", "--strict"])
                .arg(bundle)
                .status()?
                .success(),
            "macOS app code signature verification failed"
        );
        #[cfg(not(target_os = "macos"))]
        let _ = bundle;
        Ok(())
    }
    fn finish(&self, version: &str) -> Result<()> {
        #[cfg(windows)]
        service::update_display_version(version)?;
        #[cfg(not(windows))]
        let _ = version;
        Ok(())
    }
}

fn recover(config: &Path, socket: Option<&Path>, runtime: tokio::runtime::Handle) -> Result<()> {
    service::require_admin("update recover")?;
    ignore_hangup();
    let system = SystemService::lock()?;
    system.ensure_idle()?;
    let platform = NativePlatform::new(config, socket, runtime)?;
    hypha_updater::commit::recover(system.state_dir(), &platform)
}

pub(crate) async fn recover_before_start(config: &Path, socket: Option<&Path>) -> Result<()> {
    if !hypha_updater::commit::recovery_pending(&service::update_state_dir()?)? {
        return Ok(());
    }
    let config = config.to_path_buf();
    let socket = socket.map(Path::to_path_buf);
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || recover(&config, socket.as_deref(), runtime)).await?
}
