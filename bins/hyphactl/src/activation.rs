use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use hypha_client::send_control_request;
use hypha_config::{normalize_dns_domain, resolve_socket_path, ActivationPaths, NodeConfig};
use hypha_protocol::{ControlRequest, ControlResponse};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::service::{
    activate_dns, manager, restore, verify_restored_instance, DnsSnapshot, ServiceChange,
    ServiceInstallParams, ServiceManager, SystemService,
};

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
enum Publication {
    Prepared,
    // Legacy records cannot prove that the candidate was never published.
    #[default]
    CandidateMayBeActive,
}

#[derive(Serialize, Deserialize)]
struct Recovery {
    config_path: PathBuf,
    original_config: Option<[u8; 32]>,
    candidate_config: [u8; 32],
    candidate_identity: (String, [u8; 32]),
    service: ServiceChange,
    #[serde(default)]
    publication: Publication,
    paused: bool,
    dns: DnsSnapshot,
    dns_started: bool,
    committed: bool,
}

pub fn run(
    path: &Path,
    daemon: &Path,
    recover: bool,
    runtime: &tokio::runtime::Handle,
) -> Result<()> {
    let path = path
        .parent()
        .context("missing config directory")?
        .canonicalize()?
        .join(path.file_name().context("missing config name")?);
    let paths = ActivationPaths(&path);
    let lock = lock_file(&paths.operation_lock())?;
    lock.try_lock()
        .context("another service activation is in progress")?;
    validate_paths(&paths)?;
    let system = SystemService::lock()?;
    let journal = system.journal();

    if journal.try_exists()? {
        let record: Recovery = serde_json::from_slice(&fs::read(&journal)?)?;
        ensure!(
            record.config_path == path,
            "another Hypha configuration still needs service recovery: {}",
            record.config_path.display()
        );
        if record.committed {
            return finish(&paths, &journal, true);
        }
        rollback(&manager(), &paths, &journal, &record, runtime)
            .context("activation recovery failed; the backup and pending identity are available")?;
        ensure!(
            recover,
            "restored the previous activation state; retry enabling the saved identity"
        );
        return Ok(());
    }

    if paths.journal().try_exists()? {
        return recover_legacy(&system, &paths, recover);
    }
    ensure!(!recover, "no service activation needs recovery");

    let pending = paths.pending();
    let pending_bytes = fs::read(&pending)?;
    let new = config_from_bytes(&pending_bytes)?;
    new.validate_identity()
        .context("pending identity is invalid; replace or discard it")?;
    let socket = resolve_socket_path(None, Some(&new));
    let params = ServiceInstallParams {
        hyphad_bin: daemon.to_owned(),
        config_path: path.clone(),
        socket_path: socket,
        api_listen: None,
        dns_listen: Some(if cfg!(target_os = "macos") {
            "127.0.0.1:15353".parse().unwrap()
        } else {
            (new.cert()?.virtual_ip, 53).into()
        }),
        dns_domain: normalize_dns_domain(&new.dns_domain)?,
    };
    let service = system.prepare(&params)?;
    let dns = DnsSnapshot::capture()?;
    let original_bytes = read_optional(&path)?;
    ensure!(
        original_bytes.is_some() || !service.was_running(),
        "the system service is running, but its config is missing; cannot safely switch networks"
    );
    let paused = if let Some(bytes) = &original_bytes {
        let old = config_from_bytes(bytes)?;
        let socket = service
            .previous_socket()
            .unwrap_or_else(|| resolve_socket_path(None, Some(&old)));
        service.was_running()
            && matches!(
                runtime.block_on(recovery_status(&path, &old, &socket)),
                Some(ControlResponse::Status { paused: true, .. })
            )
    } else {
        false
    };
    replace(&paths.journal(), b"{\"version\":2}", Some(&pending))?;
    let save_initial = (|| -> Result<Recovery> {
        if let Some(bytes) = &original_bytes {
            replace(&paths.backup(), bytes, Some(&path))?;
        }
        let record = Recovery {
            config_path: path.clone(),
            original_config: original_bytes.as_deref().map(digest),
            candidate_config: digest(&pending_bytes),
            candidate_identity: (new.cert_b64.clone(), new.ca_pub()?),
            service,
            publication: Publication::Prepared,
            paused,
            dns,
            dns_started: false,
            committed: false,
        };
        save_recovery(&journal, &record)?;
        Ok(record)
    })();
    let mut record = match save_initial {
        Ok(record) => record,
        Err(error) => {
            // A versioned local marker without a protected record precedes
            // any active config or service mutation.
            if !journal.try_exists()? {
                remove_if_present(&paths.journal())?;
            }
            return Err(error);
        }
    };

    let result = (|| -> Result<()> {
        // Persist the phase before publishing. An interrupted atomic replace
        // may already have changed the file when it returns an error.
        record.publication = Publication::CandidateMayBeActive;
        save_recovery(&journal, &record)?;
        replace(paths.0, &pending_bytes, Some(&pending))?;
        system.apply(&record.service)?;
        let status = runtime.block_on(wait_for_identity(paths.0, &new, false))?;
        record.dns_started = true;
        save_recovery(&journal, &record)?;
        let dns_ready = matches!(status, ControlResponse::Status { readiness: Some(ref ready), .. } if ready.dns_addr.is_some() && ready.dns_error.is_none());
        activate_dns(&params, dns_ready)?;
        Ok(())
    })();

    if let Err(error) = result {
        return match rollback(&manager(), &paths, &journal, &record, runtime) {
            Ok(()) if record.original_config.is_some() => {
                Err(error.context("previous network and service restored; the new identity is pending"))
            }
            Ok(()) => Err(error.context("service did not become ready; the new identity is pending")),
            Err(restore) => Err(error.context(format!(
                "activation recovery failed: {restore:#}; the backup and pending identity are available"
            ))),
        };
    }
    record.committed = true;
    save_recovery(&journal, &record)
        .context("could not finalize activation; recovery information was kept")?;
    finish(&paths, &journal, true)
}

fn validate_paths(paths: &ActivationPaths<'_>) -> Result<()> {
    let directory = paths
        .0
        .parent()
        .context("missing config directory")?
        .metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            directory.mode() & 0o022 == 0,
            "unsafe service configuration directory permissions"
        );
    }
    #[cfg(windows)]
    let _ = directory;
    for candidate in [
        paths.0.to_owned(),
        paths.pending(),
        paths.backup(),
        paths.journal(),
    ] {
        match fs::symlink_metadata(&candidate) {
            Ok(metadata) => {
                ensure!(
                    metadata.is_file(),
                    "unexpected file type at {}",
                    candidate.display()
                );
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    ensure!(
                        [0, directory.uid()].contains(&metadata.uid()),
                        "unexpected owner at {}",
                        candidate.display()
                    );
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    ensure!(
                        metadata.file_attributes() & 0x400 == 0,
                        "unexpected reparse point at {}",
                        candidate.display()
                    );
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn rollback(
    manager: &impl ServiceManager,
    paths: &ActivationPaths<'_>,
    journal: &Path,
    record: &Recovery,
    runtime: &tokio::runtime::Handle,
) -> Result<()> {
    // Observe the service after restoring the file. A monitor may have
    // restarted the old definition during the candidate config window.
    let old = restore_config(paths, record)?;
    let verify_config = || -> Result<()> {
        ensure!(
            read_optional(paths.0)?.as_deref().map(digest) == record.original_config,
            "the active configuration changed during service recovery"
        );
        Ok(())
    };
    let candidate_may_have_been_published = !matches!(record.publication, Publication::Prepared);
    let previous = old.as_ref().map(|config| {
        let socket = record
            .service
            .previous_socket()
            .unwrap_or_else(|| resolve_socket_path(None, Some(config)));
        (config, socket)
    });
    ensure!(
        previous.is_some() || !record.service.was_running(),
        "previously running service has no config backup"
    );
    let restored = restore(
        manager,
        &record.service,
        candidate_may_have_been_published,
        verify_config,
        || {
            previous.as_ref().is_some_and(|(old, socket)| {
                runtime.block_on(status_at(socket)).is_some_and(|status| {
                    matches!(status, ControlResponse::Status { .. })
                        && !matches_recovery_identity(&status, paths.0, old)
                })
            })
        },
    )?;
    if record.dns_started {
        record.dns.restore()?;
    }
    if record.paused {
        let (old, socket) = previous.context("previously paused service has no config backup")?;
        runtime.block_on(restore_pause(paths.0, old, &socket))?;
    }
    verify_config()?;
    verify_restored_instance(manager, &record.service, &restored)?;
    finish(paths, journal, false)
}

fn restore_config(paths: &ActivationPaths<'_>, record: &Recovery) -> Result<Option<NodeConfig>> {
    let bytes = read_optional(paths.0)?;
    let current = bytes.as_deref().map(digest);
    ensure!(
        !matches!(record.publication, Publication::Prepared) || current == record.original_config,
        "the active configuration changed before this activation published the candidate"
    );
    let same_candidate = bytes
        .as_deref()
        .and_then(|bytes| config_from_bytes(bytes).ok())
        .is_some_and(|config| {
            config.cert_b64 == record.candidate_identity.0
                && config
                    .ca_pub()
                    .is_ok_and(|public| public == record.candidate_identity.1)
        });
    ensure!(
        current == record.original_config
            || current == Some(record.candidate_config)
            || same_candidate,
        "the active configuration changed during service activation"
    );
    if let Some(expected) = record.original_config {
        let backup = paths.backup();
        let bytes =
            fs::read(&backup).context("could not read the original configuration backup")?;
        ensure!(
            digest(&bytes) == expected,
            "the original configuration backup changed during service activation"
        );
        let config = config_from_bytes(&bytes)?;
        if current != Some(expected) {
            replace(paths.0, &bytes, Some(&backup))?;
        } else if !matches!(record.publication, Publication::Prepared) {
            // A prior replace may have failed after the rename. Sync the
            // already restored file before allowing a restart on retry.
            sync_config_parent(paths.0)?;
        }
        Ok(Some(config))
    } else {
        remove_if_present(paths.0)?;
        Ok(None)
    }
}

fn finish(paths: &ActivationPaths<'_>, journal: &Path, committed: bool) -> Result<()> {
    if committed {
        remove_if_present(&paths.pending())?;
    }
    remove_if_present(journal)?;
    remove_if_present(&paths.journal())
}

fn recover_legacy(
    system: &SystemService,
    paths: &ActivationPaths<'_>,
    recover: bool,
) -> Result<()> {
    let marker = paths.journal();
    let record: serde_json::Value = serde_json::from_slice(&fs::read(&marker)?)?;
    if record["version"] == 2 {
        remove_if_present(&marker)?;
        ensure!(
            recover,
            "cleared a stale activation record; retry enabling the saved identity"
        );
        return Ok(());
    }
    if record["committed"] == true {
        remove_if_present(&paths.pending())?;
        return remove_if_present(&marker);
    }
    system.check_owner(paths.0)?;
    anyhow::bail!("the previous activation did not record the original service definition; preserve the config, backup and recovery record and verify the service definition as administrator before retrying")
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn config_from_bytes(bytes: &[u8]) -> Result<NodeConfig> {
    Ok(toml::from_str(std::str::from_utf8(bytes)?)?)
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn save_recovery(path: &Path, record: &Recovery) -> Result<()> {
    replace(path, &serde_json::to_vec(record)?, None)
}

async fn restore_pause(path: &Path, config: &NodeConfig, socket: &Path) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Some(ControlResponse::Status { paused, .. }) =
                recovery_status(path, config, socket).await
            {
                if paused {
                    return Ok(());
                }
                let reply = tokio::time::timeout(
                    Duration::from_secs(2),
                    send_control_request(socket, &ControlRequest::SetPaused { paused: true }),
                )
                .await??;
                ensure!(
                    matches!(reply, ControlResponse::Ok { .. }),
                    "could not restore the paused service state"
                );
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .context("waiting for originally paused Hypha service")?
}

fn lock_file(path: &Path) -> Result<File> {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{fchown, MetadataExt};
        let owner = path
            .parent()
            .context("missing config directory")?
            .metadata()?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file() && [0, owner.uid()].contains(&metadata.uid()),
            "unsafe activation lock"
        );
        if metadata.uid() == 0 && owner.uid() != 0 && metadata.nlink() == 1 {
            fchown(&file, Some(owner.uid()), Some(owner.gid()))?;
        }
    }
    Ok(file)
}

fn replace(path: &Path, bytes: &[u8], owner: Option<&Path>) -> Result<()> {
    let parent = path.parent().context("missing config directory")?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    if let Some(owner) = owner {
        use std::os::unix::fs::{fchown, MetadataExt};
        let metadata = fs::metadata(owner)?;
        let temporary = file.as_file().metadata()?;
        if temporary.uid() != metadata.uid() || temporary.gid() != metadata.gid() {
            fchown(file.as_file(), Some(metadata.uid()), Some(metadata.gid()))?;
        }
    }
    #[cfg(not(unix))]
    let _ = owner;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    sync_config_parent(path)
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => sync_config_parent(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn sync_config_parent(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path.parent().context("missing config directory")?)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

async fn status_at(socket: &Path) -> Option<ControlResponse> {
    tokio::time::timeout(
        Duration::from_millis(600),
        send_control_request(socket, &ControlRequest::Status),
    )
    .await
    .ok()?
    .ok()
}

async fn recovery_status(
    path: &Path,
    config: &NodeConfig,
    socket: &Path,
) -> Option<ControlResponse> {
    status_at(socket)
        .await
        .filter(|status| matches_recovery_identity(status, path, config))
}

fn matches_recovery_identity(response: &ControlResponse, path: &Path, config: &NodeConfig) -> bool {
    let Ok(expected) = config.cert() else {
        return false;
    };
    match response {
        ControlResponse::Status {
            self_id,
            self_name,
            self_ip,
            network_name,
            ..
        } => {
            *self_id == expected.node_id
                && *self_name == expected.name
                && *self_ip == expected.virtual_ip
                && *network_name == config.network_name
                && matches_config_path(response, path)
        }
        _ => false,
    }
}

async fn checked_status(
    path: &Path,
    config: &NodeConfig,
    socket: &Path,
) -> Option<ControlResponse> {
    let expected = config.cert().ok()?.node_id;
    status_at(socket).await.filter(|status| {
        matches!(status, ControlResponse::Status { self_id, .. } if *self_id == expected)
            && matches_config_path(status, path)
    })
}

fn matches_config_path(response: &ControlResponse, path: &Path) -> bool {
    if let ControlResponse::Status {
        readiness: Some(readiness),
        ..
    } = response
    {
        if let Some(actual) = &readiness.config_path {
            return actual == path
                || matches!((actual.canonicalize(), path.canonicalize()), (Ok(a), Ok(b)) if a == b);
        }
    }
    true
}

pub async fn wait_for_identity(
    path: &Path,
    config: &NodeConfig,
    allow_paused: bool,
) -> Result<ControlResponse> {
    let socket = resolve_socket_path(None, Some(config));
    wait_for_identity_at(path, config, &socket, allow_paused).await
}

pub async fn wait_for_identity_at(
    path: &Path,
    config: &NodeConfig,
    socket: &Path,
    allow_paused: bool,
) -> Result<ControlResponse> {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Some(response) = checked_status(path, config, socket).await {
                if matches!(&response, ControlResponse::Status { paused, readiness: Some(r), .. }
                    if r.tunnel_ready || (*paused && allow_paused))
                {
                    return response;
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .context("timed out waiting for the matching tunnel; inspect the daemon log")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_config(name: &str) -> NodeConfig {
        NodeConfig::init_network(
            name.into(),
            "desktop".into(),
            hypha_config::DEFAULT_CIDR.into(),
            "127.0.0.1:0".parse().unwrap(),
            vec![],
            true,
            None,
        )
        .unwrap()
    }

    #[test]
    fn failed_activation_retries_keep_original_config_pending_and_backup() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("node.toml");
        let paths = ActivationPaths(&path);
        let old = make_config("old");
        let new = make_config("new");
        old.save(&paths.backup()).unwrap();
        new.save(&paths.pending()).unwrap();
        let old_bytes = fs::read(paths.backup()).unwrap();
        let new_bytes = fs::read(paths.pending()).unwrap();
        let record = Recovery {
            config_path: path.clone(),
            original_config: Some(digest(&old_bytes)),
            candidate_config: digest(&new_bytes),
            candidate_identity: (new.cert_b64.clone(), new.ca_pub().unwrap()),
            service: crate::service::test_service_change(&path, Path::new("old.sock"), None),
            publication: Publication::CandidateMayBeActive,
            paused: false,
            dns: DnsSnapshot::default(),
            dns_started: false,
            committed: false,
        };
        let journal = root.path().join("recovery.json");
        save_recovery(&journal, &record).unwrap();
        replace(&paths.journal(), b"{\"version\":2}", None).unwrap();
        for edited in [false, true] {
            if edited {
                let mut updated = new.clone();
                updated.accept_routes = !updated.accept_routes;
                updated.save(&path).unwrap();
            } else {
                replace(&path, &new_bytes, None).unwrap();
            }
            let saved = serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
            let restored = restore_config(&paths, &saved).unwrap().unwrap();
            assert_eq!(restored.cert_b64, old.cert_b64);
            assert_eq!(fs::read(&path).unwrap(), old_bytes);
            assert_eq!(fs::read(paths.backup()).unwrap(), old_bytes);
            assert_eq!(fs::read(paths.pending()).unwrap(), new_bytes);
        }
        fs::write(&path, b"another configuration").unwrap();
        assert!(restore_config(&paths, &record).is_err());
        assert!(paths.journal().exists() && journal.exists());
        assert_eq!(fs::read(&path).unwrap(), b"another configuration");
    }

    #[cfg(unix)]
    mod running_service {
        use super::*;
        use crate::service::{apply, test_service_change, Candidate, Registration};
        use std::cell::{Cell, RefCell};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;
        use tokio::task::JoinHandle;

        struct ServiceStub<'a> {
            active: &'a Path,
            old: &'a NodeConfig,
            candidate: &'a NodeConfig,
            state: RefCell<Registration>,
            running_candidate: Arc<AtomicBool>,
            paused: Arc<AtomicBool>,
            restores: Cell<usize>,
            fail_restore: Cell<bool>,
            stale_ipc_after_restore: Cell<bool>,
            com_rollback: bool,
            restart_during_observe: Cell<Option<usize>>,
        }

        impl ServiceStub<'_> {
            fn start(&self, instance: &str) -> Result<()> {
                let config = NodeConfig::load(self.active)?;
                assert!(
                    config.cert_b64 == self.old.cert_b64
                        || config.cert_b64 == self.candidate.cert_b64
                );
                self.running_candidate
                    .store(config.cert_b64 == self.candidate.cert_b64, Ordering::SeqCst);
                self.paused.store(false, Ordering::SeqCst);
                self.state.borrow_mut().set_test_instance(instance);
                Ok(())
            }

            fn listen(&self, runtime: &tokio::runtime::Handle, socket: &Path) -> JoinHandle<()> {
                let _guard = runtime.enter();
                let listener = UnixListener::bind(socket).unwrap();
                let running_candidate = self.running_candidate.clone();
                let paused = self.paused.clone();
                let active = self.active.to_owned();
                let old = self.old.clone();
                let candidate = self.candidate.clone();
                runtime.spawn(async move {
                    while let Ok((stream, _)) = listener.accept().await {
                        let mut stream = BufReader::new(stream);
                        let mut request = String::new();
                        stream.read_line(&mut request).await.unwrap();
                        let reply = match serde_json::from_str(&request).unwrap() {
                            ControlRequest::Status => {
                                let config = if running_candidate.load(Ordering::SeqCst) { &candidate } else { &old };
                                let cert = config.cert().unwrap();
                                serde_json::json!({"Status": {
                                    "network_name": config.network_name, "self_id": cert.node_id,
                                    "self_name": cert.name, "self_ip": cert.virtual_ip,
                                    "dns_domain": config.dns_domain, "listen_addr": config.listen_addr,
                                    "is_relay": cert.is_relay, "peers": [], "paused": paused.load(Ordering::SeqCst),
                                    "readiness": {"tunnel_ready": false, "config_path": active}
                                }})
                            }
                            ControlRequest::SetPaused { paused: value } => {
                                assert!(!running_candidate.load(Ordering::SeqCst));
                                paused.store(value, Ordering::SeqCst);
                                serde_json::json!({"Ok": {"message": "paused"}})
                            }
                            _ => panic!("unexpected IPC request"),
                        };
                        let _ = stream.write_all(format!("{reply}\n").as_bytes()).await;
                    }
                })
            }
        }

        impl ServiceManager for ServiceStub<'_> {
            fn observe(&self) -> Result<Registration> {
                if let Some(remaining) = self.restart_during_observe.get() {
                    self.restart_during_observe.set(remaining.checked_sub(1));
                    if remaining == 0 {
                        self.start("monitor restart")?;
                    }
                }
                Ok(self.state.borrow().clone())
            }

            fn replace(&self, _: &Registration, _: &Candidate) -> Result<()> {
                assert!(
                    self.com_rollback,
                    "the changed instance should fail strict apply preflight"
                );
                self.start("COM restored task")?;
                anyhow::bail!(
                    "COM replaced the task and restored the original definition after Run failed"
                );
            }

            fn restore(&self, current: &Registration, before: &Registration) -> Result<()> {
                ensure!(
                    self.observe()? == *current,
                    "stub instance changed before recovery"
                );
                assert_eq!(NodeConfig::load(self.active)?.cert_b64, self.old.cert_b64);
                self.restores.set(self.restores.get() + 1);
                ensure!(!self.fail_restore.replace(false), "stub restore failed");
                self.state.replace(before.clone());
                self.start(&format!("restored {}", self.restores.get()))?;
                if self.stale_ipc_after_restore.replace(false) {
                    self.running_candidate.store(true, Ordering::SeqCst);
                }
                Ok(())
            }
        }

        #[test]
        fn running_identity_rollback_handles_monitor_restart_ipc_and_retry() {
            for scenario in [
                "missing IPC",
                "wrong IPC",
                "wrong IPC after restart",
                "COM rollback",
                "paused",
                "legacy",
                "restore fails",
                "config fails",
                "racing monitor",
                "unchanged",
                "prepared",
                "foreign definition",
            ] {
                // Short paths also fit the macOS Unix socket pathname limit.
                let dir = tempfile::tempdir_in("/tmp").unwrap();
                let active = dir.path().join("node.toml");
                let socket = dir.path().join("old.sock");
                let paths = ActivationPaths(&active);
                let journal = dir.path().join("protected.json");
                let old = make_config("old network");
                let candidate = make_config("candidate network");
                old.save(&active).unwrap();
                old.save(&paths.backup()).unwrap();
                candidate.save(&paths.pending()).unwrap();
                let old_bytes = fs::read(paths.backup()).unwrap();
                let pending = fs::read(paths.pending()).unwrap();
                let service = test_service_change(&active, &socket, Some("original"));
                let manager = ServiceStub {
                    active: &active,
                    old: &old,
                    candidate: &candidate,
                    state: RefCell::new(service.before().clone()),
                    running_candidate: Arc::new(AtomicBool::new(false)),
                    paused: Arc::new(AtomicBool::new(false)),
                    restores: Cell::new(0),
                    fail_restore: Cell::new(scenario == "restore fails"),
                    stale_ipc_after_restore: Cell::new(scenario == "wrong IPC after restart"),
                    com_rollback: scenario == "COM rollback",
                    restart_during_observe: Cell::new(None),
                };
                let mut record = Recovery {
                    config_path: active.clone(),
                    original_config: Some(digest(&old_bytes)),
                    candidate_config: digest(&pending),
                    candidate_identity: (candidate.cert_b64.clone(), candidate.ca_pub().unwrap()),
                    publication: if scenario == "prepared" {
                        Publication::Prepared
                    } else {
                        Publication::CandidateMayBeActive
                    },
                    service,
                    paused: scenario == "paused",
                    dns: DnsSnapshot::default(),
                    dns_started: false,
                    committed: false,
                };
                if scenario == "legacy" {
                    let mut legacy = serde_json::to_value(&record).unwrap();
                    legacy.as_object_mut().unwrap().remove("publication");
                    legacy["service"]["before"]
                        .as_object_mut()
                        .unwrap()
                        .remove("unique_instances");
                    replace(&journal, &serde_json::to_vec(&legacy).unwrap(), None).unwrap();
                    record = serde_json::from_value(legacy).unwrap();
                } else {
                    save_recovery(&journal, &record).unwrap();
                }
                replace(&paths.journal(), b"{\"version\":2}", None).unwrap();
                let runtime = tokio::runtime::Runtime::new().unwrap();
                let ipc = matches!(
                    scenario,
                    "wrong IPC" | "wrong IPC after restart" | "paused" | "COM rollback"
                )
                .then(|| manager.listen(runtime.handle(), &socket));
                if scenario != "prepared" {
                    replace(&active, &pending, None).unwrap();
                }
                if scenario == "COM rollback" {
                    assert!(apply(&manager, &record.service)
                        .unwrap_err()
                        .to_string()
                        .contains("COM replaced the task"));
                } else if scenario != "unchanged" && scenario != "prepared" {
                    manager.start("candidate-window restart").unwrap();
                    if scenario != "legacy" {
                        assert!(apply(&manager, &record.service)
                            .unwrap_err()
                            .to_string()
                            .contains("changed before replacement"));
                    }
                }
                if ipc.is_some() {
                    let status = runtime.block_on(status_at(&socket)).unwrap();
                    assert!(matches_recovery_identity(&status, &active, &candidate));
                }
                if scenario == "legacy" {
                    // A previous recovery already put the config back. A legacy
                    // PID alone cannot establish that this is the original process.
                    replace(&active, &old_bytes, None).unwrap();
                    manager.state.borrow_mut().set_test_instance("original");
                }
                if scenario == "prepared" {
                    manager.start("restart before publication").unwrap();
                }
                if scenario == "config fails" {
                    fs::write(paths.backup(), b"invalid backup").unwrap();
                }
                if scenario == "foreign definition" {
                    manager.state.replace(
                        test_service_change(&dir.path().join("other.toml"), &socket, Some("other"))
                            .before()
                            .clone(),
                    );
                }
                if scenario == "racing monitor" {
                    manager.restart_during_observe.set(Some(1));
                }
                let result = rollback(&manager, &paths, &journal, &record, runtime.handle());
                if matches!(
                    scenario,
                    "restore fails"
                        | "config fails"
                        | "racing monitor"
                        | "foreign definition"
                        | "wrong IPC after restart"
                ) {
                    assert!(result.is_err(), "{scenario}");
                    assert!(journal.exists() && paths.journal().exists(), "{scenario}");
                    if scenario == "config fails" {
                        assert_eq!(manager.restores.get(), 0);
                        assert_eq!(fs::read(&active).unwrap(), pending);
                        replace(&paths.backup(), &old_bytes, None).unwrap();
                    } else {
                        assert_eq!(fs::read(&active).unwrap(), old_bytes);
                    }
                    if scenario == "foreign definition" {
                        assert_eq!(manager.restores.get(), 0);
                        continue;
                    }
                    let saved = serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
                    rollback(&manager, &paths, &journal, &saved, runtime.handle()).unwrap();
                } else {
                    result.unwrap();
                }
                assert!(!journal.exists() && !paths.journal().exists(), "{scenario}");
                assert_eq!(fs::read(&active).unwrap(), old_bytes);
                assert_eq!(fs::read(paths.pending()).unwrap(), pending);
                assert_eq!(fs::read(paths.backup()).unwrap(), old_bytes);
                assert!(
                    !manager.running_candidate.load(Ordering::SeqCst),
                    "{scenario}"
                );
                assert_eq!(
                    manager.restores.get(),
                    match scenario {
                        "prepared" | "unchanged" => 0,
                        "restore fails" | "wrong IPC after restart" => 2,
                        _ => 1,
                    }
                );
                assert_eq!(manager.paused.load(Ordering::SeqCst), scenario == "paused");
                if ipc.is_some() {
                    let status = runtime.block_on(status_at(&socket)).unwrap();
                    assert!(matches_recovery_identity(&status, &active, &old));
                }
            }
        }
    }
}
