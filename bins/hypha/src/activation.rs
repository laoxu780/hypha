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
    activate_dns, DnsSnapshot, ServiceChange, ServiceInstallParams, SystemService,
};

#[derive(Serialize, Deserialize)]
struct Recovery {
    config_path: PathBuf,
    original_config: Option<[u8; 32]>,
    candidate_config: [u8; 32],
    candidate_identity: (String, [u8; 32]),
    service: ServiceChange,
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
        rollback(&system, &paths, &journal, &record, runtime)
            .context("恢复失败：旧配置备份及待启用身份已保留")?;
        ensure!(recover, "已恢复中断前的状态。请再次启用已保存的新身份");
        return Ok(());
    }

    if paths.journal().try_exists()? {
        return recover_legacy(&system, &paths, recover);
    }
    ensure!(!recover, "没有需要恢复的服务切换");

    let pending = paths.pending();
    let pending_bytes = fs::read(&pending)?;
    let new = config_from_bytes(&pending_bytes)?;
    new.validate_identity()
        .context("待启用身份无效，请替换或放弃")?;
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
        "当前系统服务仍在运行，但原配置文件缺失，无法安全切换网络"
    );
    let paused = if let Some(bytes) = &original_bytes {
        let old = config_from_bytes(bytes)?;
        let socket = service
            .previous_socket()
            .unwrap_or_else(|| resolve_socket_path(None, Some(&old)));
        service.was_running()
            && matches!(
                runtime.block_on(checked_status(&path, &old, &socket)),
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
        return match rollback(&system, &paths, &journal, &record, runtime) {
            Ok(()) if record.original_config.is_some() => {
                Err(error.context("旧网络与服务已恢复，新身份仍待启用"))
            }
            Ok(()) => Err(error.context("服务未就绪，新身份仍待启用")),
            Err(restore) => Err(error.context(format!(
                "恢复失败：{restore:#}。旧配置备份及待启用身份已保留"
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
    system: &SystemService,
    paths: &ActivationPaths<'_>,
    journal: &Path,
    record: &Recovery,
    runtime: &tokio::runtime::Handle,
) -> Result<()> {
    // An unrelated or unobservable registration prevents manager changes.
    // The protected hashes still allow us to undo our own config replacement.
    let service_state = system.check_recovery(&record.service);
    let restored = restore_config(paths, record)?;
    service_state?;
    system.restore(&record.service)?;
    if record.dns_started {
        record.dns.restore()?;
    }
    if record.paused {
        let old = restored.context("previously paused service has no config backup")?;
        let socket = record
            .service
            .previous_socket()
            .unwrap_or_else(|| resolve_socket_path(None, Some(&old)));
        runtime.block_on(restore_pause(paths.0, &old, &socket))?;
    }
    finish(paths, journal, false)
}

fn restore_config(paths: &ActivationPaths<'_>, record: &Recovery) -> Result<Option<NodeConfig>> {
    let bytes = read_optional(paths.0)?;
    let current = bytes.as_deref().map(digest);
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
        ensure!(recover, "已清理中断记录。请再次启用已保存的新身份");
        return Ok(());
    }
    if record["committed"] == true {
        remove_if_present(&paths.pending())?;
        return remove_if_present(&marker);
    }
    system.check_owner(paths.0)?;
    anyhow::bail!("上次切换由旧版本发起，未记录原系统服务定义。请保留配置、备份及恢复记录，由管理员核对原服务定义后处理{}", if recover { "" } else { "，再重试启用" })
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
                checked_status(path, config, socket).await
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
                return Ok(());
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
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {
            #[cfg(unix)]
            File::open(path.parent().context("missing config directory")?)?.sync_all()?;
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

async fn checked_status(
    path: &Path,
    config: &NodeConfig,
    socket: &Path,
) -> Option<ControlResponse> {
    let expected = config.cert().ok()?.node_id;
    let response = tokio::time::timeout(
        Duration::from_millis(600),
        send_control_request(socket, &ControlRequest::Status),
    )
    .await
    .ok()?
    .ok()?;
    match &response {
        ControlResponse::Status {
            self_id, readiness, ..
        } if *self_id == expected => {
            if let Some(actual) = readiness.as_ref().and_then(|r| r.config_path.as_ref()) {
                if actual != path && actual.canonicalize().ok()? != path.canonicalize().ok()? {
                    return None;
                }
            }
            Some(response)
        }
        _ => None,
    }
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
    .context("等待匹配网络的隧道就绪超时，请查看后台日志")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_activation_retries_keep_original_config_pending_and_backup() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("node.toml");
        let paths = ActivationPaths(&path);
        let make_config = |name: &str| {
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
        };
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
            service: crate::service::test_service_change(),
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
}
