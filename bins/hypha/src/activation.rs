use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use hypha_client::send_control_request;
use hypha_config::{normalize_dns_domain, resolve_socket_path, ActivationPaths, NodeConfig};
use hypha_protocol::{ControlRequest, ControlResponse};
use serde_json::{json, Value};

use crate::service::{configure_dns, install_service, uninstall_service, ServiceInstallParams};

pub fn run(
    path: &Path,
    daemon: &Path,
    recover: bool,
    runtime: &tokio::runtime::Handle,
) -> Result<()> {
    let activation = ActivationPaths(path);
    let lock_path = path.with_extension("toml.activation-lock");
    let lock = lock_file(&lock_path)?;
    lock.try_lock()
        .context("another service activation is in progress")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let directory = path
            .parent()
            .context("missing config directory")?
            .metadata()?;
        ensure!(
            directory.mode() & 0o022 == 0,
            "unsafe service configuration directory permissions"
        );
        for candidate in [
            path.to_owned(),
            activation.pending(),
            activation.backup(),
            activation.journal(),
        ] {
            match fs::symlink_metadata(&candidate) {
                Ok(metadata) => ensure!(
                    metadata.is_file() && [0, directory.uid()].contains(&metadata.uid()),
                    "unexpected file type or owner at {}",
                    candidate.display()
                ),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
        }
    }

    let install = |config: &NodeConfig, previous: Option<&Value>| {
        let dns_domain = normalize_dns_domain(&config.dns_domain)?;
        let socket = resolve_socket_path(None, Some(config));
        let cert = config.cert()?;
        let observed = previous.and_then(|v| v.get("Status"));
        let params = ServiceInstallParams {
            hyphad_bin: daemon.to_owned(),
            config_path: path.to_owned(),
            socket_path: socket.clone(),
            api_listen: observed.and_then(|v| v["api_addr"].as_str()?.parse().ok()),
            dns_listen: observed
                .and_then(|v| v["readiness"]["dns_addr"].as_str()?.parse().ok())
                .or_else(|| {
                    if cfg!(target_os = "macos") {
                        Some("127.0.0.1:15353".parse().unwrap())
                    } else {
                        Some((cert.virtual_ip, 53).into())
                    }
                }),
            dns_domain,
        };
        install_service(&params)?;
        let status = runtime.block_on(wait_for_identity(
            path,
            config,
            observed.is_some_and(|v| v["paused"] == true),
        ))?;
        if matches!(status, ControlResponse::Status { readiness: Some(ref r), .. } if r.dns_addr.is_some() && r.dns_error.is_none())
        {
            if let Err(error) = configure_dns(&params) {
                eprintln!("Tunnel ready. MagicDNS resolver setup failed: {error:#}");
            }
        }
        if observed.is_some_and(|v| v["paused"] == true) {
            let response = runtime.block_on(send_control_request(
                &socket,
                &ControlRequest::SetPaused { paused: true },
            ))?;
            ensure!(
                matches!(response, ControlResponse::Ok { .. }),
                "could not restore the paused service state"
            );
        }
        Ok(())
    };

    let existing_status = |config: &NodeConfig| runtime.block_on(checked_status(path, config));
    transact(
        &activation,
        recover,
        existing_status,
        install,
        uninstall_service,
    )
}

fn transact(
    paths: &ActivationPaths<'_>,
    recover: bool,
    status: impl Fn(&NodeConfig) -> Option<ControlResponse>,
    install: impl Fn(&NodeConfig, Option<&Value>) -> Result<()>,
    uninstall: impl Fn() -> Result<()>,
) -> Result<()> {
    let active_path = paths.0;
    let journal = paths.journal();
    let pending = paths.pending();
    let backup = paths.backup();

    let rollback = |record: &Value| -> Result<()> {
        if record["had_config"] == true {
            let old = NodeConfig::load(&backup)
                .context("could not read the original configuration backup")?;
            replace(active_path, &fs::read(&backup)?, Some(&backup))?;
            // An interrupted transaction may have stopped after restoring the file.
            if !status(&old).is_some_and(|s| {
                matches!(
                    s,
                    ControlResponse::Status { paused: true, .. }
                        | ControlResponse::Status {
                            readiness: Some(hypha_protocol::NodeReadiness {
                                tunnel_ready: true,
                                ..
                            }),
                            ..
                        }
                )
            }) {
                install(&old, record.get("service"))?;
            }
        } else {
            remove_if_present(active_path)?;
            uninstall()?;
        }
        remove_if_present(&journal)
    };

    if journal.try_exists()? {
        let record: Value = serde_json::from_slice(&fs::read(&journal)?)?;
        ensure!(
            record["had_config"].is_boolean(),
            "invalid activation recovery record"
        );
        if record["committed"] == true {
            remove_if_present(&pending)?;
            return remove_if_present(&journal);
        }
        return rollback(&record)
            .context("恢复失败：旧配置备份及待启用身份已保留")
            .and_then(|()| {
                if recover {
                    Ok(())
                } else {
                    anyhow::bail!("已恢复中断前的状态。请再次启用已保存的新身份")
                }
            });
    }
    ensure!(!recover, "没有需要恢复的服务切换");
    let new = NodeConfig::load(&pending)?;
    hypha_crypto::verify_node_cert(&new.ca_pub()?, &new.cert()?, hypha_config::now_unix_secs())?;
    new.ed25519_secret()?;
    new.x25519_secret()?;
    let had_config = active_path.try_exists()?;
    let previous = if had_config {
        let old = NodeConfig::load(active_path)?;
        replace(&backup, &fs::read(active_path)?, Some(active_path))?;
        status(&old)
    } else {
        None
    };
    let mut record = json!({ "had_config": had_config, "service": previous });
    replace(&journal, &serde_json::to_vec(&record)?, Some(&pending))?;
    let result = replace(active_path, &fs::read(&pending)?, Some(&pending))
        .and_then(|()| install(&new, None));
    if let Err(error) = result {
        return match rollback(&record) {
            Ok(()) if had_config => Err(error.context("旧网络与服务已恢复，新身份仍待启用")),
            Ok(()) => Err(error.context("服务未就绪，新身份仍待启用")),
            Err(restore) => Err(error.context(format!(
                "恢复失败：{restore:#}。旧配置备份及待启用身份已保留"
            ))),
        };
    }
    record["committed"] = true.into();
    replace(&journal, &serde_json::to_vec(&record)?, Some(&pending))?;
    remove_if_present(&pending)?;
    remove_if_present(&journal)
}

fn lock_file(path: &Path) -> Result<File> {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    Ok(options.open(path)?)
}

fn replace(path: &Path, bytes: &[u8], owner: Option<&Path>) -> Result<()> {
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().context("missing config directory")?)?;
    #[cfg(unix)]
    if let Some(owner) = owner {
        use std::os::unix::fs::{fchown, MetadataExt};
        let metadata = fs::metadata(owner)?;
        fchown(file.as_file(), Some(metadata.uid()), Some(metadata.gid()))?;
    }
    #[cfg(not(unix))]
    let _ = owner;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

async fn checked_status(path: &Path, config: &NodeConfig) -> Option<ControlResponse> {
    let expected = config.cert().ok()?.node_id;
    let socket = resolve_socket_path(None, Some(config));
    let response = tokio::time::timeout(
        Duration::from_millis(600),
        send_control_request(&socket, &ControlRequest::Status),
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
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Some(response) = checked_status(path, config).await {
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
    use std::cell::RefCell;

    use super::*;

    fn config(name: &str) -> NodeConfig {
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
    fn repeated_switch_failures_and_restart_recovery_keep_original_backup_and_pending_identity() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("node.toml");
        let paths = ActivationPaths(&path);
        let old = config("old");
        let new = config("new");
        old.save(&path).unwrap();
        new.save(&paths.pending()).unwrap();
        let original = fs::read(&path).unwrap();
        let installed = RefCell::new(Vec::new());
        for _ in 0..2 {
            let result = transact(
                &paths,
                false,
                |_| None,
                |candidate, _| {
                    installed.borrow_mut().push(candidate.network_name.clone());
                    anyhow::bail!("simulated readiness failure")
                },
                || unreachable!(),
            );
            assert!(format!("{:#}", result.unwrap_err()).contains("恢复失败"));
            assert_eq!(fs::read(&paths.backup()).unwrap(), original);
            assert_eq!(fs::read(&path).unwrap(), original);
            assert_eq!(
                NodeConfig::load(&paths.pending()).unwrap().cert_b64,
                new.cert_b64
            );
            assert!(paths.journal().exists());
        }
        assert_eq!(*installed.borrow(), ["new", "old", "old"]);
        transact(
            &paths,
            true,
            |_| None,
            |candidate, _| {
                assert_eq!(candidate.cert_b64, old.cert_b64);
                Ok(())
            },
            || unreachable!(),
        )
        .unwrap();
        assert!(!paths.journal().exists());
        transact(
            &paths,
            false,
            |_| None,
            |candidate, _| {
                assert_eq!(candidate.cert_b64, new.cert_b64);
                Ok(())
            },
            || unreachable!(),
        )
        .unwrap();
        assert!(!paths.pending().exists());
        assert_eq!(NodeConfig::load(&path).unwrap().cert_b64, new.cert_b64);
        assert_eq!(fs::read(paths.backup()).unwrap(), original);
    }

    #[test]
    fn first_setup_failure_leaves_only_pending_config_and_retries_without_redeeming() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("node.toml");
        let paths = ActivationPaths(&path);
        let identity = config("first");
        identity.save(&paths.pending()).unwrap();
        assert!(!path.exists());
        assert!(transact(
            &paths,
            false,
            |_| None,
            |_, _| anyhow::bail!("failed to start"),
            || Ok(())
        )
        .is_err());
        assert!(!path.exists());
        assert!(!paths.journal().exists());
        assert_eq!(
            NodeConfig::load(&paths.pending()).unwrap().cert_b64,
            identity.cert_b64
        );
        transact(&paths, false, |_| None, |_, _| Ok(()), || unreachable!()).unwrap();
        assert_eq!(NodeConfig::load(&path).unwrap().cert_b64, identity.cert_b64);
    }
}
