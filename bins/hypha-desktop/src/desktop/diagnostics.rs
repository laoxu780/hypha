use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use super::setup::{ensure_can_stage, setup_lock};
use crate::platform;
use anyhow::{ensure, Context, Result};
use hypha_config::{
    now_unix_secs, write_private_file, ActivationPaths, NodeConfig, NodeRuntimeState,
};

use super::{Paths, State};

pub(super) fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("路径缺少目录")?;
    std::fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    Ok(())
}

pub fn logs(paths: &Paths) -> Result<String> {
    #[cfg(target_os = "linux")]
    {
        let out = std::process::Command::new("journalctl")
            .args([
                "-u",
                "hypha.service",
                "-n",
                "200",
                "--no-pager",
                "--output=short-iso",
            ])
            .output()?;
        if out.status.success() && !String::from_utf8_lossy(&out.stdout).trim().is_empty() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
    }
    let path = if cfg!(windows) {
        paths.dir().join("hyphad.log")
    } else {
        PathBuf::from("/var/log/hypha.log")
    };
    let mut file = std::fs::File::open(&path).with_context(|| {
        format!(
            "无法读取后台日志 {}，请检查服务状态与日志读取权限",
            path.display()
        )
    })?;
    let start = file.metadata()?.len().saturating_sub(96 * 1024);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(96 * 1024).read_to_end(&mut bytes)?;
    if start > 0 {
        if let Some(line_end) = bytes.iter().position(|byte| *byte == b'\n') {
            bytes.drain(..=line_end);
        }
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn forget_network(paths: &Paths) -> Result<PathBuf> {
    let activation = ActivationPaths(&paths.config);
    let _setup = setup_lock(&activation.lock())?;
    let _operation = setup_lock(&activation.operation_lock())?;
    ensure_can_stage(&activation)?;
    let config = std::fs::read(&paths.config)?;
    let backup = paths
        .dir()
        .join(format!("node.toml.left-{}", now_unix_secs()));
    write_private_file(&backup, &config, false, Some(&paths.config))?;
    // Uninstall takes the same service lock as activation. Release our staging lock first.
    drop(_operation);
    platform::uninstall_service_elevated(paths)?;
    let _operation = setup_lock(&activation.operation_lock())?;
    ensure_can_stage(&activation)?;
    ensure!(
        std::fs::read(&paths.config)? == config,
        "配置已变更，已保留当前身份与备份"
    );
    let pending = activation.pending();
    if pending.is_file() {
        let saved_pending = paths
            .dir()
            .join(format!("node.toml.pending.left-{}", now_unix_secs()));
        std::fs::rename(&pending, saved_pending)?;
    }
    NodeRuntimeState::remove_for(&paths.config)?;
    std::fs::remove_file(&paths.config)?;
    Ok(backup)
}

pub fn diagnostic(paths: &Paths, state: &State, redact: bool) -> String {
    let config_path = state
        .status
        .as_ref()
        .and_then(|status| status.readiness.as_ref())
        .and_then(|ready| ready.config_path.as_deref())
        .unwrap_or(&paths.config);
    let config = NodeConfig::load(config_path)
        .ok()
        .and_then(|config| toml::to_string_pretty(&config.redacted()).ok())
        .unwrap_or_else(|| "无法读取配置".into());
    // Shared reports contain structured status and configuration. Logs remain in the live log viewer.
    let status = serde_json::to_string_pretty(&state.status).unwrap_or_default();
    let report = format!(
        "Hypha v{} · {}\n\n连接状态\n{status}\n\n脱敏配置\n{config}",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS
    );
    if !redact {
        return report;
    }
    let mut output = String::with_capacity(report.len());
    let mut start = 0;
    for (end, ch) in report
        .char_indices()
        .chain(std::iter::once((report.len(), '\0')))
    {
        if ch.is_ascii_digit() || ch == '.' {
            continue;
        }
        let span = &report[start..end];
        let value = span.trim_matches('.');
        if let Ok(ip) = value.parse::<std::net::Ipv4Addr>() {
            let [a, b, _, _] = ip.octets();
            output.push_str(&format!("{a}.{b}.x.x"));
        } else {
            output.push_str(span);
        }
        if ch != '\0' {
            output.push(ch);
        }
        start = end + ch.len_utf8();
    }
    output
}
