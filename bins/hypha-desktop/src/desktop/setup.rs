use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, ensure, Context, Result};
use hypha_config::{now_unix_secs, ActivationPaths, NodeConfig};
use hypha_protocol::InviteToken;
use serde_json::{json, Value};

use super::{query, verify_system_dns, Paths, State, Status};
use crate::platform;

pub fn preview(input: &str) -> Result<Value> {
    let token = invite_from_input(input)?;
    let now = now_unix_secs();
    let expired = token.expires_at != 0 && token.expires_at <= now;
    // Verify signatures even when displaying an expired invitation's details.
    hypha_crypto::verify_invite_token(&token, if expired { token.expires_at } else { now })?;
    Ok(
        json!({ "network": token.network_name, "name": token.node_name, "ip": token.assigned_ip, "expires_at": token.expires_at, "expired": expired, "tcp": !token.tcp_bootstrap_addrs.is_empty() }),
    )
}

fn invite_from_input(input: &str) -> Result<InviteToken> {
    let token = input
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
        .find(|word| word.starts_with("hypha1_") || word.starts_with("hypha2_"))
        .context("请粘贴有效的邀请码")?;
    Ok(InviteToken::from_token_string(token)?)
}

pub fn validate_name(name: &str) -> Result<()> {
    ensure!(
        !name.contains('.') && hypha_config::normalize_dns_domain(name).is_ok(),
        "设备名须为 1–63 个英文字母、数字或连字符，且首尾不能为连字符"
    );
    Ok(())
}

pub struct SetupInput {
    pub input: Option<String>,
    pub name: Option<String>,
    pub config_toml: Option<String>,
    pub create: Option<CreateNetwork>,
    pub use_saved: bool,
    pub switching: bool,
    pub recover: bool,
}

pub struct CreateNetwork {
    pub network: String,
    pub name: String,
    pub cidr: String,
    pub domain: String,
}

impl CreateNetwork {
    pub fn validate(&self) -> Result<()> {
        ensure!(!self.network.trim().is_empty(), "请输入网络名称");
        validate_name(&self.name)?;
        ensure!(
            hypha_router::parse_ipv4_cidr(&self.cidr)
                .is_some_and(|(_, p, _)| (1..=30).contains(&p)),
            "请输入 IPv4 网段 CIDR，前缀长度须为 1–30"
        );
        hypha_config::normalize_dns_domain(&self.domain)?;
        Ok(())
    }
}

impl State {
    pub fn read_activation(&mut self, paths: &Paths) {
        let activation = ActivationPaths(&paths.config);
        let pending = activation.pending();
        self.has_pending = pending.is_file();
        self.pending_error = self
            .has_pending
            .then(|| validate_pending(&pending).err())
            .flatten()
            .map(|error| format!("待启用身份无法使用，请替换或放弃。{error:#}"));
        self.recovery_needed = activation.journal().is_file();
    }
}

fn validate_pending(pending: &Path) -> Result<()> {
    let config = NodeConfig::load(pending)?;
    config.validate_identity().map_err(|error| {
        if error
            .downcast_ref::<hypha_crypto::CryptoError>()
            .is_some_and(|e| matches!(e, hypha_crypto::CryptoError::Expired))
        {
            anyhow!("证书已过期")
        } else {
            error.context("待启用配置验证失败")
        }
    })
}

pub(super) fn setup_lock(path: &Path) -> Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let lock = options.open(path)?;
    lock.try_lock().context("另一操作正在启用网络")?;
    Ok(lock)
}

pub(super) fn ensure_can_stage(activation: &ActivationPaths<'_>) -> Result<()> {
    ensure!(!activation.journal().try_exists()?, "请先恢复上次切换");
    Ok(())
}

pub fn discard_pending(paths: &Paths) -> Result<()> {
    let activation = ActivationPaths(&paths.config);
    let _setup = setup_lock(&activation.lock())?;
    let _operation = setup_lock(&activation.operation_lock())?;
    ensure_can_stage(&activation)?;
    match std::fs::remove_file(activation.pending()) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

pub async fn setup_service(
    paths: &Paths,
    setup: SetupInput,
    progress: impl Fn(u8),
) -> Result<Status> {
    let config_path = paths.config.clone();
    let activation = ActivationPaths(&config_path);
    let _setup_lock = setup_lock(&activation.lock())?;
    let operation_lock = setup_lock(&activation.operation_lock())?;
    let pending = activation.pending();
    let interrupted = activation.journal().is_file();
    let recover = setup.recover;
    if !setup.use_saved {
        ensure_can_stage(&activation)?;
    }
    let socket = std::path::absolute(paths.socket())?;

    if !setup.use_saved {
        stage_identity(&activation, setup, &socket).await?;
    } else if pending.is_file() && !interrupted && !recover {
        validate_pending(&pending).context("请替换或放弃当前待启用身份")?;
    }
    let mode = if recover || interrupted {
        platform::InstallMode::Recover
    } else if pending.is_file() {
        platform::InstallMode::Pending
    } else {
        platform::InstallMode::Upgrade
    };
    drop(operation_lock);
    let hypha = platform::find_sibling_binary(hypha_updater::cli_bin_name())
        .context("找不到同目录下的 hyphactl 管理工具")?;
    let hyphad = platform::find_sibling_binary(hypha_updater::daemon_bin_name())
        .context("找不到同目录下的 hyphad 后台程序")?;
    progress(1);
    let install_config = config_path.clone();
    let install_socket = socket.clone();
    let result = tokio::task::spawn_blocking(move || {
        platform::install_service_elevated(&hypha, &hyphad, &install_config, &install_socket, mode)
    })
    .await?;
    if let Err(error) = result {
        if pending.is_file() && !activation.journal().is_file() {
            return Err(error.context("新身份已保存，可直接重试启用"));
        }
        return Err(error);
    }
    if matches!(mode, platform::InstallMode::Recover) && pending.is_file() {
        bail!("已恢复中断前的状态，新身份仍待启用");
    }
    progress(2);
    let mut status = query(paths)
        .await
        .status
        .context("后台服务未返回匹配身份")?;
    ensure!(
        status.paused
            || status
                .readiness
                .as_ref()
                .is_some_and(|ready| ready.tunnel_ready),
        "已保存配置的隧道尚未就绪"
    );
    if status.warning().is_none() {
        if let Err(error) = verify_system_dns(&status).await {
            if let Some(ready) = &mut status.readiness {
                ready.dns_error = Some(error.to_string());
            }
        }
    }
    Ok(status)
}

pub(super) async fn stage_identity(
    activation: &ActivationPaths<'_>,
    setup: SetupInput,
    socket: &Path,
) -> Result<()> {
    ensure_can_stage(activation)?;
    let pending = activation.pending();
    ensure!(
        setup.switching || pending.is_file() || !activation.0.is_file(),
        "已有配置，请从「切换网络」导入新配置，或使用已保存配置"
    );
    let mut config = build_identity(setup, Some(socket.to_owned())).await?;
    config.control_socket = Some(socket.to_owned());
    config.save(&pending).context("无法保存待启用身份")
}

pub async fn build_identity(setup: SetupInput, socket: Option<PathBuf>) -> Result<NodeConfig> {
    let importing = setup.config_toml.is_some();
    let mut config = if let Some(new) = setup.create {
        new.validate()?;
        let mut config = NodeConfig::init_network(
            new.network.trim().to_owned(),
            new.name,
            new.cidr,
            "0.0.0.0:0".parse()?,
            Vec::new(),
            true,
            socket,
        )?;
        config.dns_domain = hypha_config::normalize_dns_domain(&new.domain)?;
        config
    } else if let Some(toml) = setup.config_toml {
        NodeConfig::from_toml(&toml).context("无法读取离线 node.toml")?
    } else {
        let token = invite_from_input(setup.input.as_deref().unwrap_or_default())?;
        ensure!(
            token.expires_at == 0 || token.expires_at > now_unix_secs(),
            "邀请码已过期"
        );
        let name = setup
            .name
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty());
        validate_name(name.as_deref().unwrap_or(&token.node_name))?;
        hypha_client::join_network(&token, "0.0.0.0:0".parse()?, name, Vec::new())
            .await
            .context("交换入网证书失败")?
    };
    config.validate_identity()?;
    config.dns_domain = hypha_config::normalize_dns_domain(&config.dns_domain)?;
    if !importing {
        config.accept_routes = true;
    }
    Ok(config)
}
