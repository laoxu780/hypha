use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context, Result};
use hypha_client::send_control_request;
use hypha_config::{now_unix_secs, ActivationPaths, NodeConfig};
use hypha_protocol::{
    AcceptRoutesMode, ControlRequest, ControlResponse, ExitNodeState, ExitNodeStatus, InviteToken,
    MeshSnapshot, NodeReadiness, PeerStatusInfo, SubnetRouteStatusInfo,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{platform, theme::ThemeMode};

#[derive(Debug, Clone)]
pub struct Paths {
    pub config: PathBuf,
    pub explicit_socket: Option<PathBuf>,
}

impl Paths {
    pub fn dir(&self) -> &Path {
        self.config
            .parent()
            .expect("absolute config path has a parent")
    }

    pub fn socket(&self) -> PathBuf {
        self.explicit_socket
            .clone()
            .or_else(|| NodeConfig::load(&self.config).ok()?.control_socket)
            .unwrap_or_else(|| self.dir().join("hypha.sock"))
    }

    pub fn preferences(&self) -> PathBuf {
        self.dir().join("preferences.toml")
    }

    fn candidates(&self) -> Vec<PathBuf> {
        let socket = self.socket();
        if self.explicit_socket.is_some()
            || self.config != hypha_config::default_config_dir().join("node.toml")
        {
            return vec![socket];
        }
        let mut paths = vec![socket];
        let alternatives = std::iter::once(self.dir().join("hypha.sock"));
        #[cfg(unix)]
        let alternatives = alternatives
            .chain([
                PathBuf::from("/var/run/hypha.sock"),
                PathBuf::from("/run/hypha/hypha.sock"),
            ])
            .chain(dirs::home_dir().map(|home| home.join(".config/hypha/hypha.sock")));
        for path in alternatives {
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
        paths
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CopyPreference {
    #[default]
    Ip,
    Domain,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Preferences {
    pub copy: CopyPreference,
    pub theme: ThemeMode,
    pub show_external: bool,
    pub offered_setup: bool,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    pub auto_download_updates: bool,
    pub ignored_update_version: Option<String>,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            copy: CopyPreference::default(),
            theme: ThemeMode::default(),
            show_external: true,
            offered_setup: false,
            auto_check_updates: true,
            auto_download_updates: false,
            ignored_update_version: None,
        }
    }
}

#[derive(Clone, Serialize)]
pub struct UpdateState {
    pub current_version: String,
    pub checking: bool,
    pub updating: bool,
    pub available: Option<hypha_updater::stage::CheckResult>,
    pub channel: hypha_updater::manifest::Channel,
    pub progress: Option<hypha_updater::http::DownloadProgress>,
    #[serde(skip)]
    pub cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    pub staged: Option<hypha_updater::stage::Staged>,
    pub last_checked_at: Option<u64>,
    pub error: Option<String>,
}

impl Default for UpdateState {
    fn default() -> Self {
        Self {
            current_version: env!("CARGO_PKG_VERSION").to_owned(),
            checking: false,
            updating: false,
            available: None,
            channel: Default::default(),
            progress: None,
            cancel: None,
            staged: None,
            last_checked_at: None,
            error: None,
        }
    }
}

impl UpdateState {
    pub fn actionable_version(&self, ignored: Option<&str>) -> Option<&str> {
        let info = self.available.as_ref()?;
        let version = info.manifest.version.as_str();
        (info.eligibility != hypha_updater::manifest::Eligibility::Current
            && ignored != Some(version))
        .then_some(version)
    }

    pub fn can_download(&self) -> bool {
        self.available.as_ref().is_some_and(|info| {
            info.eligibility == hypha_updater::manifest::Eligibility::Available
                && matches!(
                    info.strategy,
                    hypha_updater::strategy::UpdateStrategy::SelfReplace { .. }
                )
                && info.target().is_some()
        })
    }
}

pub fn check_for_updates_blocking() -> Result<(
    hypha_updater::stage::CheckResult,
    Option<hypha_updater::stage::Staged>,
)> {
    let cache = hypha_updater::stage::cache_dir()?;
    let preferences = hypha_updater::stage::Preferences::load(&cache)?;
    let strategy = hypha_updater::detect_strategy(&std::env::current_exe()?)?;
    let checked = hypha_updater::check(&hypha_updater::stage::CheckOptions {
        current_version: env!("CARGO_PKG_VERSION").into(),
        channel: preferences.channel,
        last_sequence: 0,
        force: false,
        strategy,
        mirrors: Vec::new(),
        manifest_urls: None,
    })?;
    let cached = (checked.eligibility == hypha_updater::manifest::Eligibility::Available)
        .then(|| hypha_updater::stage::cached(&checked, &cache))
        .flatten();
    Ok((checked, cached))
}

pub fn localize_update_error(error: &anyhow::Error, context: &str) -> String {
    let text = format!("{error:#}");
    let heading = if text.contains("was rolled back") {
        "更新失败，已自动恢复旧版本"
    } else if text.contains("rollback requires recovery") {
        "更新失败，需要管理员执行更新恢复"
    } else if text.contains("update metadata HTTP 404") {
        "当前更新通道没有可用的签名清单"
    } else if text.contains("expired") {
        "更新清单已过期"
    } else if text.contains("publication time is in the future") {
        "更新清单的发布时间晚于本机时间，请检查系统时钟"
    } else if text.contains("SHA-256") || text.contains("signature") {
        "更新文件校验失败"
    } else {
        return format!("{context} · {text}");
    };
    heading.into()
}

impl Preferences {
    pub fn load(paths: &Paths) -> Self {
        std::fs::read_to_string(paths.preferences())
            .ok()
            .and_then(|text| toml::from_str(&text).ok())
            .or_else(|| {
                std::fs::read(paths.dir().join("desktop.json"))
                    .ok()
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            })
            .unwrap_or_default()
    }

    pub fn save(&self, paths: &Paths) -> Result<()> {
        write_private(
            &paths.preferences(),
            toml::to_string_pretty(self)?.as_bytes(),
        )
    }
}

#[derive(Clone, Serialize)]
pub struct Status {
    pub network_name: String,
    pub self_id: hypha_protocol::NodeId,
    pub self_name: String,
    pub self_ip: std::net::Ipv4Addr,
    pub dns_domain: String,
    pub external_addr: Option<std::net::SocketAddr>,
    pub software_version: Option<String>,
    pub platform: Option<String>,
    pub nat_type: hypha_protocol::NatType,
    pub paused: bool,
    pub accept_routes: bool,
    pub manage_system_routes: bool,
    pub tun_name: Option<String>,
    pub accept_routes_mode: Option<AcceptRoutesMode>,
    pub advertised_routes: Vec<String>,
    pub advertise_exit_node: bool,
    pub subnet_routes: Vec<SubnetRouteStatusInfo>,
    pub active_exit_node: Option<String>,
    pub requested_exit_node: Option<String>,
    pub exit_node_status: ExitNodeStatus,
    pub exit_nodes: Vec<String>,
    pub readiness: Option<NodeReadiness>,
    pub peers: Vec<PeerStatusInfo>,
}

pub fn matches_exit_target(target: &str, name: &str, ip: std::net::Ipv4Addr) -> bool {
    target.eq_ignore_ascii_case(name) || target.parse::<std::net::Ipv4Addr>() == Ok(ip)
}

impl Status {
    pub fn domain(&self, name: &str) -> String {
        format!("{name}.{}", self.dns_domain)
    }

    pub fn requested_exit(&self) -> Option<&str> {
        if self.exit_node_status.state == ExitNodeState::Unknown {
            self.requested_exit_node
                .as_deref()
                .or(self.active_exit_node.as_deref())
        } else {
            self.requested_exit_node.as_deref()
        }
    }

    pub fn exit_target_matches(&self, target: &str, name: &str) -> bool {
        target.eq_ignore_ascii_case(name)
            || self.peers.iter().any(|peer| {
                peer.name.eq_ignore_ascii_case(name)
                    && matches_exit_target(target, &peer.name, peer.virtual_ip)
            })
    }

    pub fn exit_target_name<'a>(&'a self, target: &'a str) -> &'a str {
        self.peers
            .iter()
            .find(|peer| matches_exit_target(target, &peer.name, peer.virtual_ip))
            .map_or(target, |peer| peer.name.as_str())
    }

    pub fn exit_off(&self) -> bool {
        self.exit_node_status.state == ExitNodeState::Off
            && self.exit_node_status.remaining_split_routes.is_empty()
    }

    pub fn can_close_exit(&self) -> bool {
        self.requested_exit().is_some()
            || self.active_exit_node.is_some()
            || self.exit_node_status.state == ExitNodeState::Cleaning
            || !self.exit_node_status.remaining_split_routes.is_empty()
    }

    pub fn accept_routes_description(&self) -> &str {
        match self.accept_routes_mode {
            Some(AcceptRoutesMode::Off) => "接收远端子网路由已关闭",
            Some(AcceptRoutesMode::Unavailable) => "已请求接收远端子网路由 · 隧道当前不可用",
            Some(AcceptRoutesMode::TunnelOnly) => {
                "当前未自动添加系统路由：本机直接访问远端内网不会自动走 Hypha，如需访问请开启自动系统路由或手动将目标网段指向 Hypha 网卡。"
            }
            Some(AcceptRoutesMode::System) => "已请求接收远端子网路由 · 系统路由由后台协调",
            None if self.accept_routes => "已选接收远端子网路由 · 后台未报告生效范围",
            None => "后台未报告子网路由生效范围",
        }
    }

    pub fn exit_description(&self) -> Option<String> {
        let requested = self.requested_exit();
        let active = self.active_exit_node.as_deref();
        let status = &self.exit_node_status;
        if status.state == ExitNodeState::Cleaning
            || (status.state != ExitNodeState::Active && !status.remaining_split_routes.is_empty())
        {
            let mut text = "正在清理出口路由".to_owned();
            if !status.remaining_split_routes.is_empty() {
                text.push_str(&format!(
                    " · 剩余 {}",
                    status.remaining_split_routes.join(", ")
                ));
            }
            if let Some(node) = active {
                text.push_str(&format!(" · 剩余流量经 {node} 转发"));
            }
            return Some(text);
        }
        match status.state {
            ExitNodeState::Off => None,
            ExitNodeState::Unknown => Some(requested.map_or_else(
                || "出口生效状态未知".into(),
                |node| format!("已选出口 · {node} · 生效状态未知"),
            )),
            ExitNodeState::Active
                if self.readiness.as_ref().is_some_and(|r| r.tunnel_ready) && !self.paused =>
            {
                active.map(|node| format!("全局出口 · {node}"))
            }
            ExitNodeState::Active => Some("出口生效状态无法确认 · 隧道未就绪".into()),
            ExitNodeState::Waiting => requested.map(|node| format!("等待出口接管 · {node}")),
            ExitNodeState::Cleaning => unreachable!(),
            ExitNodeState::Failed => {
                let mut text = requested.map_or_else(
                    || "出口接管失败".into(),
                    |node| format!("已选出口 · {node} · 接管失败"),
                );
                if let Some(error) = &status.error {
                    text.push_str(&format!(" · {error}"));
                }
                Some(text)
            }
            ExitNodeState::TunnelOnly
                if self.readiness.as_ref().is_some_and(|r| r.tunnel_ready) && !self.paused =>
            {
                active.map(|node| format!("仅隧道流量使用出口 · {node}"))
            }
            ExitNodeState::TunnelOnly => Some("出口生效状态无法确认 · 隧道未就绪".into()),
        }
    }

    pub fn warning(&self) -> Option<&str> {
        if self.paused {
            return None;
        }
        let readiness = self.readiness.as_ref()?;
        if !readiness.tunnel_ready {
            Some("隧道尚未就绪")
        } else {
            readiness
                .dns_error
                .as_deref()
                .or_else(|| readiness.dns_addr.is_none().then_some("MagicDNS 未启用"))
        }
    }
}

impl TryFrom<ControlResponse> for Status {
    type Error = anyhow::Error;

    fn try_from(response: ControlResponse) -> Result<Self> {
        match response {
            ControlResponse::Status {
                network_name,
                self_id,
                self_name,
                self_ip,
                dns_domain,
                external_addr,
                software_version,
                platform,
                nat_type,
                paused,
                accept_routes,
                manage_system_routes,
                tun_name,
                accept_routes_mode,
                advertised_routes,
                advertise_exit_node,
                subnet_routes,
                active_exit_node,
                requested_exit_node,
                exit_node_status,
                exit_nodes,
                readiness,
                peers,
                ..
            } => Ok(Self {
                network_name,
                self_id,
                self_name,
                self_ip,
                dns_domain,
                external_addr,
                software_version,
                platform,
                nat_type,
                paused,
                accept_routes,
                manage_system_routes,
                tun_name,
                accept_routes_mode,
                advertised_routes: advertised_routes
                    .iter()
                    .filter(|route| {
                        hypha_router::parse_ipv4_cidr(route)
                            .is_some_and(|(_, prefix, _)| prefix > 0)
                    })
                    .cloned()
                    .collect(),
                advertise_exit_node: advertise_exit_node
                    || advertised_routes.iter().any(|r| r == "0.0.0.0/0"),
                subnet_routes,
                active_exit_node,
                requested_exit_node,
                exit_node_status,
                exit_nodes,
                readiness,
                peers,
            }),
            _ => bail!("本机服务未返回状态"),
        }
    }
}

#[derive(Clone, Default, Serialize)]
pub struct State {
    #[serde(skip)]
    pub socket: Option<PathBuf>,
    pub status: Option<Status>,
    pub mesh: Option<Box<MeshSnapshot>>,
    pub mesh_error: Option<String>,
    pub has_config: bool,
    pub can_invite: bool,
    pub has_ca_key: bool,
    pub cidr: Option<String>,
    pub cert_expires_at: Option<u64>,
    pub has_pending: bool,
    pub pending_error: Option<String>,
    pub recovery_needed: bool,
    pub initial: bool,
    pub warning: Option<String>,
}

impl State {
    pub fn update_warning(&mut self) {
        self.warning = self
            .status
            .as_ref()
            .filter(|status| !status.paused)
            .and_then(Status::warning)
            .map(str::to_owned);
    }
}

pub async fn request(socket: &Path, request: ControlRequest) -> Result<ControlResponse> {
    match send_control_request(socket, &request).await? {
        ControlResponse::Error { message } => bail!("{message}"),
        response => Ok(response),
    }
}

pub fn verified_ca_secret(config: &NodeConfig) -> Result<Option<[u8; 32]>> {
    let Some(key) = config.ca_secret()? else {
        return Ok(None);
    };
    anyhow::ensure!(
        hypha_crypto::ed25519_public_key(&key) == config.ca_pub()?,
        "本地 CA 私钥与当前网络公钥不匹配"
    );
    Ok(Some(key))
}

pub async fn query(paths: &Paths) -> State {
    query_with_mesh(paths, true).await
}

pub async fn query_with_mesh(paths: &Paths, include_mesh: bool) -> State {
    let mut state = State {
        has_config: paths.config.is_file(),
        ..State::default()
    };
    state.read_activation(paths);
    let config = NodeConfig::load(&paths.config).ok();
    state.has_ca_key = config
        .as_ref()
        .is_some_and(|config| verified_ca_secret(config).is_ok_and(|key| key.is_some()));
    state.can_invite = state.has_ca_key;
    state.cidr = config.as_ref().map(|config| config.cidr.clone());
    state.cert_expires_at = config
        .as_ref()
        .and_then(|config| config.cert().ok())
        .map(|cert| cert.expires_at);
    let configured_id = config
        .as_ref()
        .and_then(|config| config.cert().ok())
        .map(|cert| cert.node_id);
    for socket in paths.candidates() {
        let Ok(Ok(response)) = tokio::time::timeout(
            Duration::from_millis(500),
            request(&socket, ControlRequest::Status),
        )
        .await
        else {
            continue;
        };
        let Ok(status) = Status::try_from(response) else {
            continue;
        };
        if configured_id.is_some_and(|id| status.self_id != id) {
            continue;
        }
        if let Some(actual) = status
            .readiness
            .as_ref()
            .and_then(|r| r.config_path.as_ref())
        {
            if state.has_config && paths.config != *actual && !same_file(&paths.config, actual) {
                continue;
            }
        }
        if include_mesh {
            match tokio::time::timeout(
                Duration::from_secs(2),
                request(&socket, ControlRequest::MeshSnapshot { from: None }),
            )
            .await
            {
                Ok(Ok(ControlResponse::MeshSnapshot(mesh)))
                    if mesh.local_ip == status.self_ip
                        && mesh.network_name == status.network_name =>
                {
                    state.can_invite = state.has_ca_key && mesh.can_invite;
                    state.mesh = Some(mesh)
                }
                Ok(Err(error)) => {
                    state.mesh_error =
                        Some(format!("拓扑摘要不可用，请在设置中升级后台服务。{error}"))
                }
                _ => state.mesh_error = Some("暂时无法读取拓扑摘要".into()),
            }
        }
        state.socket = Some(socket);
        state.status = Some(status);
        state.update_warning();
        break;
    }
    state
}

fn same_file(left: &Path, right: &Path) -> bool {
    matches!((left.canonicalize(), right.canonicalize()), (Ok(left), Ok(right)) if left == right)
}

pub fn display_time(time: u64) -> String {
    if time == 0 {
        return "无期限".into();
    }
    i64::try_from(time)
        .ok()
        .and_then(|seconds| jiff::Timestamp::from_second(seconds).ok())
        .map(|timestamp| timestamp.to_string().replace('T', " ").replace('Z', " UTC"))
        .unwrap_or_else(|| time.to_string())
}

pub fn last_check_time(time: u64) -> String {
    match hypha_config::now_unix_secs().saturating_sub(time) {
        0..=59 => "刚刚".into(),
        seconds @ 60..=3599 => format!("{} 分钟前", seconds / 60),
        seconds @ 3600..=86399 => format!("{} 小时前", seconds / 3600),
        seconds => format!("{} 天前", seconds / 86400),
    }
}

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

fn setup_lock(path: &Path) -> Result<std::fs::File> {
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

fn ensure_can_stage(activation: &ActivationPaths<'_>) -> Result<()> {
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

async fn stage_identity(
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
    let importing = setup.config_toml.is_some();
    let mut config = if let Some(new) = setup.create {
        new.validate()?;
        let mut config = NodeConfig::init_network(
            new.network.trim().to_owned(),
            new.name,
            new.cidr,
            "0.0.0.0:51820".parse()?,
            Vec::new(),
            true,
            Some(socket.to_owned()),
        )?;
        config.dns_domain = hypha_config::normalize_dns_domain(&new.domain)?;
        config
    } else if let Some(toml) = setup.config_toml {
        toml::from_str::<NodeConfig>(&toml).context("无法读取离线 node.toml")?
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
    config.control_socket = Some(socket.to_owned());
    if !importing {
        config.accept_routes = true;
    }
    config.save(&pending).context("无法保存待启用身份")
}

pub async fn verify_system_dns(status: &Status) -> Result<()> {
    let domain = format!("{}.", status.domain(&status.self_name));
    let lookup = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host((domain.as_str(), 0)),
    )
    .await;
    if let Ok(Ok(addresses)) = lookup {
        let addresses = addresses.map(|address| address.ip()).collect::<Vec<_>>();
        if addresses.contains(&std::net::IpAddr::V4(status.self_ip)) {
            return Ok(());
        }
        if let Some(fake) = addresses.into_iter().find(|ip| match ip {
            std::net::IpAddr::V4(ip) => matches!(ip.octets(), [198, 18 | 19, _, _]),
            std::net::IpAddr::V6(_) => false,
        }) {
            bail!("{domain} 被解析为 {fake}，检测到代理 Fake-IP 冲突");
        }
    }

    Err(anyhow!("系统未能将 {domain} 解析到 {}", status.self_ip))
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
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
    std::fs::create_dir_all(paths.dir())?;
    let mut file = tempfile::NamedTempFile::new_in(paths.dir())?;
    file.write_all(&config)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(&backup)?;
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
    std::fs::remove_file(&paths.config)?;
    Ok(backup)
}

pub fn diagnostic(paths: &Paths, state: &State, redact: bool) -> String {
    let logs = logs(paths).unwrap_or_else(|error| format!("{error:#}"));
    let status = serde_json::to_string_pretty(&state.status).unwrap_or_default();
    let report = format!(
        "Hypha v{} · {}\n\n连接状态\n{status}\n\n后台日志\n{logs}",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pending_identity_can_be_replaced_or_discarded_after_recovery() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths {
            config: root.path().join("node.toml"),
            explicit_socket: None,
        };
        let activation = ActivationPaths(&paths.config);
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
        let old = make_config("running");
        let mut pending = make_config("expired");
        let replacement = make_config("replacement");
        let mut cert = pending.cert().unwrap();
        cert.expires_at = now_unix_secs() - 1;
        hypha_crypto::sign_node_cert(&pending.ca_secret().unwrap().unwrap(), &mut cert);
        pending.cert_b64 = hypha_config::encode_cert_b64(&cert).unwrap();
        old.save(&paths.config).unwrap();
        std::fs::write(activation.backup(), b"original backup").unwrap();
        pending.save(&activation.pending()).unwrap();
        let mut state = State::default();
        state.read_activation(&paths);
        assert!(state
            .pending_error
            .as_deref()
            .unwrap()
            .contains("证书已过期"));

        let input = |toml| SetupInput {
            input: None,
            name: None,
            create: None,
            config_toml: Some(toml),
            use_saved: false,
            switching: false,
            recover: false,
        };
        let socket = root.path().join("hypha.sock");
        std::fs::write(activation.journal(), b"recovery record").unwrap();
        assert!(discard_pending(&paths).is_err());
        assert!(stage_identity(
            &activation,
            input(toml::to_string(&replacement).unwrap()),
            &socket
        )
        .await
        .is_err());
        assert_eq!(
            NodeConfig::load(&activation.pending()).unwrap().cert_b64,
            pending.cert_b64
        );
        assert_eq!(
            std::fs::read(activation.journal()).unwrap(),
            b"recovery record"
        );
        std::fs::remove_file(activation.journal()).unwrap();

        let mut broken = replacement.clone();
        broken.x25519_secret_hex = old.x25519_secret_hex;
        assert!(stage_identity(
            &activation,
            input(toml::to_string(&broken).unwrap()),
            &socket
        )
        .await
        .is_err());
        assert_eq!(
            NodeConfig::load(&activation.pending()).unwrap().cert_b64,
            pending.cert_b64
        );
        stage_identity(
            &activation,
            input(toml::to_string(&replacement).unwrap()),
            &socket,
        )
        .await
        .unwrap();
        state.read_activation(&paths);
        assert!(state.has_pending && state.pending_error.is_none());
        assert_eq!(
            NodeConfig::load(&activation.pending()).unwrap().cert_b64,
            replacement.cert_b64
        );
        discard_pending(&paths).unwrap();
        assert!(!activation.pending().exists());
        assert_eq!(
            NodeConfig::load(&paths.config).unwrap().cert_b64,
            old.cert_b64
        );
        assert_eq!(
            std::fs::read(activation.backup()).unwrap(),
            b"original backup"
        );
    }

    #[test]
    fn exit_selection_resolves_names_case_insensitively_and_legacy_ip_targets() {
        let response: ControlResponse = serde_json::from_value(json!({"Status": {
            "network_name": "test", "self_id": 1, "self_name": "admin", "self_ip": "100.64.0.1",
            "listen_addr": "127.0.0.1:51820", "external_addr": null, "is_relay": false, "dns_domain": "hypha",
            "peers": [{"node_id": 2, "name": "gateway", "virtual_ip": "100.64.0.2", "is_relay": false,
                "direct_addr": null, "next_hop": null, "path": [], "rtt_ms": null, "session_established": false, "last_seen_secs_ago": 0}]
        }})).unwrap();
        let status = Status::try_from(response).unwrap();
        assert!(status.exit_target_matches("GATEWAY", "gateway"));
        assert!(status.exit_target_matches("100.64.0.2", "Gateway"));
        assert!(!status.exit_target_matches("100.64.0.7", "gateway"));
        assert_eq!(status.exit_target_name("100.64.0.2"), "gateway");
        assert_eq!(status.exit_target_name("GATEWAY"), "gateway");
    }

    #[test]
    fn exit_description_distinguishes_requested_and_effective_routes() {
        let response: ControlResponse = serde_json::from_value(json!({"Status": {
            "network_name": "mesh", "self_id": 1, "self_name": "local", "self_ip": "100.64.0.1",
            "listen_addr": "127.0.0.1:51820", "is_relay": false, "dns_domain": "hypha", "peers": [],
            "active_exit_node": "old", "requested_exit_node": "new",
            "exit_node_status": {"state": "cleaning", "remaining_split_routes": ["0.0.0.0/1"], "error": null}
        }})).unwrap();
        let mut status = Status::try_from(response).unwrap();
        assert_eq!(status.requested_exit(), Some("new"));
        assert_eq!(
            status.exit_description().as_deref(),
            Some("正在清理出口路由 · 剩余 0.0.0.0/1 · 剩余流量经 old 转发")
        );
        assert!(!status.exit_off());
        assert!(status.can_close_exit());

        status.active_exit_node = None;
        status.exit_node_status.remaining_split_routes.clear();
        status.exit_node_status.state = ExitNodeState::Failed;
        status.exit_node_status.error = Some("系统路由不可用".into());
        assert_eq!(status.requested_exit(), Some("new"));
        assert_eq!(
            status.exit_description().as_deref(),
            Some("已选出口 · new · 接管失败 · 系统路由不可用")
        );

        status.exit_node_status.state = ExitNodeState::Waiting;
        assert_eq!(
            status.exit_description().as_deref(),
            Some("等待出口接管 · new")
        );
        status.exit_node_status.state = ExitNodeState::Unknown;
        assert!(status.exit_description().unwrap().contains("生效状态未知"));

        status.requested_exit_node = None;
        status.exit_node_status.state = ExitNodeState::Off;
        assert_eq!(status.requested_exit(), None);
        assert_eq!(status.exit_description(), None);
        assert!(status.exit_off());
        assert!(!status.can_close_exit());
    }

    #[test]
    fn previews_signed_invites_and_blocks_expired_tokens() {
        let config = NodeConfig::init_network(
            "test network".into(),
            "relay".into(),
            hypha_config::DEFAULT_CIDR.into(),
            "127.0.0.1:51820".parse().unwrap(),
            vec![],
            true,
            None,
        )
        .unwrap();
        let cert = config.cert().unwrap();
        let addr = config.listen_addr;
        let mut invite = InviteToken {
            network_name: config.network_name.clone(),
            cidr: config.cidr.clone(),
            invite_id: 1,
            bootstrap_addrs: vec![addr],
            inviter_id: cert.node_id,
            inviter_cert: cert,
            assigned_ip: "100.64.0.2".parse().unwrap(),
            cidr_prefix: 10,
            node_name: "laptop".into(),
            is_relay: false,
            shared_secret: [33; 32],
            ca_pub: config.ca_pub().unwrap(),
            expires_at: now_unix_secs() + 600,
            signature: vec![],
            tcp_bootstrap_addrs: vec![],
        };
        let ca = config.ca_secret().unwrap().unwrap();
        hypha_crypto::sign_invite_token(&ca, &mut invite);
        let metadata = preview(&invite.to_token_string().unwrap()).unwrap();
        assert_eq!(metadata["network"], "test network");
        assert_eq!(metadata["ip"], "100.64.0.2");
        assert_eq!(metadata["tcp"], false);

        invite.tcp_bootstrap_addrs.push(addr);
        invite.expires_at = now_unix_secs() - 1;
        hypha_crypto::sign_invite_token(&ca, &mut invite);
        let token = invite.to_token_string().unwrap();
        for cli in ["hyphactl", "hyphactl.exe", "hypha", "hypha.exe"] {
            let metadata = preview(&format!("{cli} join '{token}' --name laptop")).unwrap();
            assert_eq!(metadata["expired"], true);
            assert_eq!(metadata["tcp"], true);
            assert!(metadata.get("shared_secret").is_none());
        }

        invite.node_name = "tampered".into();
        assert!(preview(&invite.to_token_string().unwrap()).is_err());
    }
}
