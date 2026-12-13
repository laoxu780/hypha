use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context, Result};
use hypha_client::send_control_request;
use hypha_config::{now_unix_secs, NodeConfig};
use hypha_protocol::{
    ControlRequest, ControlResponse, ExitNodeState, ExitNodeStatus, InviteToken, MeshSnapshot,
    NodeReadiness, PeerStatusInfo, SubnetRouteStatusInfo,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::platform;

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
        self.dir().join("desktop.json")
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

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CopyPreference {
    #[default]
    Ip,
    Domain,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Preferences {
    pub copy: CopyPreference,
    pub offered_setup: bool,
}

impl Preferences {
    pub fn load(paths: &Paths) -> Self {
        std::fs::read(paths.preferences())
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, paths: &Paths) -> Result<()> {
        write_private(&paths.preferences(), &serde_json::to_vec_pretty(self)?)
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
    pub paused: bool,
    pub accept_routes: bool,
    pub advertised_routes: Vec<String>,
    pub subnet_routes: Vec<SubnetRouteStatusInfo>,
    pub active_exit_node: Option<String>,
    pub requested_exit_node: Option<String>,
    pub exit_node_status: ExitNodeStatus,
    pub exit_nodes: Vec<String>,
    pub readiness: Option<NodeReadiness>,
    pub peers: Vec<PeerStatusInfo>,
}

impl Status {
    pub fn domain(&self, name: &str) -> String {
        format!("{name}.{}", self.dns_domain)
    }

    pub fn requested_exit(&self) -> Option<&str> {
        if self.exit_node_status.state == ExitNodeState::Unknown {
            self.active_exit_node.as_deref()
        } else {
            self.requested_exit_node.as_deref()
        }
    }

    pub fn exit_description(&self) -> Option<String> {
        let requested = self.requested_exit();
        let active = self.active_exit_node.as_deref();
        let status = &self.exit_node_status;
        match status.state {
            ExitNodeState::Off => None,
            ExitNodeState::Unknown => active.map(|node| format!("出口节点 · {node}")),
            ExitNodeState::Active => active.map(|node| format!("全局出口 · {node}")),
            ExitNodeState::Waiting => requested.map(|node| format!("等待出口接管 · {node}")),
            ExitNodeState::Cleaning => Some(match active {
                Some(node) => format!("正在清理出口路由 · 仍经 {node} 转发"),
                None => "正在清理出口路由".into(),
            }),
            ExitNodeState::Failed => Some(
                status
                    .error
                    .clone()
                    .unwrap_or_else(|| "出口节点接管失败".into()),
            ),
            ExitNodeState::TunnelOnly => active.map(|node| format!("隧道出口 · {node}")),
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
                paused,
                accept_routes,
                advertised_routes,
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
                paused,
                accept_routes,
                advertised_routes,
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

#[derive(Default, Serialize)]
pub struct State {
    #[serde(skip)]
    pub socket: Option<PathBuf>,
    pub status: Option<Status>,
    pub mesh: Option<Box<MeshSnapshot>>,
    pub mesh_error: Option<String>,
    pub has_config: bool,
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

pub async fn query(paths: &Paths) -> State {
    let mut state = State {
        has_config: paths.config.is_file(),
        ..State::default()
    };
    let configured_id = NodeConfig::load(&paths.config)
        .ok()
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
        match tokio::time::timeout(
            Duration::from_secs(2),
            request(&socket, ControlRequest::MeshSnapshot { from: None }),
        )
        .await
        {
            Ok(Ok(ControlResponse::MeshSnapshot(mesh)))
                if mesh.local_ip == status.self_ip && mesh.network_name == status.network_name =>
            {
                state.mesh = Some(mesh)
            }
            Ok(Err(error)) => {
                state.mesh_error = Some(format!("拓扑摘要不可用，请在设置中升级后台服务。{error}"))
            }
            _ => state.mesh_error = Some("暂时无法读取拓扑摘要".into()),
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

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Ready,
    OpenMain,
    OpenSetup {
        switching: bool,
    },
    Hide,
    Copy {
        text: String,
    },
    Pause {
        paused: bool,
    },
    AcceptRoutes {
        enabled: bool,
    },
    AdvertiseRoutes {
        routes: Vec<String>,
    },
    ExitNode {
        target: Option<String>,
    },
    Invite {
        name: String,
        ip: Option<std::net::Ipv4Addr>,
        relay: bool,
        hours: u64,
        replace: bool,
    },
    View {
        from: Option<String>,
    },
    Matrix,
    Ping {
        target: String,
    },
    RemotePing {
        from: String,
        to: String,
    },
    Acl {
        policy_b64: String,
    },
    Autostart {
        enabled: bool,
    },
    CopyPreference {
        preference: CopyPreference,
    },
    Folder,
    Logs {
        copy: bool,
    },
    Preview {
        input: String,
    },
    Setup {
        input: Option<String>,
        name: Option<String>,
        config_toml: Option<String>,
        use_saved: bool,
    },
    Upgrade,
}

impl Action {
    pub fn control_request(self) -> Result<ControlRequest> {
        Ok(match self {
            Self::Pause { paused } => ControlRequest::SetPaused { paused },
            Self::AcceptRoutes { enabled } => ControlRequest::SetAcceptRoutes { enabled },
            Self::AdvertiseRoutes { routes } => {
                for route in &routes {
                    ensure!(
                        hypha_router::parse_ipv4_cidr(route)
                            .is_some_and(|(_, prefix, _)| prefix > 0),
                        "无效的 IPv4 子网 CIDR：{route}"
                    );
                }
                ControlRequest::SetAdvertiseRoutes { routes }
            }
            Self::ExitNode { target } => ControlRequest::SetExitNode { target },
            Self::Invite {
                name,
                ip,
                relay,
                hours,
                replace,
            } => {
                let name = name.trim().to_owned();
                validate_name(&name)?;
                ensure!((1..=720).contains(&hours), "有效期须在 1 至 720 小时之间");
                ControlRequest::CreateInvite {
                    name,
                    ip,
                    is_relay: relay,
                    ttl_secs: hours * 3600,
                    replace,
                }
            }
            Self::View { from } => ControlRequest::MeshSnapshot { from },
            Self::Matrix => ControlRequest::MeshMatrix,
            Self::Ping { target } => ControlRequest::Ping { target, count: 3 },
            Self::RemotePing { from, to } => ControlRequest::RemotePing { from, to, count: 3 },
            Self::Acl { policy_b64 } => ControlRequest::ApplyAcl {
                policy_b64: policy_b64.trim().to_owned(),
            },
            _ => bail!("未支持的本机操作"),
        })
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
    let mut words = input.split_whitespace();
    let first = words.next().context("请粘贴邀请码")?;
    let token = if first == "hypha" || first == "hypha.exe" {
        ensure!(words.next() == Some("join"), "请粘贴 hypha join 命令");
        words.next().context("join 命令中缺少邀请码")?
    } else {
        first
    };
    Ok(InviteToken::from_token_string(
        token.trim_matches(['\'', '"']),
    )?)
}

fn validate_name(name: &str) -> Result<()> {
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
    pub use_saved: bool,
    pub switching: bool,
}

pub async fn setup_service(
    paths: &Paths,
    setup: SetupInput,
    progress: impl Fn(u8),
) -> Result<Status> {
    let hypha =
        platform::find_sibling_binary("hypha").context("找不到同目录下的 hypha 管理工具")?;
    let hyphad =
        platform::find_sibling_binary("hyphad").context("找不到同目录下的 hyphad 后台程序")?;
    let config_path = paths.config.clone();
    let socket = std::path::absolute(paths.socket())?;

    if !setup.use_saved {
        ensure!(
            setup.switching || !config_path.is_file(),
            "已有配置，请从「切换网络」导入新配置，或使用已保存配置"
        );
        let importing = setup.config_toml.is_some();
        let mut config = if let Some(toml) = setup.config_toml {
            let config: NodeConfig = toml::from_str(&toml).context("无法读取离线 node.toml")?;
            config.x25519_secret()?;
            config.ed25519_secret()?;
            config.ca_secret()?;
            config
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
        hypha_crypto::verify_node_cert(&config.ca_pub()?, &config.cert()?, now_unix_secs())?;
        config.dns_domain = hypha_config::normalize_dns_domain(&config.dns_domain)?;
        config.control_socket = Some(socket.clone());
        if !importing {
            config.accept_routes = true;
        }
        if config_path.is_file() {
            ensure!(
                setup.switching,
                "node.toml 已由另一进程创建，请使用已保存配置"
            );
            let bytes = std::fs::read(&config_path).context("无法读取旧配置进行备份")?;
            let backup = config_path.with_file_name("node.toml.bak");
            write_private(&backup, &bytes).context("无法备份旧配置")?;
        }
        config.save(&config_path).context("无法写入 node.toml")?;
    }

    let config = NodeConfig::load(&config_path)?;
    let expected = config.cert()?;
    progress(1);
    let install_config = config_path.clone();
    let install_socket = socket.clone();
    tokio::task::spawn_blocking(move || {
        platform::install_service_elevated(&hypha, &hyphad, &install_config, &install_socket)
    })
    .await??;

    progress(2);
    let mut status = tokio::time::timeout(Duration::from_secs(22), async {
        loop {
            let response = tokio::time::timeout(
                Duration::from_millis(600),
                request(&socket, ControlRequest::Status),
            )
            .await;
            if let Ok(Ok(response @ ControlResponse::Status { self_id, .. })) = response {
                if self_id == expected.node_id {
                    let status = Status::try_from(response)?;
                    if status
                        .readiness
                        .as_ref()
                        .is_some_and(|ready| ready.tunnel_ready)
                    {
                        return Ok::<_, anyhow::Error>(status);
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .context("等待新配置的隧道就绪超时，请查看后台日志")??;
    if status.warning().is_none() {
        if let Err(error) = verify_system_dns(&status).await {
            if let Some(ready) = &mut status.readiness {
                ready.dns_error = Some(error.to_string());
            }
        }
    }
    Ok(status)
}

pub async fn verify_system_dns(status: &Status) -> Result<()> {
    let domain = format!("{}.", status.domain(&status.self_name));
    let lookup = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host((domain.as_str(), 0)),
    )
    .await;
    if let Ok(Ok(mut addresses)) = lookup {
        if addresses.any(|address| address.ip() == std::net::IpAddr::V4(status.self_ip)) {
            return Ok(());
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

#[cfg(test)]
mod tests {
    use super::*;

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
            Some("正在清理出口路由 · 仍经 old 转发")
        );

        status.active_exit_node = None;
        status.exit_node_status.state = ExitNodeState::Failed;
        status.exit_node_status.error = Some("系统路由不可用".into());
        assert_eq!(status.requested_exit(), Some("new"));
        assert_eq!(status.exit_description().as_deref(), Some("系统路由不可用"));

        status.requested_exit_node = None;
        status.exit_node_status.state = ExitNodeState::Off;
        assert_eq!(status.requested_exit(), None);
        assert_eq!(status.exit_description(), None);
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
        let command = format!(
            "hypha join '{}' --name laptop",
            invite.to_token_string().unwrap()
        );
        let metadata = preview(&command).unwrap();
        assert_eq!(metadata["expired"], true);
        assert_eq!(metadata["tcp"], true);
        assert!(metadata.get("shared_secret").is_none());

        invite.node_name = "tampered".into();
        assert!(preview(&invite.to_token_string().unwrap()).is_err());
    }
}
