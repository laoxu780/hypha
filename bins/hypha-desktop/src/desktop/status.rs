use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use hypha_client::send_control_request;
use hypha_config::{ProfileId, ProfileStore};
use hypha_protocol::{
    AcceptRoutesMode, ControlRequest, ControlResponse, ExitNodeState, ExitNodeStatus, MeshSnapshot,
    NodeReadiness, PeerStatusInfo, ProfileStatus, SubnetRouteStatusInfo,
};
use serde::Serialize;

use super::{security::verified_ca_secret, Paths};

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
    pub profiles: Vec<ProfileStatus>,
    pub profiles_supported: bool,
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
    let response = send_control_request(socket, &request).await?;
    match response {
        ControlResponse::ProfileConflict {
            kind,
            profile,
            conflicting_profile,
            resource,
            existing_resource,
            ..
        } => {
            use hypha_protocol::ProfileConflictKind::*;
            let reason = match kind {
                Cidr => format!("网段 {resource} 与 {existing_resource} 重叠"),
                DnsDomain => format!("MagicDNS 后缀 {resource} 已被使用"),
                UdpPort => format!("UDP 监听地址 {resource} 与 {existing_resource} 冲突"),
                TcpPort => format!("TCP 监听地址 {resource} 与 {existing_resource} 冲突"),
                ExitNode => "只能有一个网络使用默认出口，请先关闭另一个网络的出口".into(),
            };
            bail!("网络「{profile}」与「{conflicting_profile}」冲突：{reason}");
        }
        ControlResponse::Error { message } => bail!("{message}"),
        response => Ok(response),
    }
}

pub async fn query(paths: &Paths) -> State {
    query_profile(paths, None, true).await
}

pub async fn remove_profile(
    paths: &Paths,
    socket: Option<PathBuf>,
    id: &ProfileId,
) -> Result<State> {
    anyhow::ensure!(!id.is_default(), "默认网络不能通过此操作删除");
    let mut candidates = paths.candidates();
    if let Some(socket) = socket {
        candidates.retain(|candidate| candidate != &socket);
        candidates.insert(0, socket);
    }
    for socket in candidates {
        let request = ControlRequest::RemoveProfile {
            profile: id.to_string(),
        };
        match send_control_request(&socket, &request).await {
            Ok(ControlResponse::Ok { .. }) => return Ok(query(paths).await),
            Ok(response) => bail!(
                "后台拒绝删除网络「{id}」：{}",
                response
                    .error_message()
                    .unwrap_or("后台返回了无法识别的结果")
            ),
            Err(error)
                if error.downcast_ref::<std::io::Error>().is_some_and(|error| {
                    matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    )
                }) =>
            {
                continue
            }
            Err(error) => return Err(error.context(format!("无法确认网络「{id}」已删除"))),
        }
    }
    ProfileStore::new(paths.config.clone())
        .remove(id)
        .map_err(|error| error.context(format!("无法删除网络「{id}」的本地配置")))?;
    Ok(query(paths).await)
}

#[cfg(test)]
mod profile_tests {
    use super::*;
    use hypha_config::NodeConfig;

    fn saved_profiles(dir: &Path) -> (Paths, ProfileStore, ProfileId) {
        let paths = Paths {
            config: dir.join("node.toml"),
            explicit_socket: Some(dir.join("hypha.sock")),
        };
        let config = NodeConfig::init_network(
            "mesh".into(),
            "laptop".into(),
            hypha_config::DEFAULT_CIDR.into(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
            false,
            None,
        )
        .unwrap();
        config.save_new(&paths.config).unwrap();
        let store = ProfileStore::new(paths.config.clone());
        let id = ProfileId::new("office").unwrap();
        store.add(&id, &config).unwrap();
        (paths, store, id)
    }

    #[tokio::test]
    async fn offline_remove_preserves_default_and_refreshes_profile_list() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, store, id) = saved_profiles(dir.path());
        let default = std::fs::read(&paths.config).unwrap();
        assert!(remove_profile(&paths, None, &ProfileId::default())
            .await
            .is_err());
        let refreshed = remove_profile(&paths, None, &id).await.unwrap();
        assert!(!store.path(&id).exists());
        assert_eq!(std::fs::read(&paths.config).unwrap(), default);
        assert!(refreshed.has_config);
        assert_eq!(refreshed.profiles.len(), 1);
        assert_eq!(refreshed.profiles[0].profile, hypha_config::DEFAULT_PROFILE);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connected_daemon_rejection_preserves_file_and_success_uses_ipc() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let dir = tempfile::tempdir().unwrap();
        let (paths, store, id) = saved_profiles(dir.path());
        let listener = tokio::net::UnixListener::bind(paths.socket()).unwrap();
        let daemon_store = store.clone();
        let daemon_id = id.clone();
        let daemon = tokio::spawn(async move {
            for active in [true, false] {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert!(
                    matches!(serde_json::from_str(&line).unwrap(), ControlRequest::RemoveProfile { profile } if profile == daemon_id.as_str())
                );
                let response = if active {
                    ControlResponse::Error {
                        message: "profile is active".into(),
                    }
                } else {
                    daemon_store.remove(&daemon_id).unwrap();
                    ControlResponse::Ok {
                        message: "profile removed".into(),
                    }
                };
                let response = format!("{}\n", serde_json::to_string(&response).unwrap());
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let result = remove_profile(&paths, Some(paths.socket()), &id).await;
        assert!(
            matches!(result, Err(ref error) if error.to_string().contains("profile is active"))
        );
        assert!(store.path(&id).is_file());
        let refreshed = remove_profile(&paths, Some(paths.socket()), &id)
            .await
            .unwrap();
        daemon.await.unwrap();
        assert!(!store.path(&id).exists());
        assert_eq!(refreshed.profiles.len(), 1);
        assert!(refreshed.has_config);
    }
}

pub async fn query_profile(paths: &Paths, profile: Option<&str>, include_mesh: bool) -> State {
    let store = ProfileStore::new(paths.config.clone());
    let id = profile
        .and_then(|name| ProfileId::new(name).ok())
        .unwrap_or_default();
    let selected_config = store.path(&id);
    let profile = (!id.is_default()).then_some(id.as_str());
    let mut state = State {
        has_config: selected_config.is_file(),
        ..State::default()
    };
    if id.is_default() {
        state.read_activation(paths);
    }
    state.profiles = store
        .ids()
        .unwrap_or_default()
        .into_iter()
        .map(|id| {
            let config = store.load(&id).ok();
            ProfileStatus {
                profile: id.to_string(),
                active: false,
                reconnecting: false,
                network_name: config.as_ref().map(|cfg| cfg.network_name.clone()),
                cidr: config.as_ref().map(|cfg| cfg.cidr.clone()),
                dns_domain: config.map(|cfg| cfg.dns_domain),
                status: None,
                error: None,
            }
        })
        .collect();
    let config = store.load(&id).ok();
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
        if let Ok(Ok(ControlResponse::Profiles { profiles })) = tokio::time::timeout(
            Duration::from_millis(400),
            request(&socket, ControlRequest::ListProfiles),
        )
        .await
        {
            let selected = profiles.iter().find(|item| item.profile == id.as_str());
            if state.has_config && selected.is_none() {
                continue;
            }
            let active = selected.is_some_and(|item| item.active);
            state.profiles_supported = true;
            state.profiles = profiles;
            if !active {
                state.socket = Some(socket);
                break;
            }
        } else if profile.is_some() {
            continue;
        }
        let Ok(Ok(response)) = tokio::time::timeout(
            Duration::from_millis(500),
            request(&socket, ControlRequest::Status.for_profile(profile)),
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
            if state.has_config && !hypha_config::same_path(&selected_config, actual) {
                continue;
            }
        }
        if include_mesh {
            match tokio::time::timeout(
                Duration::from_secs(2),
                request(
                    &socket,
                    ControlRequest::MeshSnapshot { from: None }.for_profile(profile),
                ),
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

pub fn display_time(time: u64) -> String {
    if time == 0 {
        return "无期限".into();
    }
    hypha_config::format_unix_timestamp(time)
        .replace('T', " ")
        .replace('Z', " UTC")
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
