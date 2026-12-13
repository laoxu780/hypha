#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod console_server;
mod icon;
mod platform;

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use clap::Parser;
use hypha_client::{send_control_request, wait_for_daemon};
use hypha_config::{default_config_dir, NodeConfig};
use hypha_protocol::{
    ControlRequest, ControlResponse, ExitNodeState, ExitNodeStatus, NodeId, NodeReadiness,
    PeerStatusInfo, SubnetRouteStatusInfo,
};
use tao::event::Event;
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tray_icon::menu::{
    CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu,
};
use tray_icon::{TrayIcon, TrayIconBuilder};

#[cfg(target_os = "macos")]
use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};

use crate::console_server::spawn_embedded_console;
use crate::icon::{build_tray_icon, TrayVisualState};
use crate::platform::{
    copy_to_clipboard, find_sibling_binary, install_service_elevated, is_autostart_enabled, notify,
    open_folder, open_url, prompt_confirm_bootstrap, prompt_invite_token, run_join_token,
    set_autostart,
};

#[derive(Parser, Debug)]
#[command(
    name = "hypha-tray",
    version,
    about = "Hypha Mesh VPN native system tray / menu bar client"
)]
struct Args {
    /// Path to node config file (default: ~/.config/hypha/node.toml)
    #[arg(long)]
    config: Option<PathBuf>,

    /// Explicit path to local daemon IPC socket/endpoint file
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Optional fallback Mesh Access Point URL for the Web Console (e.g. http://100.64.0.1:8081)
    #[arg(long)]
    endpoint: Option<String>,
}

#[derive(Debug, Clone)]
struct DaemonSnapshot {
    network_name: String,
    self_name: String,
    self_ip: Ipv4Addr,
    dns_domain: String,
    paused: bool,
    readiness: Option<NodeReadiness>,
    accept_routes: bool,
    advertised_routes: Vec<String>,
    peers: Vec<PeerStatusInfo>,
    subnet_routes: Vec<SubnetRouteStatusInfo>,
    api_addr: Option<SocketAddr>,
    active_exit_node: Option<String>,
    requested_exit_node: Option<String>,
    exit_node_status: ExitNodeStatus,
    exit_nodes: Vec<String>,
}

#[derive(Debug, Clone)]
enum TrayState {
    Online(DaemonSnapshot),
    Offline { has_config: bool },
}

impl TrayState {
    fn visual_state(&self) -> TrayVisualState {
        match self {
            TrayState::Offline { .. } => TrayVisualState::Disconnected,
            TrayState::Online(s) => {
                if s.paused
                    || s.readiness
                        .as_ref()
                        .is_some_and(|state| !state.tunnel_ready)
                {
                    TrayVisualState::Disconnected
                } else if s.peers.is_empty() || s.peers.iter().any(|p| p.direct_addr.is_some()) {
                    TrayVisualState::ConnectedDirect
                } else {
                    TrayVisualState::ConnectedRelay
                }
            }
        }
    }

    /// Structural-only fingerprint: ignores RTT, online/direct status, and checkbox flips
    /// so those can be updated IN-PLACE via `MenuItem::set_text` / `set_checked` without
    /// ever replacing the NSMenu (which would forcibly dismiss an open popup menu on macOS!).
    fn structural_fingerprint(&self) -> String {
        match self {
            TrayState::Offline { has_config } => format!("offline:{has_config}"),
            TrayState::Online(s) => {
                let mut fp = format!(
                    "online:{}:{}:{}:{}:{:?}",
                    s.network_name, s.self_name, s.self_ip, s.dns_domain, s.advertised_routes
                );
                for p in &s.peers {
                    fp.push_str(&format!("|p:{}:{}:{}", p.node_id, p.name, p.virtual_ip));
                }
                for sub in &s.subnet_routes {
                    fp.push_str(&format!("|s:{}:{}", sub.cidr, sub.gateway_name));
                }
                fp.push_str(&format!("|en:{:?}", s.exit_nodes));
                fp
            }
        }
    }
}

/// Live references to menu items so text/checked states update smoothly IN-PLACE
/// without calling `tray.set_menu(...)` (preventing macOS menu dismissal while browsing).
struct LiveMenuHandles {
    status_item: Option<MenuItem>,
    toggle_item: Option<MenuItem>,
    devices_sub: Option<Submenu>,
    peer_items: HashMap<NodeId, MenuItem>,
    accept_chk: Option<CheckMenuItem>,
    subnet_items: HashMap<String, MenuItem>,
    exit_sub: Option<Submenu>,
    exit_off_chk: Option<CheckMenuItem>,
    exit_node_chks: HashMap<String, CheckMenuItem>,
    autostart_chk: CheckMenuItem,
}

impl LiveMenuHandles {
    fn update_in_place(
        &self,
        state: &TrayState,
        autostart: bool,
        actions: &mut HashMap<MenuId, TrayAction>,
    ) {
        self.autostart_chk.set_checked(autostart);
        actions.insert(
            self.autostart_chk.id().clone(),
            TrayAction::ToggleAutostart { enable: !autostart },
        );

        let TrayState::Online(s) = state else {
            return;
        };

        if let Some(item) = &self.status_item {
            item.set_text(format_status_header(s));
        }
        if let Some(item) = &self.toggle_item {
            item.set_text(if s.paused {
                "▶ 连接 Hypha Mesh"
            } else {
                "⏸ 断开 Hypha Mesh"
            });
            actions.insert(
                item.id().clone(),
                TrayAction::TogglePause { pause: !s.paused },
            );
        }
        if let Some(sub) = &self.devices_sub {
            sub.set_text(format_devices_title(s));
        }
        for p in &s.peers {
            if let Some(item) = self.peer_items.get(&p.node_id) {
                item.set_text(format_peer_label(p));
            }
        }
        if let Some(chk) = &self.accept_chk {
            chk.set_checked(s.accept_routes);
            actions.insert(
                chk.id().clone(),
                TrayAction::ToggleAcceptRoutes {
                    enable: !s.accept_routes,
                },
            );
        }
        for sr in &s.subnet_routes {
            if let Some(item) = self.subnet_items.get(&sr.cidr) {
                item.set_text(format_subnet_label(sr));
            }
        }
        if let Some(sub) = &self.exit_sub {
            sub.set_text(format_exit_title(s));
        }
        if let Some(off_chk) = &self.exit_off_chk {
            off_chk.set_checked(
                s.exit_node_status.state != ExitNodeState::Unknown
                    && s.requested_exit_node.is_none(),
            );
        }
        for (name, chk) in &self.exit_node_chks {
            chk.set_checked(s.exit_requested(name));
        }
    }
}

#[derive(Debug, Clone)]
enum TrayAction {
    TogglePause { pause: bool },
    ToggleAcceptRoutes { enable: bool },
    SetExitNode { target: Option<String> },
    ToggleAutostart { enable: bool },
    BootstrapService,
    JoinWithToken,
    CopyText { value: String, label: String },
    OpenConsole,
    OpenConfigDir,
    Quit,
}

#[derive(Debug)]
enum UserEvent {
    StateUpdated(TrayState),
    MenuClicked(MenuId),
    ExitRequestFailed(String),
}

fn candidate_sockets(explicit_socket: Option<&PathBuf>, config_path: &PathBuf) -> Vec<PathBuf> {
    let mut list = Vec::new();
    if let Some(s) = explicit_socket {
        list.push(s.clone());
    }
    if let Ok(cfg) = NodeConfig::load(config_path) {
        if let Some(s) = cfg.control_socket {
            if !list.contains(&s) {
                list.push(s);
            }
        }
    }
    let default_sock = default_config_dir().join("hypha.sock");
    if !list.contains(&default_sock) {
        list.push(default_sock);
    }
    #[cfg(unix)]
    {
        if let Some(home) = dirs::home_dir() {
            let dot_cfg_sock = home.join(".config/hypha/hypha.sock");
            if !list.contains(&dot_cfg_sock) {
                list.push(dot_cfg_sock);
            }
        }
        for sys_sock in [
            PathBuf::from("/var/run/hypha.sock"),
            PathBuf::from("/run/hypha/hypha.sock"),
        ] {
            if !list.contains(&sys_sock) {
                list.push(sys_sock);
            }
        }
    }
    list
}

async fn query_daemon_status(
    candidates: &[PathBuf],
    config_path: &PathBuf,
) -> (Option<PathBuf>, TrayState) {
    for sock in candidates {
        if let Ok(Ok(ControlResponse::Status {
            network_name,
            self_id: _,
            self_name,
            self_ip,
            listen_addr: _,
            external_addr: _,
            is_relay: _,
            dns_domain,
            peers,
            paused,
            accept_routes,
            advertised_routes,
            subnet_routes,
            api_addr,
            active_exit_node,
            requested_exit_node,
            exit_node_status,
            exit_nodes,
            readiness,
        })) = tokio::time::timeout(
            Duration::from_millis(500),
            send_control_request(sock, &ControlRequest::Status),
        )
        .await
        {
            if config_path.exists() {
                if let Some(actual) = readiness
                    .as_ref()
                    .and_then(|state| state.config_path.as_ref())
                {
                    if config_path.canonicalize().ok().as_ref()
                        != actual.canonicalize().ok().as_ref()
                    {
                        continue;
                    }
                }
            }
            return (
                Some(sock.clone()),
                TrayState::Online(DaemonSnapshot {
                    network_name,
                    self_name,
                    self_ip,
                    dns_domain,
                    paused,
                    readiness,
                    accept_routes,
                    advertised_routes,
                    peers,
                    subnet_routes,
                    api_addr,
                    active_exit_node,
                    requested_exit_node,
                    exit_node_status,
                    exit_nodes,
                }),
            );
        }
    }
    (
        None,
        TrayState::Offline {
            has_config: config_path.exists(),
        },
    )
}

fn pick_access_point_url(state: &TrayState, explicit_endpoint: Option<&str>) -> String {
    if let Some(ep) = explicit_endpoint {
        if !ep.trim().is_empty() {
            return ep.trim().trim_end_matches('/').to_string();
        }
    }
    if let TrayState::Online(s) = state {
        if let Some(api) = s.api_addr {
            let host = if api.ip().is_unspecified() {
                "127.0.0.1".to_string()
            } else {
                api.ip().to_string()
            };
            return format!("http://{host}:{}", api.port());
        }
        if let Some(relay) = s.peers.iter().find(|p| p.is_relay) {
            return format!("http://{}:8081", relay.virtual_ip);
        }
    }
    "http://100.64.0.1:8081".to_string()
}

fn format_status_header(s: &DaemonSnapshot) -> String {
    let status = match &s.readiness {
        _ if s.paused => "○ 已断开",
        Some(state) if !state.tunnel_ready => "○ 服务运行中 · 隧道未启用",
        Some(state) if state.dns_error.is_some() => "● 已连接 · MagicDNS 不可用",
        _ => "● 已连接",
    };
    format!(
        "{status} · {} ({}) · {}",
        s.self_name, s.self_ip, s.network_name
    )
}

fn format_devices_title(s: &DaemonSnapshot) -> String {
    let online_peers = s
        .peers
        .iter()
        .filter(|p| p.direct_addr.is_some() || !p.path.is_empty())
        .count();
    let direct_peers = s.peers.iter().filter(|p| p.direct_addr.is_some()).count();
    format!(
        "我的设备 ({}/{} 在线 · {} 直连)",
        online_peers,
        s.peers.len(),
        direct_peers
    )
}

fn format_peer_label(p: &PeerStatusInfo) -> String {
    let (dot, mode) = if p.direct_addr.is_some() {
        ("🟢", format!("Direct {}ms", p.rtt_ms.unwrap_or(0)))
    } else if !p.path.is_empty() {
        ("🟡", format!("Relay ~{}ms", p.rtt_ms.unwrap_or(0)))
    } else {
        ("⚪", "离线".to_string())
    };
    format!("{dot} {}  ·  {}  [{}]", p.name, p.virtual_ip, mode)
}

fn format_subnet_label(sr: &SubnetRouteStatusInfo) -> String {
    let link = if sr.direct { "Direct" } else { "Relay" };
    format!(
        "🌐 {}  via {}  [{} {}ms]",
        sr.cidr, sr.gateway_name, link, sr.rtt_ms
    )
}

fn format_exit_title(s: &DaemonSnapshot) -> String {
    let requested = s.requested_exit_node.as_deref().unwrap_or("关闭");
    let active = s.active_exit_node.as_deref().unwrap_or("无");
    match s.exit_node_status.state {
        ExitNodeState::Unknown => "🌍 出口节点（系统状态未知）".into(),
        ExitNodeState::Off => "🌍 出口节点（已关闭）".into(),
        ExitNodeState::Waiting => format!("🌍 出口节点 {requested}（等待接管）"),
        ExitNodeState::Active => format!("🌍 出口节点 {active}（IPv4 全局转发中）"),
        ExitNodeState::Cleaning => {
            let remaining = &s.exit_node_status.remaining_split_routes;
            if remaining.is_empty() {
                format!("🌍 出口节点（请求 {requested}，清理旁路中）")
            } else {
                format!(
                    "🌍 出口节点（请求 {requested}，当前 {active}，清理 {}）",
                    remaining.join(", ")
                )
            }
        }
        ExitNodeState::Failed => {
            let error = s.exit_node_status.error.as_deref().unwrap_or("接管失败");
            format!("🌍 出口节点 {requested}（{error}）")
        }
        ExitNodeState::TunnelOnly => format!("🌍 出口节点 {active}（仅 TUN 转发）"),
    }
}

impl DaemonSnapshot {
    fn exit_requested(&self, name: &str) -> bool {
        let Some(requested) = self.requested_exit_node.as_deref() else {
            return false;
        };
        let domain = format!(".{}", self.dns_domain.trim_matches('.').to_lowercase());
        let requested = requested.trim_end_matches('.').to_lowercase();
        let host = requested.strip_suffix(&domain).unwrap_or(&requested);
        host.eq_ignore_ascii_case(name)
            || self.peers.iter().any(|peer| {
                peer.name.eq_ignore_ascii_case(name)
                    && host.parse::<Ipv4Addr>() == Ok(peer.virtual_ip)
            })
    }
}

fn exit_notification(
    previous: Option<&(ExitNodeState, Option<String>)>,
    current: &DaemonSnapshot,
) -> Option<String> {
    let (state, active) = previous?;
    let next = current.exit_node_status.state;
    if *state == next && active == &current.active_exit_node {
        return None;
    }
    match next {
        ExitNodeState::Active => current
            .active_exit_node
            .as_deref()
            .map(|name| format!("IPv4 全局转发已启用，出口节点 {name}")),
        ExitNodeState::Off if matches!(state, ExitNodeState::Active | ExitNodeState::Cleaning) => {
            Some("Hypha 出口路由已撤回，恢复直连上网".into())
        }
        ExitNodeState::Failed => current.exit_node_status.error.clone(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_notifications_follow_confirmed_system_routes() {
        use ExitNodeState::*;
        let mut snapshot = DaemonSnapshot {
            network_name: String::new(),
            self_name: String::new(),
            self_ip: Ipv4Addr::UNSPECIFIED,
            dns_domain: String::new(),
            paused: false,
            readiness: None,
            accept_routes: false,
            advertised_routes: vec![],
            peers: vec![],
            subnet_routes: vec![],
            api_addr: None,
            active_exit_node: None,
            requested_exit_node: Some("new".into()),
            exit_node_status: ExitNodeStatus {
                state: Waiting,
                ..Default::default()
            },
            exit_nodes: vec![],
        };
        let off = (Off, None);
        assert!(exit_notification(Some(&off), &snapshot).is_none());
        let waiting = (Waiting, None);
        snapshot.exit_node_status.state = Failed;
        snapshot.exit_node_status.error = Some("bypass failed".into());
        assert_eq!(
            exit_notification(Some(&waiting), &snapshot).as_deref(),
            Some("bypass failed")
        );
        assert!(!format_exit_title(&snapshot).contains("全局转发中"));

        let active = (Active, Some("old".into()));
        snapshot.active_exit_node = active.1.clone();
        snapshot.exit_node_status.state = Cleaning;
        snapshot
            .exit_node_status
            .remaining_split_routes
            .push("0.0.0.0/1".into());
        assert!(format_exit_title(&snapshot).contains("请求 new，当前 old"));
        assert!(exit_notification(Some(&active), &snapshot).is_none());
        let cleaning = (Cleaning, snapshot.active_exit_node.clone());

        snapshot.active_exit_node = Some("new".into());
        snapshot.exit_node_status.state = Active;
        assert!(exit_notification(Some(&cleaning), &snapshot)
            .unwrap()
            .contains("出口节点 new"));
        snapshot.active_exit_node = None;
        snapshot.requested_exit_node = None;
        snapshot.exit_node_status.state = Off;
        snapshot.exit_node_status.remaining_split_routes.clear();
        assert!(exit_notification(Some(&cleaning), &snapshot)
            .unwrap()
            .contains("恢复直连"));
    }
}

fn trigger_bootstrap_flow(
    config_path: PathBuf,
    socket_path: PathBuf,
    refresh_tx: tokio::sync::mpsc::UnboundedSender<()>,
    join: bool,
) {
    std::thread::spawn(move || {
        let Some(hypha_bin) = find_sibling_binary("hypha") else {
            notify("Hypha Mesh", "未找到内置 hypha 程序，请确认安装包完整");
            return;
        };
        let Some(hyphad_bin) = find_sibling_binary("hyphad") else {
            notify("Hypha Mesh", "未找到内置 hyphad 程序，请确认安装包完整");
            return;
        };

        if join || !config_path.exists() {
            let Some(token) = prompt_invite_token() else {
                return;
            };
            if let Err(error) = run_join_token(&config_path, &socket_path, &token) {
                notify("Hypha 入网失败", &error.to_string());
                return;
            }
        }

        if let Err(error) =
            install_service_elevated(&hypha_bin, &hyphad_bin, &config_path, &socket_path)
        {
            let message = error.to_string();
            if !message.is_empty() && !message.contains("User canceled") {
                notify("Hypha 服务启用失败", &message);
            }
            let _ = refresh_tx.send(());
            return;
        }
        let readiness = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(anyhow::Error::from)
            .and_then(|runtime| {
                runtime.block_on(wait_for_daemon(&socket_path, Duration::from_secs(8)))
            });
        match readiness {
            Ok(ControlResponse::Status {
                readiness: Some(state),
                ..
            }) if state.tunnel_ready => {
                let _ = set_autostart(true);
                if let Some(error) = state.dns_error {
                    notify("Hypha 隧道已连接，MagicDNS 不可用", &error);
                } else {
                    notify("Hypha Mesh", "隧道已连接");
                }
            }
            Ok(_) => notify("Hypha Mesh", "后台服务已响应，请在状态菜单检查隧道"),
            Err(error) => notify("Hypha 隧道未就绪", &error.to_string()),
        }
        let _ = refresh_tx.send(());
    });
}

fn build_menu(
    state: &TrayState,
    autostart: bool,
) -> (Menu, HashMap<MenuId, TrayAction>, LiveMenuHandles) {
    let menu = Menu::new();
    let mut actions = HashMap::new();
    let mut status_item = None;
    let mut toggle_item = None;
    let mut devices_sub_handle = None;
    let mut peer_items = HashMap::new();
    let mut accept_chk_handle = None;
    let mut subnet_items = HashMap::new();
    let mut exit_sub_handle = None;
    let mut exit_off_chk_handle = None;
    let mut exit_node_chks = HashMap::new();

    match state {
        TrayState::Offline { has_config } => {
            let header = MenuItem::new("⚪ Hypha 尚未连接", false, None);
            let _ = menu.append(&header);

            if *has_config {
                let btn = MenuItem::new("⚡ 一键启用并连接 Hypha（自动配置服务）", true, None);
                actions.insert(btn.id().clone(), TrayAction::BootstrapService);
                let _ = menu.append(&btn);
            } else {
                let join_btn = MenuItem::new("🔑 粘贴邀请码加入 Mesh 并连接...", true, None);
                actions.insert(join_btn.id().clone(), TrayAction::JoinWithToken);
                let _ = menu.append(&join_btn);
            }
        }
        TrayState::Online(s) => {
            let st_item = MenuItem::new(format_status_header(s), false, None);
            let _ = menu.append(&st_item);
            status_item = Some(st_item);

            let toggle_label = if s.paused {
                "▶ 连接 Hypha Mesh"
            } else {
                "⏸ 断开 Hypha Mesh"
            };
            let t_item = MenuItem::new(toggle_label, true, None);
            actions.insert(
                t_item.id().clone(),
                TrayAction::TogglePause { pause: !s.paused },
            );
            let _ = menu.append(&t_item);
            toggle_item = Some(t_item);

            let copy_ip = MenuItem::new(
                format!(
                    "📋 复制本机 IP: {}  ({}.{})",
                    s.self_ip, s.self_name, s.dns_domain
                ),
                true,
                None,
            );
            actions.insert(
                copy_ip.id().clone(),
                TrayAction::CopyText {
                    value: s.self_ip.to_string(),
                    label: format!("{} ({})", s.self_name, s.self_ip),
                },
            );
            let _ = menu.append(&copy_ip);

            let _ = menu.append(&PredefinedMenuItem::separator());

            // Devices submenu (Tailscale-style click-to-copy!)
            let devices_sub = Submenu::new(format_devices_title(s), true);
            if s.peers.is_empty() {
                let _ = devices_sub.append(&MenuItem::new("暂无其他节点", false, None));
            } else {
                for p in &s.peers {
                    let item = MenuItem::new(format_peer_label(p), true, None);
                    actions.insert(
                        item.id().clone(),
                        TrayAction::CopyText {
                            value: p.virtual_ip.to_string(),
                            label: format!("{} ({})", p.name, p.virtual_ip),
                        },
                    );
                    let _ = devices_sub.append(&item);
                    peer_items.insert(p.node_id, item);
                }
            }
            let _ = menu.append(&devices_sub);
            devices_sub_handle = Some(devices_sub);

            // Subnet Router submenu
            let sub_title = if s.subnet_routes.is_empty() {
                "局域网子网路由 (Subnet Router)".to_string()
            } else {
                format!("局域网子网路由 ({} 条可用)", s.subnet_routes.len())
            };
            let subnet_sub = Submenu::new(sub_title, true);
            let accept_chk = CheckMenuItem::new(
                "接收远端局域网路由 (Accept Routes)",
                true,
                s.accept_routes,
                None,
            );
            actions.insert(
                accept_chk.id().clone(),
                TrayAction::ToggleAcceptRoutes {
                    enable: !s.accept_routes,
                },
            );
            let _ = subnet_sub.append(&accept_chk);
            accept_chk_handle = Some(accept_chk);

            if !s.advertised_routes.is_empty() {
                let _ = subnet_sub.append(&PredefinedMenuItem::separator());
                let _ = subnet_sub.append(&MenuItem::new(
                    format!("本机通告: {}", s.advertised_routes.join(", ")),
                    false,
                    None,
                ));
            }
            if !s.subnet_routes.is_empty() {
                let _ = subnet_sub.append(&PredefinedMenuItem::separator());
                for sr in &s.subnet_routes {
                    let item = MenuItem::new(format_subnet_label(sr), true, None);
                    actions.insert(
                        item.id().clone(),
                        TrayAction::CopyText {
                            value: sr.cidr.clone(),
                            label: sr.cidr.clone(),
                        },
                    );
                    let _ = subnet_sub.append(&item);
                    subnet_items.insert(sr.cidr.clone(), item);
                }
            }
            let _ = menu.append(&subnet_sub);

            // Exit Node submenu
            let exit_sub = Submenu::new(format_exit_title(s), true);
            let off_chk = CheckMenuItem::new(
                "关闭出口节点",
                true,
                s.exit_node_status.state != ExitNodeState::Unknown
                    && s.requested_exit_node.is_none(),
                None,
            );
            actions.insert(
                off_chk.id().clone(),
                TrayAction::SetExitNode { target: None },
            );
            let _ = exit_sub.append(&off_chk);
            exit_off_chk_handle = Some(off_chk);

            if !s.exit_nodes.is_empty() {
                let _ = exit_sub.append(&PredefinedMenuItem::separator());
                for en_name in &s.exit_nodes {
                    let chk = CheckMenuItem::new(
                        format!("🚀 经由 {en_name} 访问公网"),
                        true,
                        s.exit_requested(en_name),
                        None,
                    );
                    actions.insert(
                        chk.id().clone(),
                        TrayAction::SetExitNode {
                            target: Some(en_name.clone()),
                        },
                    );
                    let _ = exit_sub.append(&chk);
                    exit_node_chks.insert(en_name.clone(), chk);
                }
            }
            let _ = menu.append(&exit_sub);
            exit_sub_handle = Some(exit_sub);
        }
    }

    let _ = menu.append(&PredefinedMenuItem::separator());

    let console_item = MenuItem::new("🌐 打开全网拓扑控制台 (Web Console)", true, None);
    actions.insert(console_item.id().clone(), TrayAction::OpenConsole);
    let _ = menu.append(&console_item);

    let join_item = MenuItem::new("🔑 粘贴邀请码加入 / 切换网络...", true, None);
    actions.insert(join_item.id().clone(), TrayAction::JoinWithToken);
    let _ = menu.append(&join_item);

    let autostart_chk = CheckMenuItem::new("开机自动启动托盘图标", true, autostart, None);
    actions.insert(
        autostart_chk.id().clone(),
        TrayAction::ToggleAutostart { enable: !autostart },
    );
    let _ = menu.append(&autostart_chk);

    let upgrade_srv = MenuItem::new("🔄 更新 / 重装后台服务（升级引擎）", true, None);
    actions.insert(upgrade_srv.id().clone(), TrayAction::BootstrapService);
    let _ = menu.append(&upgrade_srv);

    let cfg_item = MenuItem::new("📁 打开配置目录 (node.toml)", true, None);
    actions.insert(cfg_item.id().clone(), TrayAction::OpenConfigDir);
    let _ = menu.append(&cfg_item);

    let _ = menu.append(&PredefinedMenuItem::separator());

    let quit_item = MenuItem::new("退出托盘图标 (后台 VPN 保持运行)", true, None);
    actions.insert(quit_item.id().clone(), TrayAction::Quit);
    let _ = menu.append(&quit_item);

    let handles = LiveMenuHandles {
        status_item,
        toggle_item,
        devices_sub: devices_sub_handle,
        peer_items,
        accept_chk: accept_chk_handle,
        subnet_items,
        exit_sub: exit_sub_handle,
        exit_off_chk: exit_off_chk_handle,
        exit_node_chks,
        autostart_chk,
    };

    (menu, actions, handles)
}

fn tooltip_for_state(state: &TrayState) -> String {
    match state {
        TrayState::Offline { .. } => "Hypha Mesh VPN — 点击一键连接".into(),
        TrayState::Online(s) => {
            if s.paused
                || s.readiness
                    .as_ref()
                    .is_some_and(|state| !state.tunnel_ready || state.dns_error.is_some())
            {
                format_status_header(s)
            } else {
                let online = s
                    .peers
                    .iter()
                    .filter(|p| p.direct_addr.is_some() || !p.path.is_empty())
                    .count();
                format!(
                    "Hypha — {} ({}) · {} 台在线",
                    s.self_name, s.self_ip, online
                )
            }
        }
    }
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let config_dir = default_config_dir();
    let config_path = args
        .config
        .clone()
        .unwrap_or_else(|| config_dir.join("node.toml"));
    let existing_config = NodeConfig::load(&config_path).ok();
    let default_socket_path =
        hypha_config::resolve_socket_path(args.socket.clone(), existing_config.as_ref());

    let rt = Arc::new(tokio::runtime::Runtime::new()?);

    let ap_url = Arc::new(RwLock::new(
        args.endpoint
            .clone()
            .unwrap_or_else(|| "http://100.64.0.1:8081".to_string()),
    ));
    let console_url = rt.block_on(spawn_embedded_console(ap_url.clone()))?;

    let active_socket: Arc<RwLock<Option<PathBuf>>> = Arc::new(RwLock::new(None));
    let (refresh_tx, mut refresh_rx) = tokio::sync::mpsc::unbounded_channel::<()>();

    #[cfg(target_os = "macos")]
    let mut event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    #[cfg(not(target_os = "macos"))]
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();

    #[cfg(target_os = "macos")]
    {
        event_loop.set_activation_policy(ActivationPolicy::Accessory);
    }

    let proxy = event_loop.create_proxy();

    let menu_proxy = proxy.clone();
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        let _ = menu_proxy.send_event(UserEvent::MenuClicked(event.id));
    }));

    // Background daemon polling loop + Tailscale-style first-launch auto-bootstrap
    {
        let rt_bg = rt.clone();
        let explicit_socket = args.socket.clone();
        let explicit_endpoint = args.endpoint.clone();
        let cfg_path = config_path.clone();
        let def_sock = default_socket_path.clone();
        let active_sock_bg = active_socket.clone();
        let ap_url_bg = ap_url.clone();
        let poll_proxy = proxy.clone();
        let tx_boot = refresh_tx.clone();

        rt_bg.spawn(async move {
            let mut first_poll = true;
            let mut ticker = tokio::time::interval(Duration::from_secs(3));
            loop {
                tokio::select! {
                    _ = ticker.tick() => {}
                    Some(()) = refresh_rx.recv() => {}
                }
                let candidates = candidate_sockets(explicit_socket.as_ref(), &cfg_path);
                let (found_sock, state) = query_daemon_status(&candidates, &cfg_path).await;
                if let Ok(mut guard) = active_sock_bg.write() {
                    *guard = found_sock;
                }
                let next_ap = pick_access_point_url(&state, explicit_endpoint.as_deref());
                if let Ok(mut guard) = ap_url_bg.write() {
                    *guard = next_ap;
                }
                let is_offline = matches!(state, TrayState::Offline { .. });
                let _ = poll_proxy.send_event(UserEvent::StateUpdated(state));

                if first_poll && is_offline {
                    let cfg_clone = cfg_path.clone();
                    let sock_clone = def_sock.clone();
                    let tx_clone = tx_boot.clone();
                    std::thread::spawn(move || {
                        if cfg_clone.exists() {
                            if prompt_confirm_bootstrap() {
                                trigger_bootstrap_flow(cfg_clone, sock_clone, tx_clone, false);
                            }
                        } else {
                            trigger_bootstrap_flow(cfg_clone, sock_clone, tx_clone, true);
                        }
                    });
                }
                first_poll = false;
            }
        });
    }

    let mut autostart = is_autostart_enabled();
    let initial_state = TrayState::Offline {
        has_config: config_path.exists(),
    };
    let mut current_fp = initial_state.structural_fingerprint();
    let mut current_visual = initial_state.visual_state();
    let mut current_tooltip = tooltip_for_state(&initial_state);
    let mut previous_exit_state = None;
    let (initial_menu, mut actions, mut handles) = build_menu(&initial_state, autostart);

    let mut tray_opt: Option<TrayIcon> = Some(
        TrayIconBuilder::new()
            .with_tooltip(&current_tooltip)
            .with_icon(build_tray_icon(current_visual))
            .with_menu(Box::new(initial_menu))
            .build()?,
    );

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        if let Event::UserEvent(user_event) = event {
            match user_event {
                UserEvent::StateUpdated(new_state) => {
                    if let TrayState::Online(s) = &new_state {
                        if let Some(message) = exit_notification(previous_exit_state.as_ref(), s) {
                            notify("Hypha Exit Node", &message);
                        }
                        previous_exit_state =
                            Some((s.exit_node_status.state, s.active_exit_node.clone()));
                    } else {
                        previous_exit_state = None;
                    }
                    let new_fp = new_state.structural_fingerprint();
                    let new_visual = new_state.visual_state();
                    let new_tooltip = tooltip_for_state(&new_state);
                    if let Some(tray) = tray_opt.as_ref() {
                        if new_visual != current_visual {
                            let _ = tray.set_icon(Some(build_tray_icon(new_visual)));
                            current_visual = new_visual;
                        }
                        if new_tooltip != current_tooltip {
                            let _ = tray.set_tooltip(Some(&new_tooltip));
                            current_tooltip = new_tooltip;
                        }
                        if new_fp != current_fp {
                            let (menu, new_actions, new_handles) =
                                build_menu(&new_state, autostart);
                            tray.set_menu(Some(Box::new(menu)));
                            actions = new_actions;
                            handles = new_handles;
                            current_fp = new_fp;
                        } else {
                            // Update RTT, status, and checkboxes IN-PLACE without replacing NSMenu!
                            handles.update_in_place(&new_state, autostart, &mut actions);
                        }
                    }
                }
                UserEvent::ExitRequestFailed(error) => notify("Hypha Exit Node", &error),
                UserEvent::MenuClicked(id) => {
                    let Some(action) = actions.get(&id).cloned() else {
                        return;
                    };
                    match action {
                        TrayAction::CopyText { value, label } => {
                            copy_to_clipboard(&value);
                            notify("Hypha Mesh", &format!("已复制到剪贴板: {label}"));
                        }
                        TrayAction::BootstrapService => {
                            trigger_bootstrap_flow(
                                config_path.clone(),
                                default_socket_path.clone(),
                                refresh_tx.clone(),
                                false,
                            );
                        }
                        TrayAction::JoinWithToken => {
                            trigger_bootstrap_flow(
                                config_path.clone(),
                                default_socket_path.clone(),
                                refresh_tx.clone(),
                                true,
                            );
                        }
                        TrayAction::ToggleAutostart { enable } => {
                            if set_autostart(enable).is_ok() {
                                autostart = enable;
                                notify(
                                    "Hypha Mesh",
                                    if enable {
                                        "已开启开机自动启动托盘"
                                    } else {
                                        "已关闭开机自动启动托盘"
                                    },
                                );
                                let _ = refresh_tx.send(());
                            }
                        }
                        TrayAction::TogglePause { pause } => {
                            let sock_opt = active_socket.read().ok().and_then(|g| g.clone());
                            if let Some(sock) = sock_opt {
                                let tx = refresh_tx.clone();
                                rt.spawn(async move {
                                    let _ = send_control_request(
                                        &sock,
                                        &ControlRequest::SetPaused { paused: pause },
                                    )
                                    .await;
                                    let _ = tx.send(());
                                });
                                notify(
                                    "Hypha Mesh",
                                    if pause {
                                        "已断开 Mesh 连接"
                                    } else {
                                        "正在重新连接 Mesh..."
                                    },
                                );
                            }
                        }
                        TrayAction::ToggleAcceptRoutes { enable } => {
                            let sock_opt = active_socket.read().ok().and_then(|g| g.clone());
                            if let Some(sock) = sock_opt {
                                let tx = refresh_tx.clone();
                                rt.spawn(async move {
                                    let _ = send_control_request(
                                        &sock,
                                        &ControlRequest::SetAcceptRoutes { enabled: enable },
                                    )
                                    .await;
                                    let _ = tx.send(());
                                });
                            }
                        }
                        TrayAction::SetExitNode { target } => {
                            let sock_opt = active_socket.read().ok().and_then(|g| g.clone());
                            if let Some(sock) = sock_opt {
                                let tx = refresh_tx.clone();
                                let notify_proxy = proxy.clone();
                                rt.spawn(async move {
                                    let result = send_control_request(
                                        &sock,
                                        &ControlRequest::SetExitNode { target },
                                    )
                                    .await;
                                    let error = match result {
                                        Ok(ControlResponse::Ok { .. }) => None,
                                        Ok(ControlResponse::Error { message }) => Some(message),
                                        Ok(other) => Some(format!("意外的守护进程响应 {other:?}")),
                                        Err(error) => Some(error.to_string()),
                                    };
                                    if let Some(error) = error {
                                        let _ = notify_proxy
                                            .send_event(UserEvent::ExitRequestFailed(error));
                                    }
                                    let _ = tx.send(());
                                });
                            }
                        }
                        TrayAction::OpenConsole => {
                            open_url(&console_url);
                        }
                        TrayAction::OpenConfigDir => {
                            let dir = config_path
                                .parent()
                                .map(PathBuf::from)
                                .unwrap_or_else(|| config_dir.clone());
                            open_folder(&dir);
                        }
                        TrayAction::Quit => {
                            tray_opt.take();
                            *control_flow = ControlFlow::Exit;
                        }
                    }
                }
            }
        }
    });
}
