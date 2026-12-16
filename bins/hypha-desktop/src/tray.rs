#[cfg(not(target_os = "macos"))]
use std::collections::HashMap;

use anyhow::Result;
use hypha_protocol::ControlRequest;
#[cfg(not(target_os = "macos"))]
use tray_icon::menu::{IsMenuItem, Menu, MenuId, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{TrayIcon, TrayIconBuilder};

#[cfg(not(target_os = "macos"))]
use crate::desktop::{matches_exit_target, CopyPreference};
use crate::desktop::{Preferences, State, Status, UpdateState};
use crate::icon::{build_tray_icon, TrayVisualState};

#[derive(Clone)]
pub enum TrayAction {
    Open,
    Repair,
    Setup,
    Copy(String),
    #[cfg(not(target_os = "macos"))]
    Invite,
    Diagnostics,
    Change(ControlRequest),
    #[cfg(not(target_os = "macos"))]
    CheckUpdate,
    OpenUpdate,
    Quit,
}

pub struct Tray {
    icon: TrayIcon,
    visual: TrayVisualState,
    update_badge: bool,
    #[cfg(not(target_os = "macos"))]
    menu: NativeMenu,
}

#[cfg(not(target_os = "macos"))]
struct NativeMenu {
    menu: Menu,
    invite: MenuItem,
    fix_visible: bool,
    invite_visible: bool,
    status: MenuItem,
    fix: MenuItem,
    open: MenuItem,
    pause: MenuItem,
    ip: MenuItem,
    domain: MenuItem,
    devices: Submenu,
    exits: Submenu,
    subnets: Submenu,
    update_item: MenuItem,
    actions: HashMap<MenuId, TrayAction>,
    peers: Vec<Row>,
    exit_rows: Vec<Row>,
    subnet_rows: Vec<Row>,
}

#[cfg(not(target_os = "macos"))]
struct Row {
    key: String,
    title: String,
    action: Option<TrayAction>,
    enabled: bool,
    item: MenuItem,
}

#[cfg(not(target_os = "macos"))]
impl Row {
    fn new(key: String, title: String, action: Option<TrayAction>, enabled: bool) -> Self {
        let item = MenuItem::new(&title, enabled, None);
        Self {
            key,
            title,
            action,
            enabled,
            item,
        }
    }
}

impl Tray {
    pub fn new() -> Result<Self> {
        let visual = TrayVisualState::PausedOrOffline;
        let builder = TrayIconBuilder::new()
            .with_tooltip("Hypha · 正在连接后台服务")
            .with_icon(build_tray_icon(visual, false));
        #[cfg(not(target_os = "macos"))]
        let (builder, menu) = {
            let menu = NativeMenu::new()?;
            (
                builder
                    .with_menu_on_left_click(false)
                    .with_menu(Box::new(menu.menu.clone())),
                menu,
            )
        };
        Ok(Self {
            icon: builder.build()?,
            visual,
            update_badge: false,
            #[cfg(not(target_os = "macos"))]
            menu,
        })
    }

    #[cfg(not(target_os = "macos"))]
    pub fn action(&self, id: &MenuId) -> Option<TrayAction> {
        self.menu.actions.get(id).cloned()
    }

    pub fn update(
        &mut self,
        state: &State,
        preferences: &Preferences,
        working: bool,
        update: &UpdateState,
    ) {
        let (visual, mut description) = appearance(state, working);
        if state.recovery_needed {
            description.push_str(" · 上次切换待恢复");
        } else if state.has_pending {
            description.push_str(" · 新身份待启用");
        }
        let update_badge = update
            .actionable_version(preferences.ignored_update_version.as_deref())
            .is_some();
        if self.visual != visual || self.update_badge != update_badge {
            let _ = self
                .icon
                .set_icon(Some(build_tray_icon(visual, update_badge)));
            self.visual = visual;
            self.update_badge = update_badge;
        }
        let _ = self.icon.set_tooltip(Some(&description));
        #[cfg(not(target_os = "macos"))]
        self.menu
            .update(state, preferences, working, update, &description);
    }
}

#[cfg(not(target_os = "macos"))]
impl NativeMenu {
    fn new() -> Result<Self> {
        let menu = Menu::new();
        let status = MenuItem::new("正在连接后台服务…", false, None);
        let fix = MenuItem::new("查看异常与修复…", true, None);
        let pause = MenuItem::new("暂停连接", false, None);
        let ip = MenuItem::new("复制虚拟 IP", false, None);
        let domain = MenuItem::new("复制 MagicDNS 域名", false, None);
        let devices = Submenu::new("我的设备", false);
        let exits = Submenu::new("出口节点", false);
        let subnets = Submenu::new("局域网子网路由", false);
        let open = MenuItem::new("打开 Hypha 主界面…", true, None);
        let invite = MenuItem::new("邀请设备…", true, None);
        let diagnostics = MenuItem::new("复制诊断包", true, None);
        let update_item = MenuItem::new("检查更新…", true, None);
        let quit = MenuItem::new("退出托盘（后台连接继续）", true, None);
        menu.append_items(&[
            &status,
            &pause,
            &PredefinedMenuItem::separator(),
            &ip,
            &domain,
            &PredefinedMenuItem::separator(),
            &devices,
            &exits,
            &subnets,
            &PredefinedMenuItem::separator(),
            &open,
            &diagnostics,
            &update_item,
            &quit,
        ])?;
        let actions = HashMap::from([
            (open.id().clone(), TrayAction::Open),
            (update_item.id().clone(), TrayAction::CheckUpdate),
            (quit.id().clone(), TrayAction::Quit),
            (invite.id().clone(), TrayAction::Invite),
            (diagnostics.id().clone(), TrayAction::Diagnostics),
        ]);
        Ok(Self {
            menu,
            invite,
            fix_visible: false,
            invite_visible: false,
            status,
            fix,
            open,
            pause,
            ip,
            domain,
            devices,
            exits,
            subnets,
            update_item,
            actions,
            peers: vec![],
            exit_rows: vec![],
            subnet_rows: vec![],
        })
    }

    fn update_visibility(&mut self, show_fix: bool, show_invite: bool) {
        self.fix_visible =
            self.set_visible_after(&self.fix, &self.status, self.fix_visible, show_fix);
        self.invite_visible =
            self.set_visible_after(&self.invite, &self.open, self.invite_visible, show_invite);
    }

    fn set_visible_after(
        &self,
        item: &MenuItem,
        anchor: &MenuItem,
        visible: bool,
        show: bool,
    ) -> bool {
        if visible == show {
            return visible;
        }
        if show {
            self.menu
                .items()
                .iter()
                .position(|item| item.id() == anchor.id())
                .is_some_and(|index| self.menu.insert(item, index + 1).is_ok())
        } else {
            self.menu.remove(item).is_err()
        }
    }

    fn update(
        &mut self,
        state: &State,
        preferences: &Preferences,
        working: bool,
        update: &UpdateState,
        description: &str,
    ) {
        let ignored_version = preferences.ignored_update_version.as_deref();
        let copy = preferences.copy;
        if update.updating {
            self.update_item.set_text("正在更新 Hypha…");
            self.update_item.set_enabled(false);
        } else if update.checking {
            self.update_item.set_text("正在检查更新…");
            self.update_item.set_enabled(false);
        } else if let Some(version) = update.actionable_version(ignored_version) {
            self.update_item
                .set_text(format!("发现新版本 v{version} — 前往更新…"));
            self.update_item.set_enabled(!working);
            self.actions
                .insert(self.update_item.id().clone(), TrayAction::OpenUpdate);
        } else {
            self.update_item.set_text("检查更新…");
            self.update_item.set_enabled(!working);
            self.actions
                .insert(self.update_item.id().clone(), TrayAction::CheckUpdate);
        }
        self.update_visibility(needs_repair(state), state.can_invite);
        self.fix.set_enabled(!working);
        self.invite.set_enabled(!working);
        self.status.set_text(compact(description, 52));
        let repair = state.status.is_some() || state.has_config;
        self.fix.set_text(if state.recovery_needed {
            "恢复上次切换…"
        } else if state.has_pending {
            "启用已保存的新身份…"
        } else if repair {
            "查看异常与修复…"
        } else {
            "加入 Hypha 网络…"
        });
        self.actions.insert(
            self.fix.id().clone(),
            if state.has_pending || state.recovery_needed {
                TrayAction::Setup
            } else if repair {
                TrayAction::Repair
            } else {
                TrayAction::Setup
            },
        );
        self.pause.set_enabled(!working && state.status.is_some());
        self.devices.set_enabled(
            state
                .status
                .as_ref()
                .is_some_and(|status| !status.peers.is_empty()),
        );
        self.exits.set_enabled(state.status.is_some());
        self.subnets.set_enabled(state.status.is_some());
        let Some(status) = &state.status else {
            set_copy(&mut self.actions, &self.ip, "复制本机 IP", None);
            set_copy(&mut self.actions, &self.domain, "复制本机域名", None);
            self.actions.remove(self.pause.id());
            return;
        };
        self.pause.set_text(if status.paused {
            "恢复连接"
        } else {
            "暂停连接"
        });
        self.actions.insert(
            self.pause.id().clone(),
            TrayAction::Change(ControlRequest::SetPaused {
                paused: !status.paused,
            }),
        );
        let domain = status.domain(&status.self_name);
        set_copy(
            &mut self.actions,
            &self.ip,
            "复制本机 IP",
            Some(status.self_ip.to_string()),
        );
        set_copy(
            &mut self.actions,
            &self.domain,
            "复制本机域名",
            Some(domain),
        );

        let mut peers: Vec<_> = status.peers.iter().collect();
        peers.sort_by_key(|peer| (link_rank(peer), peer.name.to_lowercase(), peer.virtual_ip));
        let mut rows = Vec::new();
        for peer in peers.iter().take(15) {
            let detail = link_text(peer);
            let value = match copy {
                CopyPreference::Ip => peer.virtual_ip.to_string(),
                CopyPreference::Domain => status.domain(&peer.name),
            };
            let title = compact(&format!("{} · {} · {detail}", peer.name, value), 48);
            rows.push((
                peer.node_id.to_string(),
                title,
                Some(TrayAction::Copy(value)),
                true,
            ));
        }
        if peers.len() > 15 {
            rows.push((
                "all".into(),
                format!("在主界面查看全部 {} 台设备…", peers.len()),
                Some(TrayAction::Open),
                true,
            ));
        }
        self.devices
            .set_text(format!("我的设备 · {} 台在线", online_peer_count(status)));
        sync_rows(&self.devices, &mut self.peers, rows, &mut self.actions);

        let requested = status.requested_exit();
        self.exits.set_text(format!(
            "出口 · {}",
            compact(
                requested.map_or("直接上网", |target| status.exit_target_name(target)),
                18
            )
        ));
        let mut rows = vec![(
            "off".into(),
            if status.exit_off() {
                "✓ 直接上网".into()
            } else {
                "关闭出口".into()
            },
            Some(TrayAction::Change(ControlRequest::SetExitNode {
                target: None,
            })),
            !working && status.can_close_exit(),
        )];
        if let Some(detail) = status.exit_description() {
            rows.insert(0, ("status".into(), compact(&detail, 40), None, false));
        }
        for peer in peers.into_iter().filter(|peer| {
            peer.is_exit_node
                || status
                    .exit_nodes
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(&peer.name))
        }) {
            let selected = requested
                .is_some_and(|target| matches_exit_target(target, &peer.name, peer.virtual_ip));
            let title = format!(
                "{} {} · {}",
                if selected { '✓' } else { ' ' },
                peer.name,
                link_text(peer)
            );
            rows.push((
                peer.node_id.to_string(),
                title,
                Some(TrayAction::Change(ControlRequest::SetExitNode {
                    target: Some(peer.name.clone()),
                })),
                !working && !selected && link_rank(peer) < 2,
            ));
        }
        sync_rows(&self.exits, &mut self.exit_rows, rows, &mut self.actions);

        self.subnets.set_text(if status.accept_routes {
            format!("局域网子网 · 已开启 ({})", status.subnet_routes.len())
        } else {
            "局域网子网 · 已关闭".into()
        });
        let mut rows = vec![(
            "accept".into(),
            format!(
                "{} 接收远端子网",
                if status.accept_routes { "✓" } else { " " },
            ),
            Some(TrayAction::Change(ControlRequest::SetAcceptRoutes {
                enabled: !status.accept_routes,
            })),
            !working,
        )];
        for route in &status.subnet_routes {
            let title = format!(
                "{} · {} · {} ms",
                route.cidr, route.gateway_name, route.rtt_ms
            );
            rows.push((
                route.cidr.clone(),
                title,
                Some(TrayAction::Copy(route.cidr.clone())),
                true,
            ));
        }
        sync_rows(
            &self.subnets,
            &mut self.subnet_rows,
            rows,
            &mut self.actions,
        );
    }
}

#[cfg(not(target_os = "macos"))]
fn set_copy(
    actions: &mut HashMap<MenuId, TrayAction>,
    item: &MenuItem,
    label: &str,
    value: Option<String>,
) {
    item.set_enabled(value.is_some());
    item.set_text(format!("{label} · {}", value.as_deref().unwrap_or("无")));
    if let Some(value) = value {
        actions.insert(item.id().clone(), TrayAction::Copy(value));
    } else {
        actions.remove(item.id());
    }
}

#[cfg(not(target_os = "macos"))]
fn sync_rows(
    menu: &Submenu,
    rows: &mut Vec<Row>,
    data: Vec<(String, String, Option<TrayAction>, bool)>,
    actions: &mut HashMap<MenuId, TrayAction>,
) {
    let same_order = rows
        .iter()
        .map(|row| &row.key)
        .eq(data.iter().map(|(key, ..)| key));
    if !same_order {
        for row in rows.drain(..) {
            let _ = menu.remove(&row.item as &dyn IsMenuItem);
            actions.remove(row.item.id());
        }
        for (key, title, action, enabled) in data {
            let row = Row::new(key, compact(&title, 48), action, enabled);
            let _ = menu.append(&row.item);
            rows.push(row);
        }
    } else {
        for (row, (_, title, action, enabled)) in rows.iter_mut().zip(data) {
            let title = compact(&title, 48);
            if row.title != title {
                row.item.set_text(&title);
                row.title = title;
            }
            if row.enabled != enabled {
                row.item.set_enabled(enabled);
                row.enabled = enabled;
            }
            row.action = action;
        }
    }
    for row in rows {
        if row.enabled {
            if let Some(action) = &row.action {
                actions.insert(row.item.id().clone(), action.clone());
                continue;
            }
        }
        actions.remove(row.item.id());
    }
}

pub fn link_rank(peer: &hypha_protocol::PeerStatusInfo) -> u8 {
    if peer.direct_addr.is_some() {
        0
    } else if peer.next_hop.is_some() || !peer.path.is_empty() {
        1
    } else {
        2
    }
}

pub fn link_text(peer: &hypha_protocol::PeerStatusInfo) -> String {
    let method = ["直连", "中继", "离线"][link_rank(peer) as usize];
    peer.rtt_ms
        .map_or_else(|| method.into(), |ms| format!("{method} · {ms} ms"))
}

pub fn compact(label: &str, max: usize) -> String {
    let mut chars = label.chars();
    let prefix: String = chars.by_ref().take(max).collect();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

pub fn needs_repair(state: &State) -> bool {
    !state.initial
        && (state.status.is_none()
            || state.warning.is_some()
            || state.has_pending
            || state.recovery_needed
            || state.status.as_ref().is_some_and(|status| {
                status.exit_node_status.state == hypha_protocol::ExitNodeState::Failed
            }))
}

pub fn online_peer_count(status: &Status) -> usize {
    if status.paused {
        0
    } else {
        status
            .peers
            .iter()
            .filter(|peer| link_rank(peer) < 2)
            .count()
    }
}

pub fn appearance(state: &State, working: bool) -> (TrayVisualState, String) {
    use TrayVisualState::*;
    let Some(status) = &state.status else {
        let message = if working || state.initial {
            "正在连接"
        } else if state.has_config {
            "后台服务离线"
        } else {
            "尚未入网"
        };
        return (PausedOrOffline, format!("Hypha · {message}"));
    };
    let (visual, label) = if status.paused {
        (PausedOrOffline, "已暂停")
    } else if state.warning.is_some()
        || status.exit_node_status.state == hypha_protocol::ExitNodeState::Failed
    {
        (DegradedWarning, "连接异常")
    } else if status.exit_node_status.state == hypha_protocol::ExitNodeState::Active
        && status.readiness.as_ref().is_some_and(|r| r.tunnel_ready)
    {
        (ConnectedExitNode, "已连接")
    } else if status.peers.iter().any(|peer| link_rank(peer) == 1) {
        (ConnectedRelay, "中继连接")
    } else {
        (ConnectedDirect, "已连接")
    };
    let online = online_peer_count(status);
    let mut text = format!(
        "Hypha · {} · {label} · {online} 台对端在线",
        status.network_name
    );
    if visual == ConnectedExitNode {
        if let Some(target) = status.active_exit_node.as_deref() {
            text.push_str(&format!(" · 出口 {}", status.exit_target_name(target)));
        }
    }
    (visual, text)
}

#[cfg(test)]
mod tests {
    use hypha_protocol::ControlResponse;

    use super::*;

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn native_menu_keeps_optional_actions_next_to_their_anchors() {
        let mut tray = NativeMenu::new().unwrap();
        let base = tray.menu.items();
        let fix = tray.fix.id().clone();
        let invite = tray.invite.id().clone();
        let status = tray.status.id().clone();
        let open = tray.open.id().clone();
        for (show_fix, show_invite) in [
            (false, false),
            (false, true),
            (true, true),
            (true, false),
            (false, false),
            (true, false),
            (true, true),
            (true, true),
            (false, true),
            (false, false),
        ] {
            tray.update_visibility(show_fix, show_invite);
            let mut expected = Vec::new();
            for item in &base {
                expected.push(item.id());
                if show_fix && item.id() == &status {
                    expected.push(&fix);
                }
                if show_invite && item.id() == &open {
                    expected.push(&invite);
                }
            }
            let items = tray.menu.items();
            assert_eq!(
                items.iter().map(|item| item.id()).collect::<Vec<_>>(),
                expected
            );
        }
    }

    #[test]
    fn tray_presentation_from_ipc_status() {
        let response: ControlResponse = serde_json::from_value(serde_json::json!({"Status": {
            "network_name": "test", "self_id": 1, "self_name": "desktop", "self_ip": "100.64.0.1",
            "listen_addr": "127.0.0.1:51820", "external_addr": null, "is_relay": false,
            "dns_domain": "hypha", "peers": [], "accept_routes": true, "accept_routes_mode": "tunnel_only",
            "requested_exit_node": "gateway", "exit_node_status": { "state": "failed", "remaining_split_routes": [], "error": "no TUN device" },
            "readiness": { "tunnel_ready": false, "dns_addr": null, "dns_error": null }
        }})).unwrap();
        let status = Status::try_from(response).unwrap();
        let explanation = status.exit_description().unwrap();
        assert!(explanation.contains("接管失败"));
        assert!(explanation.contains("no TUN device"));
        assert!(!status.readiness.as_ref().unwrap().tunnel_ready);
        assert!(status.can_close_exit());
        assert!(!status.exit_off());
        assert_eq!(
            status.accept_routes_description(),
            "当前未自动添加系统路由：本机直接访问远端内网不会自动走 Hypha，如需访问请开启自动系统路由或手动将目标网段指向 Hypha 网卡。"
        );
        let mut state = State {
            status: Some(status),
            ..State::default()
        };
        state.update_warning();
        let (_, tooltip) = appearance(&state, false);
        assert!(tooltip.contains("连接异常"));
        assert!(!tooltip.contains("直接上网"));
        assert!(!tooltip.contains("全局出口"));
        println!("native tray tooltip: {tooltip}");
    }
}
