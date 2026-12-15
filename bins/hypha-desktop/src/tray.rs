use std::collections::HashMap;

use anyhow::Result;
use hypha_protocol::ControlRequest;
use tray_icon::menu::{IsMenuItem, Menu, MenuId, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{TrayIcon, TrayIconBuilder};

use crate::desktop::{CopyPreference, Preferences, State, Status, UpdateState};
use crate::icon::{build_tray_icon, TrayVisualState};

#[derive(Clone)]
pub enum TrayAction {
    Open,
    Repair,
    Setup,
    Copy(String),
    Invite,
    Diagnostics,
    Change(ControlRequest),
    CheckUpdate,
    OpenUpdate,
    Quit,
}

pub struct Tray {
    icon: TrayIcon,
    menu: Menu,
    self_copy: MenuItem,
    invite: MenuItem,
    fix_visible: bool,
    invite_visible: bool,
    update_badge: bool,
    status: MenuItem,
    fix: MenuItem,
    pause: MenuItem,
    ip: MenuItem,
    domain: MenuItem,
    reflection: MenuItem,
    local: Submenu,
    devices: Submenu,
    exits: Submenu,
    subnets: Submenu,
    update_item: MenuItem,
    actions: HashMap<MenuId, TrayAction>,
    peers: Vec<Row>,
    exit_rows: Vec<Row>,
    subnet_rows: Vec<Row>,
    visual: TrayVisualState,
}

struct Row {
    key: String,
    title: String,
    action: Option<TrayAction>,
    enabled: bool,
    item: MenuItem,
}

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
        let menu = Menu::new();
        let status = MenuItem::new("正在连接后台服务…", false, None);
        let self_copy = MenuItem::new("本机 · 尚未连接", false, None);
        let fix = MenuItem::new("查看异常与修复…", true, None);
        let pause = MenuItem::new("暂停连接", false, None);
        let ip = MenuItem::new("复制虚拟 IP", false, None);
        let domain = MenuItem::new("复制 MagicDNS 域名", false, None);
        let reflection = MenuItem::new("外网反射 · 无", false, None);
        let local = Submenu::with_items("本机详情", false, &[&ip, &domain, &reflection])?;
        let devices = Submenu::new("我的设备", false);
        let exits = Submenu::new("出口节点", false);
        let subnets = Submenu::new("局域网子网路由", false);
        let open = MenuItem::new("打开 Hypha 主界面…", true, None);
        let invite = MenuItem::new("邀请设备…", true, None);
        let diagnostics = MenuItem::new("复制诊断包", true, None);
        let update_item = MenuItem::new("检查更新…", true, None);
        let quit = MenuItem::new("退出托盘（后台连接继续）", true, None);
        menu.append_items(&[
            &self_copy,
            &status,
            &pause,
            &local,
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
        let visual = TrayVisualState::Connecting;
        let icon = TrayIconBuilder::new()
            .with_tooltip("Hypha · 正在连接后台服务")
            .with_menu_on_left_click(false)
            .with_icon(build_tray_icon(visual, false))
            .with_menu(Box::new(menu.clone()))
            .build()?;
        let actions = HashMap::from([
            (open.id().clone(), TrayAction::Open),
            (update_item.id().clone(), TrayAction::CheckUpdate),
            (quit.id().clone(), TrayAction::Quit),
            (invite.id().clone(), TrayAction::Invite),
            (diagnostics.id().clone(), TrayAction::Diagnostics),
        ]);
        Ok(Self {
            icon,
            menu,
            self_copy,
            invite,
            fix_visible: false,
            invite_visible: false,
            update_badge: false,
            status,
            fix,
            pause,
            ip,
            domain,
            reflection,
            local,
            devices,
            exits,
            subnets,
            update_item,
            actions,
            peers: vec![],
            exit_rows: vec![],
            subnet_rows: vec![],
            visual,
        })
    }

    pub fn action(&self, id: &MenuId) -> Option<TrayAction> {
        self.actions.get(id).cloned()
    }

    pub fn update(
        &mut self,
        state: &State,
        preferences: &Preferences,
        working: bool,
        update: &UpdateState,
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
        let (visual, mut description) = appearance(state, working);
        if state.recovery_needed {
            description.push_str(" · 上次切换待恢复");
        } else if state.has_pending {
            description.push_str(" · 新身份待启用");
        }
        let update_badge = update.actionable_version(ignored_version).is_some();
        if self.visual != visual || self.update_badge != update_badge {
            let _ = self
                .icon
                .set_icon(Some(build_tray_icon(visual, update_badge)));
            self.visual = visual;
            self.update_badge = update_badge;
        }
        let show_invite = state.can_invite;
        if self.invite_visible != show_invite {
            self.invite_visible = if show_invite {
                self.menu.insert(&self.invite, 2).is_ok()
            } else {
                self.menu.remove(&self.invite).is_err()
            };
        }
        let show_fix = !state.initial
            && (state.warning.is_some()
                || state.status.is_none()
                || state.has_pending
                || state.recovery_needed
                || state.status.as_ref().is_some_and(|s| {
                    s.exit_node_status.state == hypha_protocol::ExitNodeState::Failed
                }));
        if self.fix_visible != show_fix {
            self.fix_visible = if show_fix {
                self.menu.insert(&self.fix, 2).is_ok()
            } else {
                self.menu.remove(&self.fix).is_err()
            };
        }
        self.fix.set_enabled(!working);
        self.invite.set_enabled(!working);
        let _ = self.icon.set_tooltip(Some(&description));
        #[cfg(target_os = "linux")]
        self.icon.set_title(
            state
                .status
                .as_ref()
                .filter(|status| !status.paused)
                .and_then(Status::exit_description)
                .map(|exit| format!("⚠ {exit}")),
        );
        self.status.set_text(&description);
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
        self.local.set_enabled(state.status.is_some());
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
            self.self_copy.set_text("本机 · 尚未连接");
            self.self_copy.set_enabled(false);
            self.actions.remove(self.self_copy.id());
            for item in [&self.pause, &self.ip, &self.domain, &self.reflection] {
                self.actions.remove(item.id());
            }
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
        let external = status
            .external_addr
            .filter(|_| preferences.show_external)
            .map(|addr| addr.to_string());
        self.self_copy.set_text(format!(
            "本机：{} · {}（点击复制）",
            status.self_name, status.self_ip
        ));
        self.self_copy.set_enabled(true);
        self.actions.insert(
            self.self_copy.id().clone(),
            TrayAction::Copy(status.self_ip.to_string()),
        );
        set_copy(
            &mut self.actions,
            &self.ip,
            "复制虚拟 IP",
            Some(status.self_ip.to_string()),
        );
        set_copy(&mut self.actions, &self.domain, "复制域名", Some(domain));
        set_copy(&mut self.actions, &self.reflection, "外网反射", external);

        let mut peers: Vec<_> = status.peers.iter().collect();
        peers.sort_by_key(|peer| (link_rank(peer), peer.name.to_lowercase(), peer.virtual_ip));
        let mut rows = Vec::new();
        for peer in peers.iter().take(15) {
            let detail = link_text(peer);
            let value = match copy {
                CopyPreference::Ip => peer.virtual_ip.to_string(),
                CopyPreference::Domain => status.domain(&peer.name),
            };
            let title = format!("{} · {} · {detail}", peer.name, value);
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
        self.devices.set_text(format!(
            "我的设备 · {} 在线",
            peers.iter().filter(|peer| link_rank(peer) < 2).count()
        ));
        sync_rows(&self.devices, &mut self.peers, rows, &mut self.actions);

        let requested = status.requested_exit();
        self.exits
            .set_text(format!("出口节点：{}", requested.unwrap_or("未启用")));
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
            rows.insert(0, ("status".into(), detail, None, false));
        }
        for peer in peers.into_iter().filter(|peer| {
            peer.is_exit_node
                || status
                    .exit_nodes
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(&peer.name))
        }) {
            let ip = peer.virtual_ip.to_string();
            let selected =
                requested.is_some_and(|name| name.eq_ignore_ascii_case(&peer.name) || name == ip);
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
                    target: Some(ip),
                })),
                !working && !selected && link_rank(peer) < 2,
            ));
        }
        sync_rows(&self.exits, &mut self.exit_rows, rows, &mut self.actions);

        let mut rows = vec![(
            "accept".into(),
            format!(
                "{} 接收远端子网路由 · {}",
                if status.accept_routes { "✓" } else { " " },
                status.accept_routes_description()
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
            let row = Row::new(key, title, action, enabled);
            let _ = menu.append(&row.item);
            rows.push(row);
        }
    } else {
        for (row, (_, title, action, enabled)) in rows.iter_mut().zip(data) {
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

fn link_rank(peer: &hypha_protocol::PeerStatusInfo) -> u8 {
    if peer.direct_addr.is_some() {
        0
    } else if !peer.path.is_empty() {
        1
    } else {
        2
    }
}

fn link_text(peer: &hypha_protocol::PeerStatusInfo) -> String {
    let method = ["直连", "中继", "离线"][link_rank(peer) as usize];
    peer.rtt_ms
        .map_or_else(|| method.into(), |ms| format!("{method} · {ms} ms"))
}

fn appearance(state: &State, working: bool) -> (TrayVisualState, String) {
    use TrayVisualState::*;
    let Some(status) = &state.status else {
        return if working || state.initial {
            (Connecting, "Hypha · 正在连接…".into())
        } else if state.has_config {
            (Disconnected, "Hypha · 后台服务离线".into())
        } else {
            (Disconnected, "Hypha · 尚未入网".into())
        };
    };
    let detail = if status.paused {
        (Disconnected, "已暂停")
    } else if state.warning.is_some()
        || status.exit_node_status.state == hypha_protocol::ExitNodeState::Failed
    {
        (DegradedWarning, "连接异常")
    } else if status.exit_node_status.state == hypha_protocol::ExitNodeState::Active
        && status.readiness.as_ref().is_some_and(|r| r.tunnel_ready)
    {
        (ConnectedExitNode, "已连接")
    } else if relayed(status) {
        (ConnectedRelay, "已连接")
    } else {
        (ConnectedDirect, "已连接")
    };
    let text = match status.exit_description().filter(|_| !status.paused) {
        Some(exit) => format!("⚠ Hypha · {exit} · {}", detail.1),
        None => format!("Hypha · {} · {}", detail.1, status.network_name),
    };
    (detail.0, text)
}

fn relayed(status: &Status) -> bool {
    status.peers.iter().any(|peer| link_rank(peer) == 1)
        && !status.peers.iter().any(|peer| link_rank(peer) == 0)
}

#[cfg(test)]
mod tests {
    use hypha_protocol::ControlResponse;

    use super::*;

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
            "仅已进入隧道的流量可使用远端子网 · 不会安装系统路由"
        );
        let mut state = State {
            status: Some(status),
            ..State::default()
        };
        state.update_warning();
        let (_, tooltip) = appearance(&state, false);
        assert!(tooltip.contains(&explanation));
        assert!(!tooltip.contains("全局出口"));
        println!("native tray tooltip: {tooltip}");
    }
}
