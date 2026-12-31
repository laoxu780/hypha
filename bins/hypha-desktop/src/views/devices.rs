use gpui::{div, prelude::*, px, Context, Div};
use gpui_component::{
    button::Button,
    input::Input,
    menu::{DropdownMenu, PopupMenuItem},
    Sizable,
};
use hypha_protocol::{
    version::{mesh_latest_version, NodeVersionState, Version},
    MeshNodeView,
};

use super::{main_window::MainWindow, widgets::*};
use crate::{desktop::State, theme::Palette};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DeviceFilter {
    #[default]
    All,
    Direct,
    Relay,
    Exit,
    Offline,
    Outdated,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum DeviceSort {
    #[default]
    Status,
    Latency,
    Name,
}

impl DeviceFilter {
    const ALL: [(Self, &'static str); 6] = [
        (Self::All, "全部"),
        (Self::Direct, "直连"),
        (Self::Relay, "中继"),
        (Self::Exit, "出口"),
        (Self::Offline, "离线"),
        (Self::Outdated, "旧版本"),
    ];

    fn matches(self, node: &MeshNodeView, search: &str, latest: Option<&Version>) -> bool {
        let matches = match self {
            Self::All => true,
            Self::Direct => node.online && node.direct,
            Self::Relay => node.online && !node.direct,
            Self::Exit => node.is_exit_node,
            Self::Offline => !node.online,
            Self::Outdated => {
                NodeVersionState::classify(node.software_version.as_deref(), latest).needs_update()
            }
        };
        matches
            && (search.is_empty()
                || node.name.to_lowercase().contains(search)
                || node.virtual_ip.to_string().contains(search)
                || node.id_hex.contains(search)
                || node.software_version.as_ref().is_some_and(|version| {
                    format!("v{version}").to_ascii_lowercase().contains(search)
                }))
    }
}

fn version_badge(label: String, state: NodeVersionState, p: Palette) -> Div {
    let chip = mono(label)
        .rounded(px(12.))
        .px(px(6.))
        .py(px(1.))
        .whitespace_nowrap();
    match state {
        NodeVersionState::Outdated => chip.bg(p.warning_soft).text_color(p.warning_text),
        NodeVersionState::LegacyUnknown => {
            chip.border_1().border_color(p.border).text_color(p.quiet)
        }
        _ => chip
            .bg(p.subtle)
            .border_1()
            .border_color(p.border)
            .text_color(p.muted),
    }
}

fn last_seen(seconds: u64) -> String {
    match seconds {
        u64::MAX => "· 尚未上线".into(),
        0..=59 => "· 刚刚在线".into(),
        60..=3599 => format!("· {} 分钟前在线", seconds / 60),
        3600..=86399 => format!("· {} 小时前在线", seconds / 3600),
        _ => format!("· {} 天前在线", seconds / 86400),
    }
}

impl MainWindow {
    pub fn devices(&mut self, state: &State, palette: Palette, cx: &mut Context<Self>) -> Div {
        let status = state.status.as_ref().unwrap();
        let mesh = state.mesh.as_deref();
        let can_invite = state.can_invite;
        let show_external = self.app.read(cx).preferences.show_external;
        let invite = |id, cx: &mut Context<Self>| {
            button(
                id,
                "＋ 邀请设备",
                palette,
                true,
                can_invite,
                cx.listener(|view, _, _, cx| {
                    view.invitation.invite_token = None;
                    view.app.update(cx, |app, cx| {
                        app.invite = true;
                        cx.notify();
                    });
                }),
            )
        };
        let peers = mesh.map_or_else(
            || {
                status
                    .peers
                    .iter()
                    .map(|peer| MeshNodeView {
                        id: peer.node_id,
                        id_hex: format!("{:08x}", peer.node_id),
                        name: peer.name.clone(),
                        virtual_ip: peer.virtual_ip,
                        is_view: false,
                        is_relay: peer.is_relay,
                        is_exit_node: peer.is_exit_node,
                        online: peer.session_established || peer.next_hop.is_some(),
                        direct: peer.direct_addr.is_some(),
                        direct_addr: peer.direct_addr,
                        endpoints: peer.direct_addr.into_iter().collect(),
                        capabilities: Vec::new(),
                        nat_type: peer.nat_type,
                        software_version: peer.software_version.clone(),
                        platform: peer.platform.clone(),
                        advertised_routes: status
                            .subnet_routes
                            .iter()
                            .filter(|route| route.gateway_ip == peer.virtual_ip)
                            .map(|route| route.cidr.clone())
                            .collect(),
                        rtt_ms: peer.rtt_ms,
                        path: peer.path.clone(),
                        last_seen_secs_ago: peer.last_seen_secs_ago,
                        rx_bytes: 0,
                        tx_bytes: 0,
                        rx_bps: 0,
                        tx_bps: 0,
                    })
                    .collect()
            },
            |mesh| {
                mesh.nodes
                    .iter()
                    .filter(|node| node.id != status.self_id)
                    .cloned()
                    .collect::<Vec<_>>()
            },
        );
        let direct = peers
            .iter()
            .filter(|node| node.online && node.direct)
            .count();
        let relay = peers
            .iter()
            .filter(|node| node.online && !node.direct)
            .count();
        let latest = mesh_latest_version(
            status.software_version.as_deref().into_iter().chain(
                peers
                    .iter()
                    .filter_map(|node| node.software_version.as_deref()),
            ),
        );
        let outdated = peers
            .iter()
            .filter(|node| DeviceFilter::Outdated.matches(node, "", latest.as_ref()))
            .count();
        let query = self.devices.search.read(cx).value().trim().to_lowercase();
        let mut rows: Vec<_> = peers
            .iter()
            .filter(|node| self.devices.filter.matches(node, &query, latest.as_ref()))
            .collect();
        match self.devices.sort {
            DeviceSort::Status => {
                rows.sort_by_key(|node| (!node.online, !node.direct, node.name.as_str()))
            }
            DeviceSort::Latency => rows.sort_by_key(|node| {
                (
                    !node.online,
                    node.rtt_ms.unwrap_or(u32::MAX),
                    node.name.as_str(),
                )
            }),
            DeviceSort::Name => rows.sort_by_key(|node| node.name.as_str()),
        }
        let sort_options = [
            (DeviceSort::Status, "按状态排序"),
            (DeviceSort::Latency, "按延迟排序"),
            (DeviceSort::Name, "按名称排序"),
        ];
        let sort = self.devices.sort;
        let view = cx.entity();
        let sort_menu = Button::new("device-sort")
            .small()
            .label(
                sort_options
                    .iter()
                    .find(|(value, _)| *value == sort)
                    .unwrap()
                    .1,
            )
            .dropdown_menu(move |mut menu, _, _| {
                for (sort_option, label) in sort_options {
                    let view = view.clone();
                    menu = menu.item(
                        PopupMenuItem::new(label)
                            .checked(sort == sort_option)
                            .on_click(move |_, _, cx| {
                                view.update(cx, |view, cx| {
                                    view.devices.sort = sort_option;
                                    cx.notify();
                                })
                            }),
                    );
                }
                menu
            });
        let field = |label: &'static str, id, value, cx: &Context<Self>| {
            div()
                .flex()
                .flex_col()
                .items_start()
                .gap_1()
                .min_w(px(128.))
                .child(muted(label, palette))
                .child(copy_chip(id, value, self.app.clone(), palette, false, cx))
        };
        let identity = card(palette)
            .child(
                div()
                    .flex()
                    .gap_3()
                    .flex_wrap()
                    .items_center()
                    .child(field(
                        "本机 MagicDNS",
                        "copy-local-domain",
                        status.domain(&status.self_name),
                        cx,
                    ))
                    .child(field(
                        "本机虚拟 IP",
                        "copy-local-ip",
                        status.self_ip.to_string(),
                        cx,
                    ))
                    .children(mesh.map(|mesh| {
                        div()
                            .min_w(px(130.))
                            .flex_1()
                            .child(muted("近 60 秒流量 · 下载 / 上传", palette))
                            .child(traffic(mesh.traffic_history.clone(), palette))
                    })),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .children(
                        state
                            .has_ca_key
                            .then(|| badge("CA 签发节点", palette.success, palette)),
                    )
                    .children(
                        status
                            .software_version
                            .as_ref()
                            .map(|v| badge(format!("v{v}"), palette.success, palette)),
                    )
                    .children(
                        status
                            .platform
                            .as_ref()
                            .map(|platform| muted(platform.clone(), palette)),
                    )
                    .child(muted(format!("NAT：{}", nat(status.nat_type)), palette))
                    .children(mesh.map(|mesh| {
                        muted(
                            format!(
                                "已运行 {} 分钟 · 累计下载 {} / 上传 {}",
                                mesh.uptime_secs / 60,
                                bytes(mesh.total_rx_bytes),
                                bytes(mesh.total_tx_bytes)
                            ),
                            palette,
                        )
                    }))
                    .children(
                        status
                            .external_addr
                            .filter(|_| show_external)
                            .map(|address| {
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .child(muted("外网", palette))
                                    .child(copy_chip(
                                        "external-address",
                                        address.to_string(),
                                        self.app.clone(),
                                        palette,
                                        false,
                                        cx,
                                    ))
                            }),
                    ),
            );
        let mut content = div()
            .flex()
            .flex_col()
            .gap(px(14.))
            .child(
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .gap_2()
                    .child(
                        div().min_w_0().child(heading("设备")).child(
                            div()
                                .flex()
                                .items_center()
                                .flex_wrap()
                                .gap_2()
                                .child(muted(
                                    format!(
                                        "{} 台设备在线 · {direct} 直连 · {relay} 中继",
                                        direct + relay + usize::from(!status.paused)
                                    ),
                                    palette,
                                ))
                                .children((outdated > 0).then(|| {
                                    div()
                                        .id("open-outdated-filter")
                                        .cursor_pointer()
                                        .child(version_badge(
                                            format!("↑ {outdated} 台节点非最新版"),
                                            NodeVersionState::Outdated,
                                            palette,
                                        ))
                                        .on_click(cx.listener(|view, _, _, cx| {
                                            view.devices.filter = DeviceFilter::Outdated;
                                            cx.notify();
                                        }))
                                })),
                        ),
                    )
                    .child(invite("invite-device", cx)),
            )
            .children((!can_invite).then(|| muted("仅持有 CA 私钥的节点可签发邀请码。", palette)))
            .child(identity);
        if peers.is_empty() {
            return content.child(
                card(palette)
                    .items_center()
                    .py(px(28.))
                    .debug_selector(|| "first-device-empty".into())
                    .child(title("你的 Mesh 网络已就绪"))
                    .child(muted(
                        if can_invite {
                            "生成二维码，拉入第一台设备。"
                        } else {
                            "请管理员为其他设备签发邀请码。"
                        },
                        palette,
                    ))
                    .child(invite("invite-first-device", cx)),
            );
        }
        content = content.child(
            div()
                .flex()
                .justify_between()
                .items_center()
                .gap_2()
                .flex_wrap()
                .child(
                    div().flex().gap_1().flex_wrap().children(
                        DeviceFilter::ALL
                            .into_iter()
                            .enumerate()
                            .map(|(i, (filter, label))| {
                                action(
                                    ("filter", i),
                                    format!(
                                        "{label} {}",
                                        peers
                                            .iter()
                                            .filter(|node| filter.matches(
                                                node,
                                                "",
                                                latest.as_ref()
                                            ))
                                            .count()
                                    ),
                                    palette,
                                    selection(self.devices.filter == filter),
                                    true,
                                    cx.listener(move |view, _, _, cx| {
                                        view.devices.filter = filter;
                                        cx.notify();
                                    }),
                                )
                                .px(px(7.))
                            }),
                    ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(sort_menu)
                        .child(div().w(px(156.)).child(Input::new(&self.devices.search))),
                ),
        );
        if rows.is_empty() {
            return content
                .child(card(palette).child(muted("没有符合条件的设备。", palette)))
                .children(self.ping_card(palette, cx));
        }
        let list = rows.into_iter().enumerate().fold(
            card(palette).gap_0().p_0(),
            |list, (index, peer)| {
                let id = peer.id as usize;
                let expanded = self.devices.expanded == Some(peer.id);
                let app = self.app.clone();
                let ip = peer.virtual_ip.to_string();
                let target = ip.clone();
                let (connection, color) = if !peer.online {
                    ("离线", palette.quiet)
                } else if peer.direct {
                    ("直连", palette.success)
                } else {
                    ("中继", palette.purple)
                };
                let link = peer
                    .rtt_ms
                    .filter(|_| peer.online)
                    .map_or(connection.to_owned(), |ms| {
                        format!("{connection} · {ms} ms")
                    });
                let version_state =
                    NodeVersionState::classify(peer.software_version.as_deref(), latest.as_ref());
                let version = peer
                    .software_version
                    .as_ref()
                    .map(|version| format!("v{version}"));
                let row = div()
                    .id(("device", id))
                    .debug_selector(|| format!("device-row-{id}"))
                    .flex()
                    .items_center()
                    .gap_2()
                    .p(px(10.))
                    .cursor_pointer()
                    .hover(move |row| row.bg(palette.subtle))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.devices.expanded = if expanded { None } else { Some(id as u32) };
                        cx.notify();
                    }))
                    .child(dot(color))
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .flex_wrap()
                                    .child(title(peer.name.clone()))
                                    .children(
                                        peer.is_relay
                                            .then(|| badge("Relay", palette.purple, palette)),
                                    )
                                    .children(
                                        peer.is_exit_node
                                            .then(|| badge("Exit", palette.purple, palette)),
                                    )
                                    .children((!peer.advertised_routes.is_empty()).then(|| {
                                        badge(
                                            format!("{} 子网", peer.advertised_routes.len()),
                                            palette.accent,
                                            palette,
                                        )
                                    }))
                                    .child(version_badge(
                                        match (&version, version_state) {
                                            (Some(version), NodeVersionState::Outdated) => {
                                                format!("{version} · 旧版")
                                            }
                                            (Some(version), _) => version.clone(),
                                            (None, _) => "未上报".into(),
                                        },
                                        version_state,
                                        palette,
                                    )),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .flex_wrap()
                                    .child(copy_chip(
                                        ("device-ip", id),
                                        ip,
                                        app.clone(),
                                        palette,
                                        false,
                                        cx,
                                    ))
                                    .child(copy_chip(
                                        ("device-domain", id),
                                        status.domain(&peer.name),
                                        app.clone(),
                                        palette,
                                        false,
                                        cx,
                                    ))
                                    .children((!peer.online).then(|| {
                                        muted(last_seen(peer.last_seen_secs_ago), palette)
                                    })),
                            ),
                    )
                    .child(badge(link, color, palette))
                    .child(button(
                        ("device-ping", id),
                        "Ping",
                        palette,
                        false,
                        peer.online && self.working.is_none(),
                        cx.listener(move |view, _, _, cx| {
                            cx.stop_propagation();
                            view.ping(target.clone(), cx);
                        }),
                    ))
                    .child(muted(if expanded { "⌃" } else { "⌄" }, palette));
                let detail = expanded.then(|| {
                    let command = format!("hypha-ca revoke --node-id {}", peer.id_hex);
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .bg(palette.subtle)
                        .px(px(16.))
                        .py(px(10.))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(muted("节点 ID", palette))
                                .child(copy_chip(
                                    ("node-id", id),
                                    peer.id_hex.clone(),
                                    app.clone(),
                                    palette,
                                    false,
                                    cx,
                                )),
                        )
                        .child(muted(
                            format!(
                                "软件版本：{}",
                                match (&version, version_state) {
                                    (Some(v), NodeVersionState::Outdated) =>
                                        format!("{v} · 落后最新 v{}", latest.as_ref().unwrap()),
                                    (Some(v), NodeVersionState::UpToDate) =>
                                        format!("{v} · 已是最新"),
                                    (Some(v), _) => v.clone(),
                                    (None, _) => "未上报（早期版本，兼容互通）".into(),
                                }
                            ),
                            palette,
                        ))
                        .child(muted(
                            format!("系统平台：{}", peer.platform.as_deref().unwrap_or("未上报")),
                            palette,
                        ))
                        .child(muted(
                            format!(
                                "NAT：{}{}",
                                nat(peer.nat_type),
                                if peer.path.is_empty() {
                                    String::new()
                                } else {
                                    format!(" · {}", peer.path.join(" → "))
                                }
                            ),
                            palette,
                        ))
                        .children(peer.direct_addr.map(|address| {
                            div().flex().child(copy_chip(
                                ("peer-endpoint", id),
                                address.to_string(),
                                app.clone(),
                                palette,
                                false,
                                cx,
                            ))
                        }))
                        .children(mesh.is_some().then(|| {
                            mono(format!(
                                "本机接收 {}（{}/s） · 本机发送 {}（{}/s）",
                                bytes(peer.rx_bytes),
                                bytes(peer.rx_bps),
                                bytes(peer.tx_bytes),
                                bytes(peer.tx_bps)
                            ))
                        }))
                        .children((!peer.capabilities.is_empty()).then(|| {
                            div().flex().gap_1().flex_wrap().children(
                                peer.capabilities
                                    .iter()
                                    .cloned()
                                    .map(|capability| badge(capability, palette.accent, palette)),
                            )
                        }))
                        .children((!peer.advertised_routes.is_empty()).then(|| {
                            div().flex().gap_1().flex_wrap().children(
                                peer.advertised_routes
                                    .iter()
                                    .enumerate()
                                    .map(|(index, cidr)| {
                                        copy_chip(
                                            gpui::SharedString::from(format!(
                                                "peer-subnet-{id}-{index}"
                                            )),
                                            cidr.clone(),
                                            app.clone(),
                                            palette,
                                            false,
                                            cx,
                                        )
                                    }),
                            )
                        }))
                        .children(state.has_ca_key.then(|| {
                            div().flex().justify_end().child(button(
                                ("copy-revoke-command", id),
                                "复制吊销命令",
                                palette,
                                false,
                                true,
                                move |_, _, cx| {
                                    app.update(cx, |app, cx| app.copy(command.clone(), false, cx))
                                },
                            ))
                        }))
                });
                list.child(
                    div()
                        .when(index > 0, |row| {
                            row.border_t_1().border_color(palette.border)
                        })
                        .child(row)
                        .children(detail),
                )
            },
        );
        content.child(list).children(self.ping_card(palette, cx))
    }

    pub fn ping_card(&self, palette: Palette, cx: &mut Context<Self>) -> Option<Div> {
        let results = self.devices.ping.clone()?;
        Some(
            card(palette)
                .child(
                    div()
                        .flex()
                        .justify_between()
                        .child(title("Ping 结果"))
                        .child(button(
                            "close-ping",
                            "×",
                            palette,
                            false,
                            true,
                            cx.listener(|view, _, _, cx| {
                                view.devices.ping = None;
                                cx.notify();
                            }),
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_0()
                        .children(results.iter().map(|probe| {
                            mono(format!(
                                "{} · #{} · {}{}",
                                probe.target_name,
                                probe.seq,
                                probe
                                    .rtt_ms
                                    .map_or_else(|| "超时".into(), |rtt| format!("{rtt:.1} ms")),
                                if probe.path.is_empty() {
                                    String::new()
                                } else {
                                    format!(" · {}", probe.path.join(" → "))
                                }
                            ))
                            .border_t_1()
                            .border_color(palette.border)
                            .py(px(5.))
                        })),
                )
                .child(
                    mono(ping_summary(&results))
                        .text_color(palette.success_text)
                        .font_weight(gpui::FontWeight::SEMIBOLD),
                ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_seen_formats_never_seen_and_elapsed_time() {
        assert_eq!(last_seen(u64::MAX), "· 尚未上线");
        assert_eq!(last_seen(59), "· 刚刚在线");
        assert_eq!(last_seen(60), "· 1 分钟前在线");
        assert_eq!(last_seen(3600), "· 1 小时前在线");
        assert_eq!(last_seen(172800), "· 2 天前在线");
    }

    #[test]
    fn filters_online_direct_relay_exit_and_search() {
        let mut node: MeshNodeView = serde_json::from_value(serde_json::json!({
            "id": 7, "id_hex": "00000007", "name": "gateway", "virtual_ip": "100.64.0.7", "is_view": false,
            "is_relay": true, "is_exit_node": true, "online": true, "direct": false, "direct_addr": null,
            "endpoints": [], "capabilities": [], "advertised_routes": [], "rtt_ms": null, "path": [],
            "last_seen_secs_ago": 0, "rx_bytes": 0, "tx_bytes": 0, "rx_bps": 0, "tx_bps": 0,
        })).unwrap();
        assert!(DeviceFilter::Relay.matches(&node, "gate", None));
        assert!(DeviceFilter::Exit.matches(&node, "000007", None));
        assert!(!DeviceFilter::Direct.matches(&node, "", None));
        let latest = mesh_latest_version(["0.2.3"]);
        assert!(DeviceFilter::Outdated.matches(&node, "", latest.as_ref()));
        node.software_version = Some("0.2.1".into());
        assert!(DeviceFilter::Outdated.matches(&node, "v0.2.1", latest.as_ref()));
        assert!(!DeviceFilter::Outdated.matches(&node, "0.2.3", latest.as_ref()));
        node.software_version = Some("0.2.3".into());
        assert!(!DeviceFilter::Outdated.matches(&node, "", latest.as_ref()));
        node.online = false;
        assert!(DeviceFilter::Offline.matches(&node, "100.64.0.7", None));
    }
}
