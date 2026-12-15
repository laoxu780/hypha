use gpui::{div, prelude::*, Context, Div};
use gpui_component::input::Input;
use hypha_protocol::MeshNodeView;

use super::{main_window::MainWindow, widgets::*};
use crate::{desktop::State, theme::Palette};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DeviceFilter {
    #[default]
    All,
    Online,
    Direct,
    Relay,
    Exit,
    Offline,
}

impl DeviceFilter {
    const ALL: [(Self, &'static str); 6] = [
        (Self::All, "全部"),
        (Self::Online, "在线"),
        (Self::Direct, "直连"),
        (Self::Relay, "中继"),
        (Self::Exit, "出口"),
        (Self::Offline, "离线"),
    ];

    fn matches(self, node: &MeshNodeView, search: &str) -> bool {
        let matches = match self {
            Self::All => true,
            Self::Online => node.online,
            Self::Direct => node.online && node.direct,
            Self::Relay => node.online && !node.direct,
            Self::Exit => node.is_exit_node,
            Self::Offline => !node.online,
        };
        matches
            && (search.is_empty()
                || node.name.to_lowercase().contains(search)
                || node.virtual_ip.to_string().contains(search)
                || node.id_hex.contains(search))
    }
}

impl MainWindow {
    pub fn devices(&mut self, state: &State, palette: Palette, cx: &mut Context<Self>) -> Div {
        let status = state.status.as_ref().unwrap();
        let domain = status.domain(&status.self_name);
        let ip = status.self_ip.to_string();
        let mesh = state.mesh.as_deref();
        let can_invite = mesh.is_some_and(|mesh| mesh.can_invite);
        let show_external = self.app.read(cx).preferences.show_external;
        let app = self.app.clone();
        let app_ip = app.clone();
        let app_domain = app.clone();
        let telemetry = mesh.map(|mesh| {
            card(palette)
                .child(title("网络流量"))
                .child(mono(format!(
                    "累计下载 {}   累计上传 {}",
                    bytes(mesh.total_rx_bytes),
                    bytes(mesh.total_tx_bytes)
                )))
                .child(traffic(mesh.traffic_history.clone(), palette))
                .child(
                    div()
                        .flex()
                        .gap_3()
                        .child(badge("下载", palette.accent, palette))
                        .child(badge("上传", palette.success, palette)),
                )
        });
        let query = self.search.read(cx).value().trim().to_lowercase();
        let rows: Vec<_> = mesh
            .into_iter()
            .flat_map(|mesh| &mesh.nodes)
            .filter(|node| node.id != status.self_id && self.filter.matches(node, &query))
            .cloned()
            .collect();
        let mut content = div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .child(title("设备"))
                    .child(button(
                        "invite-device",
                        "＋ 邀请设备",
                        palette,
                        true,
                        can_invite,
                        move |_, _, cx| {
                            app.update(cx, |state, cx| {
                                state.invite = true;
                                cx.notify();
                            })
                        },
                    )),
            )
            .children((!can_invite).then(|| muted("仅持有 CA 密钥的节点可签发邀请码。", palette)))
            .child(
                card(palette)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(title(status.self_name.clone()))
                            .child(badge("本机", palette.accent, palette))
                            .children(can_invite.then(|| badge("CA", palette.success, palette))),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .flex_wrap()
                            .child(button(
                                "copy-local-ip",
                                ip.clone(),
                                palette,
                                false,
                                true,
                                move |_, _, cx| {
                                    app_ip.update(cx, |app, cx| app.copy(ip.clone(), false, cx))
                                },
                            ))
                            .child(button(
                                "copy-local-domain",
                                domain.clone(),
                                palette,
                                false,
                                true,
                                move |_, _, cx| {
                                    app_domain
                                        .update(cx, |app, cx| app.copy(domain.clone(), false, cx))
                                },
                            )),
                    )
                    .child(muted(
                        format!("{}  ·  NAT：{}", status.network_name, nat(status.nat_type)),
                        palette,
                    ))
                    .children(
                        status
                            .external_addr
                            .filter(|_| show_external)
                            .map(|addr| muted(format!("外网反射地址 {addr}"), palette)),
                    )
                    .children(mesh.map(|mesh| {
                        muted(
                            format!(
                                "网段 {}  ·  已运行 {} 分钟",
                                mesh.cidr,
                                mesh.uptime_secs / 60
                            ),
                            palette,
                        )
                    })),
            )
            .children(telemetry)
            .child(Input::new(&self.search))
            .child(
                div().flex().gap_2().flex_wrap().children(
                    DeviceFilter::ALL
                        .into_iter()
                        .enumerate()
                        .map(|(i, (filter, label))| {
                            button(
                                ("filter", i),
                                label,
                                palette,
                                self.filter == filter,
                                true,
                                cx.listener(move |view, _, _, cx| {
                                    view.filter = filter;
                                    cx.notify();
                                }),
                            )
                        }),
                ),
            );
        if let Some(error) = &state.mesh_error {
            content = content.child(muted(error.clone(), palette));
        }
        if mesh.is_some() && rows.is_empty() {
            content = content.child(card(palette).child(muted("没有符合条件的设备。", palette)));
        }
        if mesh.is_none() {
            for peer in &status.peers {
                let target = peer.virtual_ip.to_string();
                content = content.child(
                    card(palette)
                        .child(title(peer.name.clone()))
                        .child(mono(format!(
                            "{} · {:08x} · {}",
                            target,
                            peer.node_id,
                            nat(peer.nat_type)
                        )))
                        .child(button(
                            ("ping-legacy", peer.node_id as usize),
                            "Ping",
                            palette,
                            false,
                            true,
                            cx.listener(move |view, _, _, cx| view.ping(target.clone(), cx)),
                        )),
                );
            }
        }
        for peer in rows {
            let id = peer.id;
            let target = peer.virtual_ip.to_string();
            let id_hex = peer.id_hex.clone();
            let app = self.app.clone();
            let detail = (self.expanded == Some(id)).then(|| {
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .items_center()
                            .child(mono(format!("节点 ID {}", peer.id_hex)))
                            .child(button(
                                ("copy-node-id", id as usize),
                                "复制",
                                palette,
                                false,
                                true,
                                move |_, _, cx| {
                                    app.update(cx, |app, cx| app.copy(id_hex.clone(), false, cx))
                                },
                            )),
                    )
                    .child(muted(
                        format!("传输能力：{}", peer.capabilities.join(" · ")),
                        palette,
                    ))
                    .child(mono(
                        peer.direct_addr
                            .map(|addr| addr.to_string())
                            .filter(|_| peer.direct)
                            .unwrap_or_else(|| peer.path.join(" → ")),
                    ))
                    .child(mono(format!(
                        "本机接收 {}（{}/s） · 本机发送 {}（{}/s）",
                        bytes(peer.rx_bytes),
                        bytes(peer.rx_bps),
                        bytes(peer.tx_bytes),
                        bytes(peer.tx_bps)
                    )))
                    .children((!peer.online).then(|| {
                        muted(
                            format!("最后在线 {} 分钟前", peer.last_seen_secs_ago / 60),
                            palette,
                        )
                    }))
                    .children(
                        (!peer.advertised_routes.is_empty()).then(|| {
                            mono(format!("通告子网 {}", peer.advertised_routes.join(", ")))
                        }),
                    )
                    .child(button(
                        ("ping-peer", id as usize),
                        "Ping",
                        palette,
                        false,
                        true,
                        cx.listener(move |view, _, _, cx| view.ping(target.clone(), cx)),
                    ))
            });
            let connection = if !peer.online {
                "离线"
            } else if peer.direct {
                "直连"
            } else {
                "中继"
            };
            content = content.child(
                card(palette)
                    .child(
                        div()
                            .flex()
                            .gap_3()
                            .items_center()
                            .flex_wrap()
                            .child(button(
                                ("expand-peer", id as usize),
                                peer.name,
                                palette,
                                self.expanded == Some(id),
                                true,
                                cx.listener(move |view, _, _, cx| {
                                    view.expanded = (view.expanded != Some(id)).then_some(id);
                                    cx.notify();
                                }),
                            ))
                            .child(mono(peer.virtual_ip.to_string()))
                            .child(badge(
                                connection,
                                if peer.online {
                                    palette.success
                                } else {
                                    palette.muted
                                },
                                palette,
                            ))
                            .children(
                                peer.is_exit_node
                                    .then(|| badge("出口", palette.accent, palette)),
                            )
                            .child(muted(format!("NAT：{}", nat(peer.nat_type)), palette))
                            .children(peer.rtt_ms.map(|rtt| mono(format!("{rtt} ms")))),
                    )
                    .children(detail),
            );
        }
        content.children(self.ping_card(palette, cx))
    }

    pub fn ping_card(&self, palette: Palette, cx: &mut Context<Self>) -> Option<Div> {
        let results = self.ping.clone()?;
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
                                view.ping = None;
                                cx.notify();
                            }),
                        )),
                )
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
                }))
                .child(muted(ping_summary(&results), palette)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_online_direct_relay_exit_and_search() {
        let mut node: MeshNodeView = serde_json::from_value(serde_json::json!({
            "id": 7, "id_hex": "00000007", "name": "gateway", "virtual_ip": "100.64.0.7", "is_view": false,
            "is_relay": true, "is_exit_node": true, "online": true, "direct": false, "direct_addr": null,
            "endpoints": [], "capabilities": [], "advertised_routes": [], "rtt_ms": null, "path": [],
            "last_seen_secs_ago": 0, "rx_bytes": 0, "tx_bytes": 0, "rx_bps": 0, "tx_bps": 0,
        })).unwrap();
        assert!(DeviceFilter::Relay.matches(&node, "gate"));
        assert!(DeviceFilter::Exit.matches(&node, "000007"));
        assert!(!DeviceFilter::Direct.matches(&node, ""));
        node.online = false;
        assert!(DeviceFilter::Offline.matches(&node, "100.64.0.7"));
        assert!(!DeviceFilter::Online.matches(&node, ""));
    }
}
