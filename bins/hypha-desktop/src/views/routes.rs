use gpui::{div, prelude::*, px, Context, Div};
use gpui_component::input::Input;
use hypha_protocol::{AcceptRoutesMode, ControlRequest};

use super::{main_window::MainWindow, widgets::*};
use crate::{desktop::State, theme::Palette};

fn parse_routes(input: &str) -> anyhow::Result<Vec<String>> {
    input
        .split([',', '\n'])
        .map(str::trim)
        .filter(|route| !route.is_empty())
        .map(|route| {
            let (ip, prefix, _) = hypha_router::parse_ipv4_cidr(route)
                .filter(|(_, prefix, _)| *prefix > 0)
                .ok_or_else(|| anyhow::anyhow!("无效的 IPv4 子网：{route}"))?;
            Ok(format!("{ip}/{prefix}"))
        })
        .collect()
}

fn toggle_exit(current: bool) -> ControlRequest {
    ControlRequest::SetAdvertiseExitNode { enabled: !current }
}

fn toggle_system_routes(current: bool) -> ControlRequest {
    ControlRequest::SetManageSystemRoutes { enabled: !current }
}

fn toggle_subnet(cidr: String, current: bool) -> ControlRequest {
    ControlRequest::SetSubnetRouteEnabled {
        cidr,
        enabled: !current,
    }
}

fn manual_route_command(
    os: &str,
    cidr: &str,
    name: &str,
    local: std::net::Ipv4Addr,
) -> Option<String> {
    let (network, prefix, mask) = hypha_router::parse_ipv4_cidr(cidr)?;
    if prefix == 0 {
        return None;
    }
    match os {
        "windows" => Some(format!(
            "route add {network} mask {} {local}",
            std::net::Ipv4Addr::from(mask)
        )),
        "macos" | "linux"
            if !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)) =>
        {
            Some(if os == "macos" {
                format!("sudo route -n add -net {network}/{prefix} -interface {name}")
            } else {
                format!("sudo ip route replace {network}/{prefix} dev {name}")
            })
        }
        _ => None,
    }
}

impl MainWindow {
    pub fn routes(&self, state: &State, palette: Palette, cx: &mut Context<Self>) -> Div {
        let status = state.status.as_ref().unwrap();
        let selected = status.requested_exit().map(str::to_owned);
        let advertised = status.advertised_routes.clone();
        let input = self.routes.read(cx).value();
        let routes = parse_routes(&input);
        let dirty = routes.as_ref().map_or(true, |routes| *routes != advertised);
        let busy = self.app.read(cx).busy;
        let accept = status.accept_routes;
        let advertise_exit = status.advertise_exit_node;
        let choices = std::iter::once(None).chain(status.exit_nodes.iter().cloned().map(Some));
        let exits = card(palette)
            .child(title("全局出口节点"))
            .children(choices.enumerate().map(|(i, node)| {
                let active = match (&selected, &node) {
                    (Some(target), Some(name)) => status.exit_target_matches(target, name),
                    (None, None) => true,
                    _ => false,
                };
                let peer = node
                    .as_ref()
                    .and_then(|name| status.peers.iter().find(|peer| &peer.name == name));
                let text = node
                    .clone()
                    .unwrap_or_else(|| "直接上网（关闭出口）".into());
                let app = self.app.clone();
                let enabled = !busy
                    && if node.is_some() {
                        !active
                    } else {
                        status.can_close_exit()
                    };
                div()
                    .id(("exit-choice", i))
                    .role(gpui::Role::RadioButton)
                    .aria_toggled(if active {
                        gpui::Toggled::True
                    } else {
                        gpui::Toggled::False
                    })
                    .flex()
                    .items_center()
                    .gap_2()
                    .p_2()
                    .rounded(px(8.))
                    .border_1()
                    .border_color(if active {
                        palette.accent.opacity(0.4)
                    } else {
                        palette.border
                    })
                    .bg(if active {
                        palette.selected
                    } else {
                        palette.subtle
                    })
                    .child(
                        div()
                            .text_color(if active {
                                palette.accent
                            } else {
                                palette.quiet
                            })
                            .child(if active { "◉" } else { "○" }),
                    )
                    .child(
                        div()
                            .flex_1()
                            .child(title(text))
                            .children(peer.map(|peer| mono(peer.virtual_ip.to_string()))),
                    )
                    .children(peer.map(|peer| {
                        if peer.direct_addr.is_some() {
                            badge("直连", palette.success, palette)
                        } else {
                            badge("中继", palette.purple, palette)
                        }
                    }))
                    .children(
                        peer.and_then(|peer| peer.rtt_ms)
                            .map(|ms| badge(format!("{ms} ms"), palette.success, palette)),
                    )
                    .when(enabled, |row| {
                        row.cursor_pointer().on_click(move |_, _, cx| {
                            app.update(cx, |app, cx| {
                                app.change(
                                    ControlRequest::SetExitNode {
                                        target: node.clone(),
                                    },
                                    cx,
                                )
                            })
                        })
                    })
            }))
            .children(
                status
                    .exit_nodes
                    .is_empty()
                    .then(|| muted("请在可转发公网流量的节点上启用出口通告。", palette)),
            );
        let titlebar = |name, other: gpui::AnyElement| {
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_2()
                .child(title(name))
                .child(other)
        };
        let app = self.app.clone();
        let advertise = card(palette)
            .child(titlebar(
                "将本机通告为出口节点",
                switch(
                    "advertise-exit",
                    palette,
                    advertise_exit,
                    !busy,
                    move |_, _, cx| {
                        app.update(cx, |app, cx| app.change(toggle_exit(advertise_exit), cx));
                    },
                )
                .aria_label("将本机通告为出口节点")
                .into_any_element(),
            ))
            .child(muted("启用前请配置 IPv4 转发及公网出站 NAT。", palette));
        let app = self.app.clone();
        let route_app = self.app.clone();
        let automatic = status.manage_system_routes;
        let remote = card(palette)
            .child(titlebar(
                "远端子网路由",
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(muted(
                        if accept {
                            "接收已开启"
                        } else {
                            "接收已关闭"
                        },
                        palette,
                    ))
                    .child(switch(
                        "accept-routes",
                        palette,
                        accept,
                        !busy,
                        move |_, _, cx| {
                            app.update(cx, |app, cx| {
                                app.change(ControlRequest::SetAcceptRoutes { enabled: !accept }, cx)
                            });
                        },
                    ))
                    .into_any_element(),
            ))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .border_t_1()
                    .border_color(palette.border)
                    .pt_2()
                    .child(title("自动安装系统路由"))
                    .child(
                        switch(
                            "manage-system-routes",
                            palette,
                            automatic,
                            !busy,
                            move |_, _, cx| {
                                route_app.update(cx, |app, cx| {
                                    app.change(toggle_system_routes(automatic), cx)
                                })
                            },
                        )
                        .aria_label("自动安装系统路由"),
                    ),
            )
            .children(
                matches!(
                    status.accept_routes_mode,
                    Some(AcceptRoutesMode::TunnelOnly | AcceptRoutesMode::Unavailable)
                )
                .then(|| {
                    callout(
                        status.accept_routes_description(),
                        palette.warning_text,
                        palette.warning_soft,
                    )
                }),
            )
            .children(status.subnet_routes.iter().enumerate().map(|(i, route)| {
                let cidr = route.cidr.clone();
                let app = self.app.clone();
                let enabled = route.enabled;
                let via = if route.direct {
                    "直连".into()
                } else {
                    let relay = state
                        .mesh
                        .as_ref()
                        .and_then(|mesh| {
                            mesh.subnet_routes.iter().find(|subnet| {
                                subnet.cidr == route.cidr && subnet.gateway_ip == route.gateway_ip
                            })
                        })
                        .and_then(|subnet| {
                            subnet
                                .path
                                .iter()
                                .find(|name| name.as_str() != status.self_name)
                        })
                        .map(String::as_str)
                        .unwrap_or(&route.gateway_name);
                    format!("经 {relay}")
                };
                div()
                    .id(("subnet-row", i))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .p_2()
                    .rounded(px(8.))
                    .bg(palette.subtle)
                    .child(
                        div()
                            .child(copy_chip(
                                ("subnet-cidr", i),
                                route.cidr.clone(),
                                self.app.clone(),
                                palette,
                                false,
                                cx,
                            ))
                            .child(muted(
                                format!("经由 {} · {}", route.gateway_name, route.gateway_ip),
                                palette,
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_end()
                            .gap_2()
                            .flex_wrap()
                            .child(if !enabled {
                                muted("已手动关闭", palette)
                            } else if route.local_lan_conflict {
                                badge(
                                    "与本机局域网相同 · 已跳过系统路由",
                                    palette.warning,
                                    palette,
                                )
                            } else if !accept {
                                muted("未接收", palette)
                            } else if route.os_route_installed {
                                badge(
                                    format!("{via} · {} ms", route.rtt_ms),
                                    if route.direct {
                                        palette.success
                                    } else {
                                        palette.purple
                                    },
                                    palette,
                                )
                            } else if status.accept_routes_mode == Some(AcceptRoutesMode::System) {
                                muted("系统路由未安装", palette)
                            } else {
                                muted("仅隧道", palette)
                            })
                            .children(
                                status
                                    .tun_name
                                    .as_deref()
                                    .filter(|_| {
                                        accept
                                            && enabled
                                            && !route.local_lan_conflict
                                            && status.accept_routes_mode
                                                == Some(AcceptRoutesMode::TunnelOnly)
                                    })
                                    .and_then(|name| {
                                        manual_route_command(
                                            std::env::consts::OS,
                                            &route.cidr,
                                            name,
                                            status.self_ip,
                                        )
                                    })
                                    .map(|command| {
                                        let app = self.app.clone();
                                        button(
                                            ("copy-manual-subnet", i),
                                            "复制路由命令",
                                            palette,
                                            false,
                                            true,
                                            move |_, _, cx| {
                                                app.update(cx, |app, cx| {
                                                    app.copy(command.clone(), false, cx)
                                                })
                                            },
                                        )
                                    }),
                            )
                            .child(
                                switch(
                                    ("subnet-enabled", i),
                                    palette,
                                    enabled,
                                    accept && !busy,
                                    move |_, _, cx| {
                                        app.update(cx, |app, cx| {
                                            app.change(toggle_subnet(cidr.clone(), enabled), cx)
                                        })
                                    },
                                )
                                .aria_label(format!("接收 {}", route.cidr)),
                            ),
                    )
            }));
        let app = self.app.clone();
        let local = card(palette)
            .child(titlebar(
                "本机通告子网",
                badge(
                    if advertised.is_empty() {
                        "未配置".into()
                    } else {
                        format!("已通告 {} 条", advertised.len())
                    },
                    palette.accent,
                    palette,
                )
                .into_any_element(),
            ))
            .child(
                div()
                    .rounded(px(8.))
                    .when(routes.is_err(), |field| {
                        field.border_1().border_color(palette.danger)
                    })
                    .child(Input::new(&self.routes)),
            )
            .children(
                routes
                    .as_ref()
                    .err()
                    .map(|error| div().text_color(palette.danger).child(error.to_string())),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(button(
                        "save-routes",
                        "保存通告",
                        palette,
                        true,
                        !busy && dirty && routes.is_ok(),
                        move |_, _, cx| {
                            if let Ok(routes) = &routes {
                                app.update(cx, |app, cx| {
                                    app.change(
                                        ControlRequest::SetAdvertiseRoutes {
                                            routes: routes.clone(),
                                        },
                                        cx,
                                    )
                                });
                            }
                        },
                    ))
                    .children(dirty.then(|| {
                        action(
                            "reset-routes",
                            "取消修改",
                            palette,
                            ButtonStyle::Ghost,
                            !busy,
                            cx.listener(move |view, _, window, cx| {
                                view.routes.update(cx, |field, cx| {
                                    field.set_value(advertised.join(", "), window, cx)
                                });
                            }),
                        )
                    })),
            );
        div()
            .flex()
            .flex_col()
            .gap(px(14.))
            .child(
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .child(heading("路由与出口"))
                    .child(badge(
                        selected.map_or("当前：直接上网".into(), |node| {
                            format!("当前出口：{}", status.exit_target_name(&node))
                        }),
                        if status.requested_exit().is_some() {
                            palette.purple
                        } else {
                            palette.accent
                        },
                        palette,
                    )),
            )
            .child(exits)
            .child(advertise)
            .child(remote)
            .child(local)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_switches_use_independent_requests_and_copy_platform_commands() {
        assert!(matches!(
            toggle_system_routes(true),
            ControlRequest::SetManageSystemRoutes { enabled: false }
        ));
        assert!(
            matches!(toggle_subnet("192.0.2.0/24".into(), false), ControlRequest::SetSubnetRouteEnabled { enabled: true, cidr } if cidr == "192.0.2.0/24")
        );
        let local = "10.66.0.4".parse().unwrap();
        for (os, name, expected) in [
            (
                "macos",
                "utun4",
                "sudo route -n add -net 192.0.2.0/24 -interface utun4",
            ),
            (
                "windows",
                "Hypha",
                "route add 192.0.2.0 mask 255.255.255.0 10.66.0.4",
            ),
            (
                "linux",
                "hypha0",
                "sudo ip route replace 192.0.2.0/24 dev hypha0",
            ),
        ] {
            assert_eq!(
                manual_route_command(os, "192.0.2.7/24", name, local).as_deref(),
                Some(expected)
            );
        }
    }

    #[test]
    fn exit_switch_and_lan_routes_have_separate_requests() {
        assert!(matches!(
            toggle_exit(false),
            ControlRequest::SetAdvertiseExitNode { enabled: true }
        ));
        assert!(matches!(
            toggle_exit(true),
            ControlRequest::SetAdvertiseExitNode { enabled: false }
        ));
        assert_eq!(
            parse_routes("10.0.0.7/24, 192.168.6.0/24").unwrap(),
            ["10.0.0.0/24", "192.168.6.0/24"]
        );
        assert!(parse_routes("10.0.0.0/24, 0.0.0.0/0").is_err());
    }
}
