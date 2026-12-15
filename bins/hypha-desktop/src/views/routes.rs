use gpui::{div, prelude::*, Context, Div};
use gpui_component::input::Input;
use hypha_protocol::ControlRequest;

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

impl MainWindow {
    pub fn routes(&self, state: &State, palette: Palette, cx: &mut Context<Self>) -> Div {
        let status = state.status.as_ref().unwrap();
        let available = status.exit_nodes.clone();
        let selected = status.requested_exit().map(str::to_owned);
        let advertised = status.advertised_routes.clone();
        let input = self.routes.read(cx).value();
        let routes = parse_routes(&input);
        let valid = routes.is_ok();
        let busy = self.app.read(cx).busy;
        let app = self.app.clone();
        let accept = status.accept_routes;
        let advertise_exit = status.advertise_exit_node;
        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(title("路由与出口"))
            .child(
                card(palette)
                    .child(title("全局出口节点"))
                    .children(status.exit_description().map(|text| muted(text, palette)))
                    .children(
                        available
                            .is_empty()
                            .then(|| muted("请在可转发公网流量的节点上启用出口通告。", palette)),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .flex_wrap()
                            .child(button(
                                "exit-none",
                                "关闭出口",
                                palette,
                                selected.is_none(),
                                status.can_close_exit() && !busy,
                                {
                                    let app = app.clone();
                                    move |_, _, cx| {
                                        app.update(cx, |app, cx| {
                                            app.change(
                                                ControlRequest::SetExitNode { target: None },
                                                cx,
                                            )
                                        })
                                    }
                                },
                            ))
                            .children(available.into_iter().enumerate().map(|(i, node)| {
                                let app = app.clone();
                                let active = selected.as_deref() == Some(&node);
                                button(
                                    ("exit-choice", i),
                                    node.clone(),
                                    palette,
                                    active,
                                    !busy,
                                    move |_, _, cx| {
                                        app.update(cx, |app, cx| {
                                            app.change(
                                                ControlRequest::SetExitNode {
                                                    target: Some(node.clone()),
                                                },
                                                cx,
                                            )
                                        })
                                    },
                                )
                            })),
                    ),
            )
            .child(
                card(palette)
                    .child(title("本机出口通告"))
                    .child(muted(
                        "启用前请配置 IPv4 转发及公网出站 NAT，并确认本机可访问公网。",
                        palette,
                    ))
                    .child(button(
                        "advertise-exit",
                        if advertise_exit {
                            "关闭本机出口通告"
                        } else {
                            "将本机通告为出口"
                        },
                        palette,
                        advertise_exit,
                        !busy,
                        {
                            let app = app.clone();
                            move |_, _, cx| {
                                app.update(cx, |app, cx| {
                                    app.change(toggle_exit(advertise_exit), cx)
                                })
                            }
                        },
                    )),
            )
            .child(
                card(palette)
                    .child(title("远端子网路由"))
                    .child(muted(status.accept_routes_description(), palette))
                    .child(button(
                        "accept-routes",
                        if accept {
                            "停止接收远端子网"
                        } else {
                            "接收远端子网"
                        },
                        palette,
                        accept,
                        !busy,
                        {
                            let app = app.clone();
                            move |_, _, cx| {
                                app.update(cx, |app, cx| {
                                    app.change(
                                        ControlRequest::SetAcceptRoutes { enabled: !accept },
                                        cx,
                                    )
                                })
                            }
                        },
                    ))
                    .children(status.subnet_routes.iter().map(|route| {
                        mono(format!(
                            "{}  ·  {} ({})  ·  {} ms",
                            route.cidr, route.gateway_name, route.gateway_ip, route.rtt_ms
                        ))
                    })),
            )
            .child(
                card(palette)
                    .child(title("本机通告子网"))
                    .children(
                        (!advertised.is_empty())
                            .then(|| muted(format!("已通告 {}", advertised.join(", ")), palette)),
                    )
                    .child(Input::new(&self.routes))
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
                                !busy && valid,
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
                            .child(button(
                                "reset-routes",
                                "取消修改",
                                palette,
                                false,
                                true,
                                cx.listener(move |view, _, window, cx| {
                                    view.routes.update(cx, |field, cx| {
                                        field.set_value(advertised.join(", "), window, cx)
                                    });
                                }),
                            )),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
