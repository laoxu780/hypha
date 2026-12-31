use gpui::{
    canvas, div, fill, point, prelude::*, px, size, Bounds, Canvas, Context, Div, PathBuilder,
    Pixels, Point, SharedString, TextAlign, TruncateFrom,
};
use gpui_component::{
    button::Button,
    menu::{DropdownMenu, PopupMenuItem},
    Sizable,
};
use hypha_protocol::{ControlRequest, ControlResponse, MeshSnapshot};

use super::{main_window::MainWindow, widgets::*};
use crate::{desktop::State, theme::Palette};

impl MainWindow {
    pub fn topology(&mut self, state: &State, palette: Palette, cx: &mut Context<Self>) -> Div {
        let local_id = state.status.as_ref().map_or(0, |status| status.self_id);
        let mesh = self
            .topology
            .perspective
            .as_deref()
            .or(state.mesh.as_deref());
        let choices = state
            .mesh
            .as_ref()
            .map(|mesh| {
                mesh.nodes
                    .iter()
                    .filter(|node| node.online && !node.is_view)
                    .map(|node| (node.name.clone(), node.virtual_ip.to_string()))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let view = cx.entity();
        let perspective = Button::new("topology-perspective")
            .small()
            .label(format!(
                "观测视角 · {}",
                mesh.map_or("本机", |mesh| mesh.view_name.as_str())
            ))
            .dropdown_menu(move |mut menu, _, _| {
                let local = view.clone();
                menu = menu.item(PopupMenuItem::new("本机视角").on_click(move |_, _, cx| {
                    local.update(cx, |view, cx| view.select_perspective(None, cx))
                }));
                for (name, ip) in &choices {
                    let view = view.clone();
                    let ip = ip.clone();
                    menu = menu.item(PopupMenuItem::new(name.clone()).on_click(move |_, _, cx| {
                        view.update(cx, |view, cx| view.select_perspective(Some(ip.clone()), cx))
                    }));
                }
                menu
            });
        let base = div().flex().flex_col().gap(px(14.)).child(
            div()
                .flex()
                .justify_between()
                .items_center()
                .gap_2()
                .child(heading("拓扑与诊断"))
                .child(perspective),
        );
        let canvas = if let Some(mesh) = mesh {
            let mut displayed = mesh.clone();
            if self.devices.hide_offline {
                displayed.nodes.retain(|node| node.online);
            }
            let nodes = displayed.nodes.clone();
            let rows = if nodes.len() > 6 {
                nodes.len().div_ceil(4)
            } else {
                3
            };
            let view = cx.entity();
            card(palette)
                .child(
                    div()
                        .flex()
                        .justify_between()
                        .items_center()
                        .child(title("Mesh 拓扑"))
                        .child(
                            div()
                                .flex()
                                .gap_2()
                                .items_center()
                                .child(muted("隐藏离线节点", palette))
                                .child(switch(
                                    "topology-hide-offline",
                                    palette,
                                    self.devices.hide_offline,
                                    true,
                                    cx.listener(|view, _, _, cx| {
                                        view.devices.hide_offline = !view.devices.hide_offline;
                                        cx.notify();
                                    }),
                                )),
                        ),
                )
                .child(
                    div()
                        .id("mesh-graph")
                        .relative()
                        .h(px((rows * 77).max(235) as f32))
                        .bg(palette.subtle)
                        .rounded(px(9.))
                        .child(graph(
                            displayed,
                            palette,
                            self.topology.graph_bounds.clone(),
                        ))
                        .on_mouse_down(gpui::MouseButton::Left, move |event, _, cx| {
                            view.update(cx, |view, cx| {
                                let Some(bounds) = view.topology.graph_bounds.get() else {
                                    return;
                                };
                                if let Some((_, node)) =
                                    nodes.iter().enumerate().find(|(i, node)| {
                                        let p = layout(bounds, *i, nodes.len());
                                        node.online
                                            && (event.position.x - p.x).abs() < px(18.)
                                            && (event.position.y - p.y).abs() < px(18.)
                                    })
                                {
                                    view.select_perspective(
                                        (node.id != local_id).then(|| node.virtual_ip.to_string()),
                                        cx,
                                    );
                                }
                            })
                        }),
                )
                .child(
                    div()
                        .flex()
                        .justify_center()
                        .gap_3()
                        .flex_wrap()
                        .child(badge("━ 直连", palette.success, palette))
                        .child(badge("┄ 中继", palette.purple, palette))
                        .child(badge("● 在线", palette.success, palette))
                        .child(badge("◌ 离线", palette.muted, palette)),
                )
        } else {
            card(palette).child(muted(
                state
                    .mesh_error
                    .clone()
                    .unwrap_or_else(|| "正在读取拓扑…".into()),
                palette,
            ))
        };
        let tabs = segment(palette).self_start().flex_wrap().children(
            ["N×N 连通矩阵", "Dijkstra 路由表", "本机快速体检"]
                .into_iter()
                .enumerate()
                .map(|(tab, label)| {
                    segment_item(
                        ("diagnosis-tab", tab),
                        label,
                        palette,
                        self.settings.diagnosis_tab == tab,
                        true,
                        cx.listener(move |view, _, _, cx| {
                            view.settings.diagnosis_tab = tab;
                            cx.notify();
                        }),
                    )
                }),
        );
        let table = match self.settings.diagnosis_tab {
            1 => card(palette).child(title("Dijkstra 路由表")).child(
                div()
                    .flex()
                    .flex_col()
                    .gap_0()
                    .child(
                        route_row(
                            muted("目标", palette),
                            muted("虚拟 IP", palette),
                            muted("下一跳", palette),
                            muted("模式", palette),
                            muted("RTT / Cost", palette),
                        )
                        .border_b_1()
                        .border_color(palette.border),
                    )
                    .children(
                        mesh.into_iter()
                            .flat_map(|mesh| &mesh.routes)
                            .enumerate()
                            .map(|(i, route)| {
                                route_row(
                                    title(route.dst_name.clone()),
                                    copy_chip(
                                        ("route-ip", i),
                                        route.dst_ip.to_string(),
                                        self.app.clone(),
                                        palette,
                                        false,
                                        cx,
                                    ),
                                    muted(route.next_hop_name.clone(), palette),
                                    badge(
                                        if route.direct { "直连" } else { "中继" },
                                        if route.direct {
                                            palette.success
                                        } else {
                                            palette.purple
                                        },
                                        palette,
                                    ),
                                    mono(format!("{} / {} ms", route.rtt_ms, route.cost_ms)),
                                )
                                .when(i > 0, |row| row.border_t_1().border_color(palette.border))
                            }),
                    ),
            ),
            2 => self.health_card(state, palette, cx),
            _ => self.matrix_card(mesh, palette, cx),
        };
        base.child(canvas)
            .child(tabs)
            .child(table)
            .children(self.ping_card(palette, cx))
    }

    fn matrix_card(&self, mesh: Option<&MeshSnapshot>, p: Palette, cx: &mut Context<Self>) -> Div {
        let captured = self.topology.matrix.as_ref();
        let live_nodes;
        let (nodes, matrix) = if let Some((snapshot, _)) = captured {
            (&snapshot.nodes, &snapshot.matrix)
        } else if let Some(mesh) = mesh {
            live_nodes = mesh
                .nodes
                .iter()
                .map(|node| hypha_protocol::MatrixNode {
                    id: node.id,
                    name: node.name.clone(),
                    virtual_ip: node.virtual_ip,
                    nat_type: node.nat_type,
                })
                .collect();
            (&live_nodes, &mesh.matrix)
        } else {
            return card(p).child(muted("等待拓扑数据。", p));
        };
        let by_pair: std::collections::HashMap<_, _> = matrix
            .iter()
            .map(|cell| ((cell.from_id, cell.to_id), cell))
            .collect();
        let label = |text: String| mono(text).w(px(98.)).px(px(4.)).flex_shrink_0().truncate();
        let timestamp = captured
            .and_then(|(_, time)| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or_else(
                || "当前路由快照".into(),
                |time| format!("采集时间 {}", crate::desktop::display_time(time.as_secs())),
            );
        card(p)
            .child(
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .gap_2()
                    .child(muted(timestamp, p))
                    .child(button(
                        "matrix-refresh",
                        "重新采集",
                        p,
                        false,
                        self.working.is_none(),
                        cx.listener(|view, _, _, cx| {
                            view.perform(
                                "正在采集连通矩阵…",
                                ControlRequest::MeshMatrix,
                                |view, response, cx| match response {
                                    ControlResponse::MeshMatrix(matrix) => {
                                        view.topology.matrix =
                                            Some((matrix, std::time::SystemTime::now()))
                                    }
                                    _ => view.toast("后台未返回连通矩阵", true, cx),
                                },
                                cx,
                            );
                        }),
                    )),
            )
            .child(
                div()
                    .id("matrix-scroll")
                    .w_full()
                    .min_w_0()
                    .overflow_x_scroll()
                    .child(
                        div()
                            .min_w(px(98.) * (nodes.len() + 1) as f32)
                            .flex()
                            .flex_col()
                            .gap_0()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .min_h(px(36.))
                                    .py(px(5.))
                                    .child(label("源 / 目标".into()))
                                    .children(nodes.iter().map(|node| label(node.name.clone()))),
                            )
                            .children(nodes.iter().map(|src| {
                                div()
                                    .flex()
                                    .items_center()
                                    .min_h(px(36.))
                                    .py(px(5.))
                                    .border_t_1()
                                    .border_color(p.border)
                                    .child(label(src.name.clone()))
                                    .children(nodes.iter().map(|dst| {
                                        let reachable = by_pair
                                            .get(&(src.id, dst.id))
                                            .filter(|cell| cell.online && src.id != dst.id);
                                        if let Some(cell) = reachable {
                                            let from = src.virtual_ip.to_string();
                                            let to = dst.virtual_ip.to_string();
                                            let mode = if cell.direct { "D" } else { "R" };
                                            div().w(px(98.)).flex_shrink_0().child(action(
                                                gpui::SharedString::from(format!(
                                                    "matrix-{}-{}",
                                                    src.id, dst.id
                                                )),
                                                cell.rtt_ms.map_or_else(
                                                    || mode.into(),
                                                    |ms| format!("{mode} {ms} ms"),
                                                ),
                                                p,
                                                ButtonStyle::Active,
                                                self.working.is_none(),
                                                cx.listener(move |view, _, _, cx| {
                                                    view.perform(
                                                        "正在执行跨节点 Ping…",
                                                        ControlRequest::RemotePing {
                                                            from: from.clone(),
                                                            to: to.clone(),
                                                            count: 4,
                                                        },
                                                        |view, response, cx| match response {
                                                            ControlResponse::RemotePing {
                                                                results,
                                                                ..
                                                            } => view.devices.ping = Some(results),
                                                            _ => view.toast(
                                                                "后台未返回 Ping 结果",
                                                                true,
                                                                cx,
                                                            ),
                                                        },
                                                        cx,
                                                    );
                                                }),
                                            ))
                                        } else {
                                            label(if src.id == dst.id {
                                                "—".into()
                                            } else {
                                                "×".into()
                                            })
                                            .text_color(p.quiet)
                                        }
                                    }))
                            })),
                    ),
            )
    }

    fn health_card(&self, state: &State, p: Palette, cx: &mut Context<Self>) -> Div {
        let status = state.status.as_ref().unwrap();
        let readiness = status.readiness.as_ref();
        let tunnel = readiness.is_some_and(|r| r.tunnel_ready) && !status.paused;
        let dns_error = readiness.and_then(|r| r.dns_error.as_deref());
        let dns = tunnel && readiness.is_some_and(|r| r.dns_addr.is_some()) && dns_error.is_none();
        let fake_ip = dns_error.is_some_and(|error| error.contains("Fake-IP"));
        let row = |name, detail: String, ok| {
            div()
                .flex()
                .items_center()
                .gap_2()
                .py(px(7.))
                .child(dot(if ok { p.success } else { p.warning }))
                .child(div().flex_1().child(title(name)).child(muted(detail, p)))
        };
        let expiry = state.cert_expires_at;
        let bypass = format!(
            "fake-ip-filter:\n  - '+.{}'\n  - '{}'",
            status.dns_domain, status.dns_domain
        );
        card(p)
            .child(title("本机快速体检"))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_0()
                    .child(row(
                        "TUN 与本地 IPC",
                        if tunnel {
                            "隧道就绪，本地 IPC 已连接"
                        } else {
                            "本地 IPC 已连接，隧道未就绪"
                        }
                        .into(),
                        tunnel,
                    ))
                    .child(
                        row(
                            "MagicDNS 分流解析",
                            dns_error
                                .unwrap_or(if dns {
                                    "系统解析正常"
                                } else {
                                    "等待 DNS 就绪"
                                })
                                .into(),
                            dns,
                        )
                        .border_t_1()
                        .border_color(p.border),
                    )
                    .child(
                        row(
                            "代理软件 Fake-IP 冲突检测",
                            if fake_ip {
                                "检测到代理返回 Fake-IP"
                            } else if dns {
                                "未检测到冲突"
                            } else {
                                "等待系统 DNS 检查"
                            }
                            .into(),
                            dns,
                        )
                        .border_t_1()
                        .border_color(p.border),
                    )
                    .children(fake_ip.then(|| {
                        div().pb(px(7.)).child(button(
                            "copy-fake-ip",
                            "复制放行配置",
                            p,
                            false,
                            true,
                            cx.listener(move |view, _, _, cx| {
                                view.app
                                    .update(cx, |app, cx| app.copy(bypass.clone(), false, cx))
                            }),
                        ))
                    }))
                    .child(
                        row(
                            "节点证书有效期",
                            expiry.map_or("未读取到本地证书".into(), |time| {
                                let date = crate::desktop::display_time(time);
                                if time != 0 && time <= hypha_config::now_unix_secs() {
                                    format!("已于 {date} 过期")
                                } else {
                                    date
                                }
                            }),
                            expiry.is_some_and(|time| {
                                time == 0 || time > hypha_config::now_unix_secs()
                            }),
                        )
                        .border_t_1()
                        .border_color(p.border),
                    ),
            )
            .child(div().flex().justify_end().child(action(
                "open-details-log",
                "查看详细后台日志 →",
                p,
                ButtonStyle::Ghost,
                true,
                cx.listener(|view, _, _, cx| view.show_logs(cx)),
            )))
    }

    fn select_perspective(&mut self, from: Option<String>, cx: &mut Context<Self>) {
        if from.is_none() {
            self.topology.perspective = None;
            cx.notify();
            return;
        }
        self.perform(
            "正在切换观测视角…",
            ControlRequest::MeshSnapshot { from },
            |view, response, cx| match response {
                ControlResponse::MeshSnapshot(snapshot) => {
                    view.topology.perspective = Some(snapshot)
                }
                _ => view.toast("后台未返回该节点的拓扑", true, cx),
            },
            cx,
        );
    }
}

fn layout(bounds: Bounds<Pixels>, index: usize, total: usize) -> Point<Pixels> {
    if total == 1 {
        return bounds.center();
    }
    if total > 6 {
        let columns = 4;
        let cell = bounds.size.width / columns as f32;
        let row = bounds.size.height / total.div_ceil(columns) as f32;
        return point(
            bounds.left() + cell * (index % columns) as f32 + cell / 2.,
            bounds.top() + row * (index / columns) as f32 + row / 2.,
        );
    }
    let theta =
        index as f32 * std::f32::consts::TAU / total.max(1) as f32 - std::f32::consts::FRAC_PI_2;
    let center = bounds.center();
    point(
        center.x + (bounds.size.width * 0.37) * theta.cos(),
        center.y + (bounds.size.height * 0.35) * theta.sin(),
    )
}

fn graph(
    mesh: MeshSnapshot,
    palette: Palette,
    geometry: std::rc::Rc<std::cell::Cell<Option<Bounds<Pixels>>>>,
) -> Canvas<()> {
    canvas(
        move |bounds, _, _| geometry.set(Some(bounds)),
        move |bounds, _, window, cx| {
            let count = mesh.nodes.len();
            let positions: std::collections::HashMap<_, _> = mesh
                .nodes
                .iter()
                .enumerate()
                .map(|(i, node)| (node.id, layout(bounds, i, count)))
                .collect();
            let mut labels = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for edge in mesh.edges {
                let key = (edge.from_id.min(edge.to_id), edge.from_id.max(edge.to_id));
                if !seen.insert(key) {
                    continue;
                }
                let (Some(start), Some(end)) =
                    (positions.get(&edge.from_id), positions.get(&edge.to_id))
                else {
                    continue;
                };
                let mut path = PathBuilder::stroke(px(1.5));
                let midpoint = point((start.x + end.x) / 2., (start.y + end.y) / 2.);
                path.move_to(*start);
                let (color, label_pos) = if edge.direct {
                    path.line_to(*end);
                    (palette.success, midpoint)
                } else {
                    path = path.dash_array(&[px(5.), px(5.)]);
                    path.curve_to(*end, point(midpoint.x + px(12.), midpoint.y - px(18.)));
                    (
                        palette.purple,
                        point(midpoint.x + px(6.), midpoint.y - px(9.)),
                    )
                };
                if let Ok(path) = path.build() {
                    window.paint_path(path, color);
                }
                if count <= 6 || edge.from_id == mesh.view_id || edge.to_id == mesh.view_id {
                    labels.push((label_pos, color, edge.rtt_ms));
                }
            }
            for (position, color, ms) in labels {
                let mut style = window.text_style();
                style.color = color;
                style.font_family = crate::theme::mono_font().into();
                let text: SharedString = format!("{ms} ms").into();
                let line = window.text_system().shape_line(
                    text.clone(),
                    px(10.),
                    &[style.to_run(text.len())],
                    None,
                );
                let origin = point(position.x - line.width / 2., position.y - px(7.));
                window.paint_quad(
                    fill(
                        Bounds::new(
                            point(origin.x - px(3.), origin.y),
                            size(line.width + px(6.), px(14.)),
                        ),
                        palette.card,
                    )
                    .corner_radii(px(5.)),
                );
                let _ = line.paint(origin, px(14.), TextAlign::Left, None, window, cx);
            }
            for node in &mesh.nodes {
                let p = positions[&node.id];
                let color = if !node.online {
                    palette.muted
                } else if node.is_exit_node {
                    palette.purple
                } else {
                    palette.success
                };
                let mut path = if node.online {
                    PathBuilder::fill()
                } else {
                    PathBuilder::stroke(px(1.8)).dash_array(&[px(3.), px(3.)])
                };
                let radius = node_radius(node.id == mesh.view_id);
                let vertices: Vec<_> = (0..20)
                    .map(|i| {
                        let theta = i as f32 * std::f32::consts::TAU / 20.;
                        point(p.x + radius * theta.cos(), p.y + radius * theta.sin())
                    })
                    .collect();
                path.add_polygon(&vertices, true);
                if let Ok(path) = path.build() {
                    window.paint_path(path, color);
                }
            }
            let font_size = px(13.);
            let line_height = px(18.);
            let padding = px(4.);
            let max_width = if count > 6 {
                bounds.size.width / 4. - px(12.)
            } else {
                (bounds.size.width - padding * 4.).min(px(135.))
            };
            if max_width > px(0.) {
                let mut style = window.text_style();
                style.color = palette.text;
                let mut wrapper = cx.text_system().line_wrapper(style.font(), font_size);
                for node in &mesh.nodes {
                    let p = positions[&node.id];
                    let name: SharedString = node.name.replace(['\r', '\n'], " ").into();
                    let runs = [style.to_run(name.len())];
                    let (name, runs) =
                        wrapper.truncate_line(name, max_width, "…", &runs, TruncateFrom::End);
                    let line = window
                        .text_system()
                        .shape_line(name, font_size, &runs, None);
                    let radius = node_radius(node.id == mesh.view_id);
                    let label_width = line.width + padding * 2.;
                    let left = (p.x - label_width / 2.)
                        .max(bounds.left() + padding)
                        .min(bounds.right() - label_width - padding);
                    let top = if p.y < bounds.center().y {
                        p.y - radius - padding - line_height
                    } else {
                        p.y + radius + padding
                    };
                    window.paint_quad(fill(
                        Bounds::new(point(left, top), size(label_width, line_height)),
                        palette.surface,
                    ));
                    let _ = line.paint(
                        point(left + padding, top),
                        line_height,
                        TextAlign::Left,
                        None,
                        window,
                        cx,
                    );
                }
            }
            if count == 0 {
                window.paint_quad(fill(
                    Bounds::new(bounds.center(), size(px(2.), px(2.))),
                    palette.muted,
                ));
            }
        },
    )
    .size_full()
}

fn node_radius(selected: bool) -> Pixels {
    px(if selected { 12. } else { 8. })
}

fn route_row(
    target: impl IntoElement,
    ip: impl IntoElement,
    hop: impl IntoElement,
    mode: impl IntoElement,
    metrics: impl IntoElement,
) -> Div {
    div()
        .flex()
        .gap_2()
        .items_center()
        .min_h(px(38.))
        .py(px(7.))
        .child(div().flex_1().min_w_0().child(target))
        .child(div().w(px(116.)).child(ip))
        .child(div().flex_1().min_w_0().child(hop))
        .child(div().w(px(52.)).child(mode))
        .child(div().w(px(98.)).child(metrics))
}
