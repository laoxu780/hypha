use gpui::{
    canvas, div, fill, point, prelude::*, px, size, Bounds, Canvas, Context, Div, PathBuilder,
    Pixels, Point, SharedString, TextAlign, TruncateFrom,
};
use gpui_component::input::Input;
use hypha_protocol::{ControlRequest, ControlResponse, MeshSnapshot};

use super::{main_window::MainWindow, widgets::*};
use crate::{desktop::State, theme::Palette};

impl MainWindow {
    pub fn topology(&mut self, state: &State, palette: Palette, cx: &mut Context<Self>) -> Div {
        let mesh = self
            .perspective
            .as_deref()
            .or(state.mesh.as_deref())
            .cloned();
        let mut content = div().flex().flex_col().gap_4().child(title("拓扑与诊断"));
        if let Some(mesh) = &mesh {
            let position = mesh.clone();
            let view = cx.entity();
            content = content.child(
                card(palette)
                    .child(title(format!("观测视角 · {}", mesh.view_name)))
                    .child(
                        div()
                            .id("mesh-graph")
                            .relative()
                            .h(px(300.))
                            .bg(palette.surface)
                            .rounded_md()
                            .child(graph(mesh.clone(), palette, self.graph_bounds.clone()))
                            .on_mouse_down(gpui::MouseButton::Left, move |event, _, cx| {
                                view.update(cx, |view, cx| {
                                    let Some(bounds) = view.graph_bounds.get() else {
                                        return;
                                    };
                                    let count = position.nodes.len();
                                    let nearest =
                                        position.nodes.iter().enumerate().find(|(i, _)| {
                                            let p = layout(bounds, *i, count);
                                            (event.position.x - p.x).abs() < px(18.)
                                                && (event.position.y - p.y).abs() < px(18.)
                                        });
                                    if let Some((_, node)) = nearest {
                                        view.select_perspective(
                                            Some(node.virtual_ip.to_string()),
                                            cx,
                                        );
                                    }
                                })
                            }),
                    )
                    .child(muted(
                        "实线：直连 · 虚线：中继 · 绿色：在线 · 灰色：离线 · 紫色：出口",
                        palette,
                    ))
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .flex_wrap()
                            .child(button(
                                "local-perspective",
                                "本机视角",
                                palette,
                                self.perspective.is_none(),
                                true,
                                cx.listener(|view, _, _, cx| {
                                    view.perspective = None;
                                    cx.notify();
                                }),
                            ))
                            .children(mesh.nodes.iter().enumerate().map(|(i, node)| {
                                let name = node.virtual_ip.to_string();
                                button(
                                    ("graph-node", i),
                                    node.name.clone(),
                                    palette,
                                    mesh.view_id == node.id,
                                    true,
                                    cx.listener(move |view, _, _, cx| {
                                        view.select_perspective(Some(name.clone()), cx)
                                    }),
                                )
                            })),
                    ),
            );
            let app = self.app.clone();
            content = content.child(card(palette).child(title("Dijkstra 路由表")).children(
                mesh.routes.iter().enumerate().map(|(index, route)| {
                    let ip = route.dst_ip.to_string();
                    let app = app.clone();
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .flex_wrap()
                        .child(button(
                            ("copy-route-ip", index),
                            ip.clone(),
                            palette,
                            false,
                            true,
                            move |_, _, cx| {
                                app.update(cx, |app, cx| app.copy(ip.clone(), false, cx))
                            },
                        ))
                        .child(mono(format!(
                            "{} → {} · RTT {} ms · 代价 {} ms",
                            route.dst_name, route.next_hop_name, route.rtt_ms, route.cost_ms
                        )))
                }),
            ));
        } else {
            content = content.child(
                card(palette).child(muted(
                    state
                        .mesh_error
                        .clone()
                        .unwrap_or_else(|| "正在读取拓扑…".into()),
                    palette,
                )),
            );
        }
        content = content.child(
            card(palette)
                .child(title("连通矩阵"))
                .child(button(
                    "matrix-refresh",
                    "采集连通矩阵",
                    palette,
                    false,
                    self.working.is_none(),
                    cx.listener(|view, _, _, cx| {
                        view.perform(
                            "正在采集连通矩阵…",
                            ControlRequest::MeshMatrix,
                            |view, response, cx| match response {
                                ControlResponse::MeshMatrix(matrix) => {
                                    view.matrix = Some((matrix, std::time::SystemTime::now()))
                                }
                                _ => view.toast("后台未返回连通矩阵", true, cx),
                            },
                            cx,
                        );
                    }),
                ))
                .children(self.matrix.as_ref().map(|(snapshot, time)| {
                    let time = time
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs()
                        % 86400;
                    let column = |text: String, color| {
                        mono(text).w(px(100.)).flex_shrink_0().text_color(color)
                    };
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(muted(
                            format!(
                                "采集时间 {:02}:{:02}:{:02} UTC · D 直连 · R 中继 · × 不通",
                                time / 3600,
                                time / 60 % 60,
                                time % 60
                            ),
                            palette,
                        ))
                        .child(
                            div().id("matrix-scroll").overflow_x_scroll().child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .child(
                                        div()
                                            .flex()
                                            .child(column("源 / 目标".into(), palette.muted))
                                            .children(snapshot.nodes.iter().map(|node| {
                                                column(node.name.clone(), palette.text)
                                            })),
                                    )
                                    .children(snapshot.nodes.iter().map(|src| {
                                        div()
                                            .flex()
                                            .child(column(src.name.clone(), palette.text))
                                            .children(snapshot.nodes.iter().map(|dst| {
                                                let cell = snapshot.matrix.iter().find(|cell| {
                                                    cell.from_id == src.id && cell.to_id == dst.id
                                                });
                                                let (text, color) = if src.id == dst.id {
                                                    ("·".into(), palette.muted)
                                                } else if let Some(cell) =
                                                    cell.filter(|cell| cell.online)
                                                {
                                                    (
                                                        format!(
                                                            "{} {} ms",
                                                            if cell.direct { "D" } else { "R" },
                                                            cell.rtt_ms.unwrap_or_default()
                                                        ),
                                                        if cell.direct {
                                                            palette.success
                                                        } else {
                                                            palette.accent
                                                        },
                                                    )
                                                } else {
                                                    ("×".into(), palette.danger)
                                                };
                                                column(text, color)
                                            }))
                                    })),
                            ),
                        )
                })),
        );
        content
            .child(
                card(palette)
                    .child(title("跨节点 Ping"))
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(Input::new(&self.remote_from))
                            .child(Input::new(&self.remote_to)),
                    )
                    .child(button(
                        "remote-ping",
                        "开始 Ping",
                        palette,
                        false,
                        self.working.is_none(),
                        cx.listener(|view, _, _, cx| {
                            let from = view.remote_from.read(cx).value().trim().to_owned();
                            let to = view.remote_to.read(cx).value().trim().to_owned();
                            if from.is_empty() || to.is_empty() {
                                view.toast("请输入源设备与目标设备", true, cx);
                                return;
                            }
                            view.perform(
                                "正在执行跨节点 Ping…",
                                ControlRequest::RemotePing { from, to, count: 4 },
                                |view, response, cx| match response {
                                    ControlResponse::RemotePing { results, .. } => {
                                        view.ping = Some(results)
                                    }
                                    _ => view.toast("后台未返回 Ping 结果", true, cx),
                                },
                                cx,
                            );
                        }),
                    )),
            )
            .children(self.ping_card(palette, cx))
    }

    fn select_perspective(&mut self, from: Option<String>, cx: &mut Context<Self>) {
        self.perform(
            "正在切换观测视角…",
            ControlRequest::MeshSnapshot { from },
            |view, response, cx| match response {
                ControlResponse::MeshSnapshot(snapshot) => view.perspective = Some(snapshot),
                _ => view.toast("后台未返回该节点的拓扑", true, cx),
            },
            cx,
        );
    }
}

fn layout(bounds: Bounds<Pixels>, index: usize, total: usize) -> Point<Pixels> {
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
            for edge in mesh.edges {
                let (Some(start), Some(end)) =
                    (positions.get(&edge.from_id), positions.get(&edge.to_id))
                else {
                    continue;
                };
                let mut path = PathBuilder::stroke(px(1.5));
                if !edge.direct {
                    path = path.dash_array(&[px(5.), px(5.)]);
                }
                path.move_to(*start);
                path.curve_to(
                    *end,
                    point(
                        (start.x + end.x) / 2. + px(12.),
                        (start.y + end.y) / 2. - px(18.),
                    ),
                );
                if let Ok(path) = path.build() {
                    window.paint_path(
                        path,
                        if edge.direct {
                            palette.accent
                        } else {
                            palette.muted
                        },
                    );
                }
            }
            for node in &mesh.nodes {
                let p = positions[&node.id];
                let color = if node.is_exit_node {
                    gpui::rgb(0x8254ce).into()
                } else if node.online {
                    palette.success
                } else {
                    palette.muted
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
            let max_width = (bounds.size.width - padding * 4.).min(px(160.));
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
                    let line = window.text_system().shape_line(name, font_size, &runs, None);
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
