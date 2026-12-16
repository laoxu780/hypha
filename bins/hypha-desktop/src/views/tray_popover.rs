use hypha_protocol::version::{mesh_latest_version, NodeVersionState};
use std::time::{Duration, Instant};

use gpui::{
    canvas, div, point, prelude::*, px, size, App, Bounds, Canvas, Context, Entity, FocusHandle,
    PathBuilder, Pixels, Subscription, Window, WindowBackgroundAppearance, WindowBounds,
    WindowOptions,
};
use gpui_component::{
    input::{Input, InputState},
    Root,
};
use hypha_protocol::ControlRequest;

use super::{widgets::*, ClosePanel};
use crate::{
    app_state::AppState,
    platform,
    theme::{ui_font, Palette},
    tray::{self, TrayAction},
};

fn suppress_reopen(closed_at: Option<Instant>, now: Instant) -> bool {
    closed_at
        .is_some_and(|closed| now.saturating_duration_since(closed) < Duration::from_millis(250))
}

pub fn toggle_popover(anchor: platform::TrayAnchor, cx: &mut Context<AppState>) {
    let app = cx.entity();
    cx.defer(move |cx| {
        let panel = app.update(cx, |state, _| state.popover.take());
        if let Some(panel) = panel {
            if panel
                .update(cx, |_, window, _| window.remove_window())
                .is_ok()
            {
                return;
            }
        }
        app.update(cx, |state, cx| {
            if state.popover_opening || suppress_reopen(state.popover_closed_at, Instant::now()) {
                return;
            }
            state.popover_closed_at = None;
            state.popover_opening = true;
            let peers = state
                .state
                .status
                .as_ref()
                .map_or(0, tray::online_peer_count);
            let has_update = state
                .update
                .actionable_version(state.preferences.ignored_update_version.as_deref())
                .is_some();
            let notices = usize::from(has_update) + usize::from(tray::needs_repair(&state.state));
            let height = if state.state.status.is_some() {
                (323 + (peers.min(6) * 61).min(238) + usize::from(peers > 6) * 32 + notices * 34)
                    .min(600)
            } else {
                125 + notices * 34
            };
            let (position, display_id) = placement(anchor, px(height as f32), cx);
            let app = cx.entity();
            let view = app.clone();
            let open = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(position.bounds)),
                    window_background: WindowBackgroundAppearance::Transparent,
                    titlebar: None,
                    kind: gpui::WindowKind::PopUp,
                    display_id,
                    is_movable: false,
                    is_resizable: false,
                    is_minimizable: false,
                    ..Default::default()
                },
                move |window, cx| {
                    window.activate_window();
                    let panel = cx.new(|cx| Panel::new(view, position.pointer, window, cx));
                    cx.new(|cx| Root::new(panel, window, cx))
                },
            );
            cx.spawn(async move |_, cx| {
                let result = open.await;
                let _ = app.update(cx, |state, cx| {
                    state.popover_opening = false;
                    match result {
                        Ok(handle) => {
                            state.popover = Some(handle.into());
                        }
                        Err(error) => {
                            state.toast(format!("无法打开托盘面板 · {error:#}"), true, cx)
                        }
                    }
                });
            })
            .detach();
        })
    });
}

const POINTER_HEIGHT: Pixels = px(8.);
const POINTER_HALF_WIDTH: Pixels = px(8.);
const POINTER_MARGIN: Pixels = px(21.);

#[derive(Clone, Copy)]
struct PanelPointer {
    center: Pixels,
    above_card: bool,
}

struct PanelPlacement {
    bounds: Bounds<Pixels>,
    pointer: Option<PanelPointer>,
}

fn placement(
    anchor: platform::TrayAnchor,
    height: Pixels,
    cx: &App,
) -> (PanelPlacement, Option<gpui::DisplayId>) {
    #[cfg(target_os = "macos")]
    let display = anchor.and_then(|(id, anchor)| {
        cx.displays()
            .into_iter()
            .find(|display| display.id() == id)
            .map(|display| (display, anchor))
    });
    #[cfg(target_os = "windows")]
    let display = cx.displays().into_iter().find_map(|display| {
        platform::tray_anchor(display.id(), anchor).map(|anchor| (display, anchor))
    });
    if let Some((display, anchor)) = display {
        (
            panel_bounds(anchor, display.visible_bounds(), height, true),
            Some(display.id()),
        )
    } else if let Some(display) = cx.active_display().or_else(|| cx.primary_display()) {
        let screen = display.visible_bounds();
        let anchor = Bounds::new(
            point(screen.right() - px(16.), screen.top()),
            size(px(0.), px(0.)),
        );
        (
            panel_bounds(anchor, screen, height, false),
            Some(display.id()),
        )
    } else {
        (
            PanelPlacement {
                bounds: Bounds::centered(None, size(px(332.), height), cx),
                pointer: None,
            },
            None,
        )
    }
}

fn panel_bounds(
    anchor: Bounds<Pixels>,
    screen: Bounds<Pixels>,
    preferred_height: Pixels,
    anchored: bool,
) -> PanelPlacement {
    let width = px(332.).min(screen.size.width);
    let has_pointer =
        anchored && width >= POINTER_MARGIN * 2. && screen.size.height > POINTER_HEIGHT;
    let height = (preferred_height + if has_pointer { POINTER_HEIGHT } else { px(0.) })
        .min(screen.size.height);
    let x = (anchor.center().x - width / 2.).clamp(screen.left(), screen.right() - width);
    let below = (anchor.bottom() + px(4.)).max(screen.top());
    let above = (anchor.top() - px(4.)).min(screen.bottom());
    let above_card = if below + height <= screen.bottom() {
        true
    } else if above - height >= screen.top() {
        false
    } else {
        anchor.center().y <= screen.center().y
    };
    let y = if above_card { below } else { above - height }
        .clamp(screen.top(), screen.bottom() - height);
    let pointer = has_pointer.then(|| PanelPointer {
        center: (anchor.center().x - x).clamp(POINTER_MARGIN, width - POINTER_MARGIN),
        above_card,
    });
    PanelPlacement {
        bounds: Bounds::new(point(x, y), size(width, height)),
        pointer,
    }
}

fn draw_pointer(pointer: PanelPointer, palette: Palette) -> Canvas<()> {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let x = bounds.left() + pointer.center;
            let (base, tip) = if pointer.above_card {
                (bounds.bottom(), bounds.top() + px(1.))
            } else {
                (bounds.top(), bounds.bottom() - px(1.))
            };
            let left = point(x - POINTER_HALF_WIDTH, base);
            let right = point(x + POINTER_HALF_WIDTH, base);
            let tip = point(x, tip);
            let mut fill = PathBuilder::fill();
            fill.move_to(left);
            fill.line_to(tip);
            fill.line_to(right);
            fill.close();
            if let Ok(path) = fill.build() {
                window.paint_path(path, palette.card);
            }
            let mut border = PathBuilder::stroke(px(1.));
            border.move_to(left);
            border.line_to(tip);
            border.line_to(right);
            if let Ok(path) = border.build() {
                window.paint_path(path, palette.border_strong);
            }
        },
    )
    .absolute()
    .left_0()
    .right_0()
    .h(POINTER_HEIGHT + px(1.))
    .when(pointer.above_card, |pointer| pointer.top_0())
    .when(!pointer.above_card, |pointer| pointer.bottom_0())
}

struct Panel {
    app: Entity<AppState>,
    search: Entity<InputState>,
    pointer: Option<PanelPointer>,
    focus: FocusHandle,
    activated: bool,
    _appearance: Subscription,
    _activation: Subscription,
}

impl Panel {
    fn new(
        app: Entity<AppState>,
        pointer: Option<PanelPointer>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let search = entry(window, cx, "搜索设备", "");
        watch(&search, cx);
        watch(&app, cx);
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        let appearance = cx.observe_window_appearance(window, |_, _, cx| cx.notify());
        let activated = window.is_window_active();
        let activation = cx.observe_window_activation(window, |view, window, cx| {
            if window.is_window_active() {
                view.activated = true;
            } else if view.activated {
                view.app
                    .update(cx, |app, _| app.popover_closed_at = Some(Instant::now()));
                window.remove_window();
            }
        });
        Self {
            app,
            search,
            pointer,
            focus,
            activated,
            _appearance: appearance,
            _activation: activation,
        }
    }

    fn exit_command(
        &self,
        target: Option<String>,
        selected: bool,
    ) -> impl Fn(&gpui::ClickEvent, &mut Window, &mut App) + 'static {
        let change = self.command(
            TrayAction::Change(ControlRequest::SetExitNode { target }),
            false,
        );
        move |event, window, cx| {
            if !selected {
                change(event, window, cx);
            }
        }
    }

    fn command(
        &self,
        action: TrayAction,
        dismiss: bool,
    ) -> impl Fn(&gpui::ClickEvent, &mut Window, &mut App) + 'static {
        let app = self.app.clone();
        move |_, window, cx| {
            if dismiss {
                window.remove_window();
            }
            app.update(cx, |app, cx| app.dispatch_tray(Some(action.clone()), cx));
        }
    }
}

fn online_peer_labels(connection: &str, count: Option<usize>) -> (String, String) {
    let subtitle = match count {
        Some(0) => format!("{connection} · 暂无对端在线"),
        Some(count) => format!("{connection} · {count} 台对端在线"),
        None => connection.to_owned(),
    };
    (subtitle, format!("在线对端 · {}", count.unwrap_or(0)))
}

impl gpui::Render for Panel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let dark = self
            .app
            .read(cx)
            .preferences
            .theme
            .dark(window.appearance());
        use_theme(dark, window, cx);
        let app = self.app.read(cx);
        let state = &app.state;
        let status = state.status.as_ref();
        let p = Palette::new(dark);
        let latest = status.and_then(|s| {
            mesh_latest_version(
                s.software_version.as_deref().into_iter().chain(
                    s.peers
                        .iter()
                        .filter_map(|peer| peer.software_version.as_deref()),
                ),
            )
        });
        let mut peers = status
            .filter(|status| !status.paused)
            .map(|status| {
                status
                    .peers
                    .iter()
                    .filter(|peer| tray::link_rank(peer) < 2)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        peers.sort_by_key(|peer| (peer.rtt_ms.unwrap_or(u32::MAX), &peer.name));
        let count = peers.len();
        let query = self.search.read(cx).value().trim().to_lowercase();
        peers.retain(|peer| {
            peer.name.to_lowercase().contains(&query)
                || peer.virtual_ip.to_string().contains(&query)
        });
        let (visual, _) = tray::appearance(state, app.busy);
        let (connection, color) = match visual {
            crate::icon::TrayVisualState::ConnectedDirect => ("已连接", p.success),
            crate::icon::TrayVisualState::ConnectedRelay => ("中继连接", p.accent),
            crate::icon::TrayVisualState::ConnectedExitNode => ("全局出口已启用", p.purple),
            crate::icon::TrayVisualState::DegradedWarning => ("连接异常", p.warning),
            crate::icon::TrayVisualState::PausedOrOffline if status.is_some() => {
                ("已暂停", p.warning)
            }
            crate::icon::TrayVisualState::PausedOrOffline => ("后台服务离线", p.quiet),
        };
        let (subtitle, device_heading) =
            online_peer_labels(connection, status.filter(|s| !s.paused).map(|_| count));
        let alert = tray::needs_repair(state);
        let version = app
            .update
            .actionable_version(app.preferences.ignored_update_version.as_deref());
        let header = div()
            .flex()
            .gap_2()
            .items_center()
            .child(brand(p))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(
                        title(status.map_or("Hypha".into(), |status| {
                            format!("Hypha · {}", status.network_name)
                        }))
                        .truncate(),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1()
                            .child(dot(color).size(px(6.)))
                            .child(muted(subtitle, p).truncate()),
                    ),
            )
            .children(status.map(|s| {
                switch(
                    "tray-pause",
                    p,
                    !s.paused,
                    !app.busy,
                    self.command(
                        TrayAction::Change(ControlRequest::SetPaused { paused: !s.paused }),
                        false,
                    ),
                )
            }));
        let notices = div()
            .flex()
            .flex_col()
            .gap_1()
            .children(alert.then(|| {
                let action_value =
                    if state.has_pending || state.recovery_needed || !state.has_config {
                        TrayAction::Setup
                    } else {
                        TrayAction::Repair
                    };
                action(
                    "tray-repair",
                    "查看异常与修复 →",
                    p,
                    ButtonStyle::Secondary,
                    !app.busy,
                    self.command(action_value, true),
                )
                .bg(p.warning_soft)
                .text_color(p.warning_text)
            }))
            .children(version.map(|version| {
                action(
                    "tray-update",
                    format!("发现 v{version} · 查看更新 →"),
                    p,
                    ButtonStyle::Active,
                    !app.busy,
                    self.command(TrayAction::OpenUpdate, true),
                )
            }));
        let local = status.map(|s| {
            let mesh = state.mesh.as_deref();
            div()
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .bg(p.subtle)
                .rounded(px(9.))
                .child(
                    div()
                        .flex()
                        .justify_between()
                        .items_center()
                        .child(
                            title(format!("本机 · {}", s.self_name))
                                .min_w_0()
                                .flex_1()
                                .truncate(),
                        )
                        .children(
                            s.software_version
                                .as_ref()
                                .map(|v| mono(format!("v{v}")).text_color(p.quiet).mr_2()),
                        )
                        .child(
                            mono(format!(
                                "↓ {}/s  ↑ {}/s",
                                bytes(mesh.map_or(0, |mesh| mesh.total_rx_bps)),
                                bytes(mesh.map_or(0, |mesh| mesh.total_tx_bps))
                            ))
                            .text_color(p.muted)
                            .whitespace_nowrap(),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .gap_1()
                        .flex_wrap()
                        .child(copy_chip(
                            "tray-local-ip",
                            s.self_ip.to_string(),
                            self.app.clone(),
                            p,
                            true,
                            cx,
                        ))
                        .child(copy_chip(
                            "tray-local-dns",
                            s.domain(&s.self_name),
                            self.app.clone(),
                            p,
                            true,
                            cx,
                        )),
                )
        });
        let device_rows = status.map(|s| {
            div()
                .flex()
                .flex_col()
                .min_h_0()
                .gap_1()
                .child(muted(device_heading, p))
                .children((count > 6).then(|| Input::new(&self.search)))
                .child(
                    div()
                        .id("tray-devices")
                        .min_h_0()
                        .max_h(px(238.))
                        .overflow_y_scroll()
                        .flex()
                        .flex_col()
                        .children(peers.into_iter().enumerate().map(|(index, peer)| {
                            let id = peer.node_id as usize;
                            let ip = peer.virtual_ip.to_string();
                            let name = s.domain(&peer.name);
                            let preferred = match app.preferences.copy {
                                crate::desktop::CopyPreference::Ip => ip.clone(),
                                crate::desktop::CopyPreference::Domain => name.clone(),
                            };
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .when(index > 0, |row| row.border_t_1().border_color(p.border))
                                .py(px(4.))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .gap_1()
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .min_w_0()
                                                .child(
                                                    div()
                                                        .id(("tray-peer-name", id))
                                                        .cursor_pointer()
                                                        .min_w_0()
                                                        .truncate()
                                                        .child(peer.name.clone())
                                                        .on_click(self.command(
                                                            TrayAction::Copy(preferred),
                                                            false,
                                                        )),
                                                )
                                                .children(peer.software_version.as_ref().map(
                                                    |v| {
                                                        let old = NodeVersionState::classify(
                                                            Some(v),
                                                            latest.as_ref(),
                                                        ) == NodeVersionState::Outdated;
                                                        mono(format!("v{v}"))
                                                            .text_color(if old {
                                                                p.warning_text
                                                            } else {
                                                                p.quiet
                                                            })
                                                            .ml_1()
                                                            .flex_shrink_0()
                                                            .whitespace_nowrap()
                                                            .when(old, |chip| {
                                                                chip.rounded(px(8.))
                                                                    .px_1()
                                                                    .bg(p.warning_soft)
                                                            })
                                                    },
                                                )),
                                        )
                                        .child(
                                            muted(tray::link_text(peer), p)
                                                .flex_shrink_0()
                                                .whitespace_nowrap(),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .gap_1()
                                        .flex_wrap()
                                        .child(copy_chip(
                                            ("tray-peer-ip", id),
                                            ip,
                                            self.app.clone(),
                                            p,
                                            true,
                                            cx,
                                        ))
                                        .child(copy_chip(
                                            ("tray-peer-dns", id),
                                            name,
                                            self.app.clone(),
                                            p,
                                            true,
                                            cx,
                                        )),
                                )
                        })),
                )
        });
        let routing = status.map(|s| {
            let accept = s.accept_routes;
            let selected = s.requested_exit();
            let mut exits = s.exit_nodes.iter().take(2).cloned().collect::<Vec<_>>();
            if let Some(active) = selected.filter(|selected| {
                !exits
                    .iter()
                    .any(|exit| s.exit_target_matches(selected, exit))
            }) {
                exits.insert(0, s.exit_target_name(active).to_owned());
                exits.truncate(2);
            }
            div()
                .flex()
                .flex_col()
                .gap_1()
                .border_t_1()
                .border_color(p.border)
                .pt_2()
                .child(
                    div()
                        .flex()
                        .justify_between()
                        .items_center()
                        .child(muted("全局出口节点", p))
                        .child(muted(
                            tray::compact(
                                selected
                                    .map_or("直接上网", |target| s.exit_target_name(target)),
                                16,
                            ),
                            p,
                        )),
                )
                .child(
                    div()
                        .flex()
                        .gap_1()
                        .flex_wrap()
                        .items_center()
                        .child(
                            action(
                                "tray-exit-off",
                                "直接上网",
                                p,
                                selection(s.exit_off()),
                                s.exit_off() || (s.can_close_exit() && !app.busy),
                                self.exit_command(None, s.exit_off()),
                            )
                            .px(px(6.)),
                        )
                        .children(exits.into_iter().enumerate().map(|(i, name)| {
                            let active =
                                selected.is_some_and(|target| s.exit_target_matches(target, &name));
                            action(
                                ("tray-exit", i),
                                tray::compact(&name, 12),
                                p,
                                selection(active),
                                active || !app.busy,
                                self.exit_command(Some(name), active),
                            )
                            .px(px(6.))
                        })),
                )
                .child(
                    div()
                        .flex()
                        .justify_between()
                        .items_center()
                        .child(muted("接收远端子网", p))
                        .child(switch(
                            "tray-subnet",
                            p,
                            accept,
                            !app.busy,
                            self.command(
                                TrayAction::Change(ControlRequest::SetAcceptRoutes {
                                    enabled: !accept,
                                }),
                                false,
                            ),
                        )),
                )
        });
        let card = div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .rounded(px(12.))
            .bg(p.card)
            .border_1()
            .border_color(p.border_strong)
            .text_color(p.text)
            .text_size(px(13.))
            .font_family(ui_font())
            .child(
                div()
                    .id("tray-content")
                    .min_h_0()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .p_3()
                    .gap_2()
                    .child(header)
                    .when(alert || version.is_some(), |body| body.child(notices))
                    .children(local)
                    .children(device_rows),
            )
            .children(routing.map(|routing| routing.mx(px(12.)).pb(px(8.)).flex_shrink_0()))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_1()
                    .p_2()
                    .border_t_1()
                    .border_color(p.border)
                    .child(button(
                        "tray-open-main",
                        "打开主界面",
                        p,
                        true,
                        true,
                        self.command(TrayAction::Open, true),
                    ))
                    .child(button(
                        "tray-diagnostics",
                        "诊断",
                        p,
                        false,
                        !app.busy,
                        self.command(TrayAction::Diagnostics, false),
                    ))
                    .child(action(
                        "tray-quit",
                        "退出托盘",
                        p,
                        ButtonStyle::Ghost,
                        true,
                        self.command(TrayAction::Quit, true),
                    )),
            );
        div()
            .track_focus(&self.focus)
            .size_full()
            .relative()
            .flex()
            .flex_col()
            .on_action(cx.listener(|_, _: &ClosePanel, window, _| window.remove_window()))
            .when(
                self.pointer.is_some_and(|pointer| pointer.above_card),
                |panel| panel.pt(POINTER_HEIGHT),
            )
            .when(
                self.pointer.is_some_and(|pointer| !pointer.above_card),
                |panel| panel.pb(POINTER_HEIGHT),
            )
            .child(card)
            .children(self.pointer.map(|pointer| draw_pointer(pointer, p)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn popover_labels_count_only_online_peers() {
        assert_eq!(
            online_peer_labels("中继连接", Some(5)),
            ("中继连接 · 5 台对端在线".into(), "在线对端 · 5".into())
        );
        assert_eq!(
            online_peer_labels("已连接", Some(0)),
            ("已连接 · 暂无对端在线".into(), "在线对端 · 0".into())
        );
        assert_eq!(
            online_peer_labels("已暂停", None),
            ("已暂停".into(), "在线对端 · 0".into())
        );
    }

    #[test]
    fn tray_click_after_focus_loss_does_not_reopen_panel() {
        let closed = Instant::now();
        assert!(suppress_reopen(
            Some(closed),
            closed + Duration::from_millis(249)
        ));
        assert!(!suppress_reopen(
            Some(closed),
            closed + Duration::from_millis(250)
        ));
        assert!(!suppress_reopen(None, closed));
    }

    #[test]
    fn tray_panel_opens_inside_top_and_bottom_taskbars() {
        let screen = Bounds::new(point(px(0.), px(24.)), size(px(980.), px(640.)));
        let icon = |y| Bounds::new(point(px(940.), px(y)), size(px(28.), px(22.)));
        let top = panel_bounds(icon(1.), screen, px(525.), true);
        assert_eq!(top.bounds.top(), px(27.));
        assert_eq!(top.bounds.right(), screen.right());
        assert_eq!(top.bounds.size.height, px(533.));
        let top_pointer = top.pointer.unwrap();
        assert!(top_pointer.above_card);
        assert_eq!(top.bounds.left() + top_pointer.center, icon(1.).center().x);

        let bottom = panel_bounds(icon(666.), screen, px(525.), true);
        assert_eq!(bottom.bounds.bottom(), px(662.));
        assert_eq!(bottom.bounds.size.width, px(332.));
        assert!(!bottom.pointer.unwrap().above_card);

        let edge = Bounds::new(point(px(978.), px(1.)), size(px(2.), px(22.)));
        let clamped = panel_bounds(edge, screen, px(525.), true);
        assert_eq!(
            clamped.pointer.unwrap().center,
            clamped.bounds.size.width - POINTER_MARGIN
        );
        assert!(panel_bounds(edge, screen, px(525.), false)
            .pointer
            .is_none());
    }
}
