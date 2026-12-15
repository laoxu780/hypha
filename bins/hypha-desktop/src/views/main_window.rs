use gpui::{div, prelude::*, px, Context, Entity, FocusHandle, Subscription, Window};
use gpui_component::input::InputState;
use hypha_protocol::{MatrixSnapshot, MeshSnapshot, PingResult};

use super::{
    open, widgets::*, ClosePanel, FocusSearch, Page, ShowDevices, ShowRoutes, ShowSettings,
    ShowTopology, WindowKind,
};
use crate::{
    app_state::AppState,
    platform,
    theme::{ui_font, Palette},
};

pub struct MainWindow {
    pub app: Entity<AppState>,
    pub search: Entity<InputState>,
    pub routes: Entity<InputState>,
    pub invite_name: Entity<InputState>,
    pub invite_ip: Entity<InputState>,
    pub remote_from: Entity<InputState>,
    pub remote_to: Entity<InputState>,
    pub log_search: Entity<InputState>,
    pub filter: super::devices::DeviceFilter,
    pub expanded: Option<u32>,
    pub ping: Option<Vec<PingResult>>,
    pub perspective: Option<Box<MeshSnapshot>>,
    pub graph_bounds: std::rc::Rc<std::cell::Cell<Option<gpui::Bounds<gpui::Pixels>>>>,
    pub matrix: Option<(MatrixSnapshot, std::time::SystemTime)>,
    pub logs: Option<String>,
    pub log_level: &'static str,
    pub log_autoscroll: bool,
    pub log_scroll: gpui::ScrollHandle,
    pub crl: Option<(u64, Vec<String>)>,
    pub invite_token: Option<String>,
    pub invite_replace: bool,
    pub confirm: Option<super::settings::Confirmation>,
    pub working: Option<&'static str>,
    focus: FocusHandle,
    _appearance: Subscription,
}

impl MainWindow {
    pub fn new(app: Entity<AppState>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        watch(&app, cx);
        let appearance = cx.observe_window_appearance(window, |_, _, cx| cx.notify());
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        let routes = app
            .read(cx)
            .state
            .status
            .as_ref()
            .map(|s| s.advertised_routes.join(", "))
            .unwrap_or_default();
        let search = entry(window, cx, "搜索设备名、IP 或节点 ID", "");
        let routes = entry(window, cx, "192.168.1.0/24, 10.0.0.0/24", routes);
        let invite_name = entry(window, cx, "设备名称", "");
        let invite_ip = entry(window, cx, "固定 IP（选填）", "");
        let log_search = entry(window, cx, "搜索日志", "");
        for field in [&search, &routes, &invite_name, &invite_ip, &log_search] {
            watch(field, cx);
        }
        Self {
            app,
            search,
            routes,
            invite_name,
            invite_ip,
            remote_from: entry(window, cx, "源设备", ""),
            remote_to: entry(window, cx, "目标设备", ""),
            log_search,
            filter: Default::default(),
            expanded: None,
            ping: None,
            perspective: None,
            graph_bounds: Default::default(),
            matrix: None,
            logs: None,
            log_level: "全部",
            log_autoscroll: true,
            log_scroll: gpui::ScrollHandle::new(),
            crl: None,
            invite_token: None,
            invite_replace: false,
            confirm: None,
            working: None,
            focus,
            _appearance: appearance,
        }
    }

    pub fn perform(
        &mut self,
        message: &'static str,
        request: hypha_protocol::ControlRequest,
        complete: impl FnOnce(&mut Self, hypha_protocol::ControlResponse, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) {
        if self.working.is_some() {
            return;
        }
        let job = self.app.read(cx).control(request);
        self.working = Some(message);
        cx.notify();
        cx.spawn(async move |view, cx| {
            let result = job
                .await
                .map_err(anyhow::Error::from)
                .and_then(|result| result);
            let _ = view.update(cx, |view, cx| {
                view.working = None;
                match result {
                    Ok(response) => complete(view, response, cx),
                    Err(error) => view.toast(format!("{error:#}"), true, cx),
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn toast(&self, text: impl Into<String>, error: bool, cx: &mut Context<Self>) {
        self.app.update(cx, |app, cx| app.toast(text, error, cx));
    }

    pub fn ping(&mut self, target: String, cx: &mut Context<Self>) {
        self.perform(
            "正在 Ping…",
            hypha_protocol::ControlRequest::Ping { target, count: 4 },
            |view, response, cx| {
                if let hypha_protocol::ControlResponse::Ping { results } = response {
                    view.ping = Some(results);
                } else {
                    view.toast("后台未返回 Ping 结果", true, cx);
                }
            },
            cx,
        );
    }

    fn go(&mut self, page: Page, cx: &mut Context<Self>) {
        self.app.update(cx, |app, cx| {
            app.page = page;
            cx.notify();
        });
        if page == Page::Settings {
            self.load_crl(cx);
        }
    }

    fn sidebar(&self, palette: Palette, cx: &mut Context<Self>) -> gpui::Div {
        let app = self.app.read(cx);
        let page = app.page;
        let status = app.state.status.clone();
        let version = app.update.current_version.clone();
        let mesh = app.state.mesh.as_ref();
        let rates = mesh.map(|mesh| {
            format!(
                "↓ {}/s   ↑ {}/s",
                bytes(mesh.total_rx_bps),
                bytes(mesh.total_tx_bps)
            )
        });
        let update = app
            .update
            .actionable_version(app.preferences.ignored_update_version.as_deref())
            .is_some();
        let busy = app.busy;
        div()
            .w(px(216.))
            .flex_shrink_0()
            .h_full()
            .flex()
            .flex_col()
            .p_4()
            .gap_2()
            .bg(palette.sidebar)
            .border_r_1()
            .border_color(palette.border)
            .child(
                div()
                    .text_2xl()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .mb_3()
                    .child("Hypha"),
            )
            .children(
                Page::ALL
                    .into_iter()
                    .enumerate()
                    .map(|(i, (section, label))| {
                        button(
                            ("nav", i),
                            if section == Page::Settings && update {
                                format!("{label}  ●")
                            } else {
                                label.to_owned()
                            },
                            palette,
                            page == section,
                            true,
                            cx.listener(move |view, _, _, cx| view.go(section, cx)),
                        )
                    }),
            )
            .child(div().flex_1())
            .child(
                card(palette)
                    .child(muted(format!("v{version}"), palette))
                    .child(match status {
                        Some(status) => {
                            let paused = status.paused;
                            let app = self.app.clone();
                            div()
                                .flex()
                                .flex_col()
                                .gap_2()
                                .child(status.self_name)
                                .child(muted(
                                    if paused {
                                        "已暂停"
                                    } else {
                                        "后台已连接"
                                    },
                                    palette,
                                ))
                                .children(rates.map(mono))
                                .child(button(
                                    "pause",
                                    if paused {
                                        "恢复连接"
                                    } else {
                                        "暂停连接"
                                    },
                                    palette,
                                    false,
                                    !busy,
                                    move |_, _, cx| {
                                        app.update(cx, |app, cx| {
                                            app.change(
                                                hypha_protocol::ControlRequest::SetPaused {
                                                    paused: !paused,
                                                },
                                                cx,
                                            )
                                        })
                                    },
                                ))
                        }
                        None => muted("后台服务离线", palette),
                    }),
            )
    }
}

impl gpui::Render for MainWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let app = self.app.read(cx);
        let dark = app.preferences.theme.dark(window.appearance());
        let page = app.page;
        let state = app.state.clone();
        let invite = app.invite;
        let busy = app.busy;
        let palette = Palette::new(dark);
        use_theme(dark, window, cx);
        let content = if page != Page::Settings && state.status.is_none() {
            let app = self.app.clone();
            card(palette)
                .child(title(if state.initial {
                    "正在连接后台服务…"
                } else {
                    "后台服务离线"
                }))
                .child(muted(
                    if state.has_config {
                        "启动已保存的网络以恢复设备连接。"
                    } else {
                        "创建网络或使用邀请码连接设备。"
                    },
                    palette,
                ))
                .child(button(
                    "offline-setup",
                    if state.has_config {
                        "启动或修复后台服务"
                    } else {
                        "设置 Hypha 网络"
                    },
                    palette,
                    true,
                    !busy,
                    move |_, _, cx| {
                        app.update(cx, |_, cx| open(cx, WindowKind::Setup { switching: false }))
                    },
                ))
        } else {
            match page {
                Page::Devices => self.devices(&state, palette, cx),
                Page::Routes => self.routes(&state, palette, cx),
                Page::Topology => self.topology(&state, palette, cx),
                Page::Settings => self.settings(&state, palette, cx),
            }
        };
        let warning = state.warning.map(|warning| {
            card(palette)
                .child(div().text_color(palette.warning).child(warning))
                .child(button(
                    "warning-logs",
                    "查看后台日志",
                    palette,
                    false,
                    true,
                    cx.listener(|view, _, _, cx| {
                        view.app.update(cx, |app, cx| {
                            app.settings_logs = true;
                            cx.notify();
                        });
                        view.go(Page::Settings, cx);
                        view.read_logs(cx);
                    }),
                ))
        });
        let location = platform::portable_macos_location().then(|| {
            card(palette).child(muted(
                "请将 Hypha 拖到「应用程序」文件夹后再安装后台服务。",
                palette,
            ))
        });
        let update = self.app.read(cx);
        let update_banner = (page != Page::Settings)
            .then(|| {
                update
                    .update
                    .actionable_version(update.preferences.ignored_update_version.as_deref())
                    .map(|version| {
                        let message = if update.update.staged.is_some() {
                            format!("v{version} 已下载就绪")
                        } else {
                            format!("发现 Hypha v{version}")
                        };
                        card(palette).child(button(
                            "update-banner",
                            message,
                            palette,
                            false,
                            true,
                            cx.listener(|view, _, _, cx| view.go(Page::Settings, cx)),
                        ))
                    })
            })
            .flatten();
        let activity = self.working.map(|message| muted(message, palette));
        let overlay = invite.then(|| self.invite_modal(palette, cx));
        let confirmation = self
            .confirm
            .map(|action| self.confirmation(action, palette, cx));
        div()
            .track_focus(&self.focus)
            .relative()
            .flex()
            .size_full()
            .bg(palette.surface)
            .text_color(palette.text)
            .font_family(ui_font())
            .on_action(cx.listener(|view, _: &ShowDevices, _, cx| view.go(Page::Devices, cx)))
            .on_action(cx.listener(|view, _: &ShowRoutes, _, cx| view.go(Page::Routes, cx)))
            .on_action(cx.listener(|view, _: &ShowTopology, _, cx| view.go(Page::Topology, cx)))
            .on_action(cx.listener(|view, _: &ShowSettings, _, cx| view.go(Page::Settings, cx)))
            .on_action(cx.listener(|view, _: &FocusSearch, window, cx| {
                view.go(Page::Devices, cx);
                view.search
                    .update(cx, |search, cx| search.focus(window, cx));
            }))
            .on_action(cx.listener(|view, _: &ClosePanel, _, cx| {
                view.confirm = None;
                view.ping = None;
                view.app.update(cx, |app, cx| {
                    app.invite = false;
                    cx.notify();
                });
                cx.notify();
            }))
            .child(self.sidebar(palette, cx))
            .child(
                div()
                    .id("content")
                    .flex_1()
                    .h_full()
                    .overflow_y_scroll()
                    .p_5()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .children(location)
                    .children(warning)
                    .children(update_banner)
                    .children(activity)
                    .child(content),
            )
            .children(overlay)
            .children(confirmation)
            .children(toast(&self.app, palette, cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::{AppContext, TestAppContext};
    use gpui_component::Root;

    #[gpui::test]
    fn native_window_routes_keyboard_actions_to_the_selected_page(cx: &mut TestAppContext) {
        let directory = tempfile::tempdir().unwrap();
        let paths = crate::desktop::Paths {
            config: directory.path().join("node.toml"),
            explicit_socket: None,
        };
        cx.update(|cx| {
            gpui_component::init(cx);
            super::super::bind_keys(cx);
        });
        let app = cx.new(|_| AppState::for_tests(paths));
        let (_, view) = cx.add_window_view({
            let app = app.clone();
            move |window, cx| {
                let view = cx.new(|cx| MainWindow::new(app, window, cx));
                Root::new(view, window, cx)
            }
        });
        view.run_until_parked();
        let shortcut = if cfg!(target_os = "macos") {
            "cmd-4"
        } else {
            "ctrl-4"
        };
        view.simulate_keystrokes(shortcut);
        assert_eq!(cx.read(|cx| app.read(cx).page), Page::Settings);
    }
}
