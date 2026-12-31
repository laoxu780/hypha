use gpui::{div, prelude::*, px, Context, Entity, FocusHandle, Subscription, Window};
use gpui_component::input::InputState;
use hypha_protocol::{MatrixSnapshot, MeshSnapshot, PingResult};

use super::{
    open, widgets::*, ClosePanel, FocusSearch, Page, SetupPurpose, ShowDevices, ShowRoutes,
    ShowSecurity, ShowSettings, ShowTopology, WindowKind,
};
use crate::{
    app_state::AppState,
    platform,
    theme::{ui_font, Palette},
};

pub struct MainWindow {
    pub app: Entity<AppState>,
    pub(super) log_view: LogViewState,
    pub(super) settings: SettingsState,
    pub(super) invitation: InvitationState,
    pub(super) topology: TopologyState,
    pub(super) route_editor: RouteEditorState,
    pub(super) devices: DevicesState,
    identity: Option<u32>,
    pub security: super::security::SecurityEditor,
    pub content_scroll: gpui::ScrollHandle,
    pub crl: Option<(u64, Vec<String>)>,
    pub working: Option<&'static str>,
    focus: FocusHandle,
    _appearance: Subscription,
}

pub(super) struct DevicesState {
    pub(super) search: Entity<InputState>,
    pub(super) sort: super::devices::DeviceSort,
    pub(super) hide_offline: bool,
    pub(super) filter: super::devices::DeviceFilter,
    pub(super) expanded: Option<u32>,
    pub(super) ping: Option<Vec<PingResult>>,
}

pub(super) struct RouteEditorState {
    pub(super) routes: Entity<InputState>,
    pub(super) route_baseline: String,
}

pub(super) struct TopologyState {
    pub(super) perspective: Option<Box<MeshSnapshot>>,
    pub(super) graph_bounds: std::rc::Rc<std::cell::Cell<Option<gpui::Bounds<gpui::Pixels>>>>,
    pub(super) matrix: Option<(MatrixSnapshot, std::time::SystemTime)>,
}

pub(super) struct InvitationState {
    pub(super) invite_name: Entity<InputState>,
    pub(super) invite_hours: Entity<InputState>,
    pub(super) invite_relay: bool,
    pub(super) invite_generation: u64,
    pub(super) invite_ip: Entity<InputState>,
    pub(super) invite_token: Option<super::invite_modal::Invitation>,
    pub(super) invite_replace: bool,
}

pub(super) struct SettingsState {
    pub(super) diagnosis_tab: usize,
    pub(super) offline_import: bool,
    pub(super) clear_identity: bool,
    pub(super) confirm: Option<super::settings::Confirmation>,
}

pub(super) struct LogViewState {
    pub(super) log_search: Entity<InputState>,
    pub(super) log_polling: bool,
    pub(super) log_reading: bool,
    pub(super) logs: Option<String>,
    pub(super) log_level: &'static str,
    pub(super) log_autoscroll: bool,
    pub(super) log_scroll: gpui::ScrollHandle,
    pub(super) log_anchor: gpui::ScrollAnchor,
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
        let search = entry(window, cx, "搜索名称 / IP / 版本", "");
        let route_baseline = routes;
        let routes = entry(
            window,
            cx,
            "192.168.1.0/24, 10.0.0.0/24",
            route_baseline.clone(),
        );
        let identity = app
            .read(cx)
            .state
            .status
            .as_ref()
            .map(|status| status.self_id);
        let invite_name = entry(window, cx, "设备名称", "");
        let invite_ip = entry(window, cx, "固定 IP（选填）", "");
        let invite_hours = entry(window, cx, "有效期（小时）", "24");
        let log_search = entry(window, cx, "搜索日志", "");
        for field in [
            &search,
            &routes,
            &invite_name,
            &invite_ip,
            &invite_hours,
            &log_search,
        ] {
            watch(field, cx);
        }
        let content_scroll = gpui::ScrollHandle::new();
        Self {
            log_view: LogViewState {
                log_search,
                log_polling: false,
                log_reading: false,
                logs: None,
                log_level: "全部",
                log_autoscroll: true,
                log_scroll: gpui::ScrollHandle::new(),
                log_anchor: gpui::ScrollAnchor::for_handle(content_scroll.clone()),
            },
            settings: SettingsState {
                diagnosis_tab: 0,
                offline_import: false,
                clear_identity: false,
                confirm: None,
            },
            invitation: InvitationState {
                invite_name,
                invite_hours,
                invite_relay: false,
                invite_generation: 0,
                invite_ip,
                invite_token: None,
                invite_replace: false,
            },
            topology: TopologyState {
                perspective: None,
                graph_bounds: Default::default(),
                matrix: None,
            },
            route_editor: RouteEditorState {
                routes,
                route_baseline,
            },
            devices: DevicesState {
                search,
                sort: Default::default(),
                hide_offline: false,
                filter: Default::default(),
                expanded: None,
                ping: None,
            },
            content_scroll,
            security: super::security::SecurityEditor::new(window, cx),
            app,
            identity,
            crl: None,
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
                    view.devices.ping = Some(results);
                } else {
                    view.toast("后台未返回 Ping 结果", true, cx);
                }
            },
            cx,
        );
    }

    pub(super) fn go(&mut self, page: Page, cx: &mut Context<Self>) {
        if page == Page::Security && !self.app.read(cx).state.has_ca_key {
            return;
        }
        if self.app.read(cx).page != page {
            self.content_scroll.set_offset(gpui::point(px(0.), px(0.)));
        }
        self.app.update(cx, |app, cx| {
            app.page = page;
            cx.notify();
        });
        if page == Page::Security {
            self.load_acl(cx);
        }
        if page == Page::Settings && self.app.read(cx).settings_logs && !self.log_view.log_polling {
            self.start_log_polling(cx);
        }
    }

    fn profile_list(&self, palette: Palette, cx: &mut Context<Self>) -> gpui::Div {
        let app = self.app.read(cx);
        let selected = app
            .profile
            .as_deref()
            .unwrap_or(hypha_config::DEFAULT_PROFILE);
        let ready = app.state.profiles_supported;
        let enabled = !app.busy && self.working.is_none();
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(title("网络"))
                    .child(action(
                        "add-network",
                        "添加",
                        palette,
                        ButtonStyle::Ghost,
                        enabled,
                        cx.listener(|view, _, _, cx| {
                            view.app.update(cx, |_, cx| {
                                open(cx, WindowKind::Setup(SetupPurpose::AddProfile))
                            })
                        }),
                    )),
            )
            .child(
                div()
                    .id("network-list")
                    .max_h(px(170.))
                    .overflow_y_scroll()
                    .children(app.state.profiles.iter().enumerate().map(|(i, profile)| {
                        let name = profile.profile.clone();
                        let toggle = name.clone();
                        let active = profile.active || profile.reconnecting;
                        let title = profile.network_name.clone().unwrap_or_else(|| name.clone());
                        div()
                            .flex()
                            .items_center()
                            .gap_1()
                            .rounded(px(6.))
                            .children(profile.error.as_ref().map(|_| dot(palette.danger)))
                            .child(
                                segment_item(
                                    ("select-network", i),
                                    title,
                                    palette,
                                    selected == name,
                                    enabled,
                                    cx.listener(move |view, _, _, cx| {
                                        view.app.update(cx, |app, cx| {
                                            app.select_profile(name.clone(), cx)
                                        })
                                    }),
                                )
                                .flex_1()
                                .min_w_0(),
                            )
                            .child(button(
                                ("toggle-network", i),
                                if profile.reconnecting {
                                    "取消重连"
                                } else if active {
                                    "断开"
                                } else {
                                    "连接"
                                },
                                palette,
                                false,
                                enabled
                                    && ready
                                    && (profile.error.is_none() || profile.reconnecting),
                                cx.listener(move |view, _, _, cx| {
                                    view.app.update(cx, |app, cx| {
                                        app.toggle_profile(toggle.clone(), active, cx)
                                    })
                                }),
                            ))
                    })),
            )
    }

    fn sidebar(&self, palette: Palette, cx: &mut Context<Self>) -> gpui::Div {
        let profiles =
            (!self.app.read(cx).state.profiles.is_empty()).then(|| self.profile_list(palette, cx));
        let app = self.app.read(cx);
        let status = app.state.status.as_ref();
        let mesh = app.state.mesh.as_deref();
        let update = app
            .update
            .actionable_version(app.preferences.ignored_update_version.as_deref())
            .is_some();
        let network = status.map_or("未连接网络", |status| status.network_name.as_str());
        let cidr = app
            .state
            .cidr
            .as_deref()
            .or_else(|| mesh.map(|mesh| mesh.cidr.as_str()));
        let counts = mesh.map(|mesh| {
            format!(
                "{}/{}",
                if status.is_some_and(|status| status.paused) {
                    0
                } else {
                    mesh.nodes.iter().filter(|node| node.online).count()
                },
                mesh.nodes.len()
            )
        });
        let rules = mesh.map(|mesh| mesh.acl.rule_count.to_string());
        let paused = status.is_some_and(|status| status.paused);
        let (label, color) = if paused {
            ("已暂停", palette.warning)
        } else if status.is_some() {
            ("已连接", palette.success)
        } else {
            ("离线", palette.quiet)
        };
        let rate = |label, value| {
            div()
                .debug_selector(|| format!("sidebar-rate-{label}"))
                .flex()
                .items_center()
                .justify_between()
                .gap_1()
                .whitespace_nowrap()
                .child(muted(label, palette))
                .child(mono(format!("{}/s", bytes(value))))
        };
        let state = self.app.clone();
        div()
            .w(px(224.))
            .flex_shrink_0()
            .h_full()
            .flex()
            .flex_col()
            .px(px(12.))
            .pb(px(12.))
            .pt(px(if cfg!(windows) {
                10.
            } else if cfg!(target_os = "linux") {
                18.
            } else {
                42.
            }))
            .gap(px(12.))
            .bg(palette.sidebar)
            .border_r_1()
            .border_color(palette.border)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(9.))
                    .child(brand(palette))
                    .child(
                        div()
                            .min_w_0()
                            .child(title("Hypha"))
                            .child(
                                mono(network.to_owned())
                                    .truncate()
                                    .text_color(palette.muted),
                            )
                            .children(
                                cidr.map(|cidr| mono(cidr.to_owned()).text_color(palette.quiet)),
                            ),
                    ),
            )
            .child(
                div().flex().flex_col().gap(px(3.)).children(
                    Page::ALL
                        .into_iter()
                        .enumerate()
                        .filter(|(_, (page, _))| *page != Page::Security || app.state.has_ca_key)
                        .map(|(i, (page, label))| {
                            let active = page == app.page;
                            let icon = ["monitor", "route", "network", "shield", "settings"][i];
                            div()
                                .debug_selector(|| format!("nav-{i}"))
                                .id(("nav", i))
                                .role(gpui::Role::Button)
                                .cursor_pointer()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .p(px(9.))
                                .rounded(px(8.))
                                .text_size(px(13.))
                                .text_color(if active { palette.text } else { palette.muted })
                                .when(active, |row| {
                                    row.bg(palette.nav_active)
                                        .shadow_sm()
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                })
                                .hover(move |row| {
                                    row.bg(if active {
                                        palette.nav_active
                                    } else {
                                        palette.nav_hover
                                    })
                                })
                                .child(line_icon(
                                    icon,
                                    if active {
                                        palette.accent
                                    } else {
                                        palette.muted
                                    },
                                    16.,
                                ))
                                .child(div().flex_1().child(label))
                                .children(
                                    match page {
                                        Page::Devices => counts.clone(),
                                        Page::Security => rules.clone(),
                                        _ => None,
                                    }
                                    .map(|count| badge(count, palette.muted, palette)),
                                )
                                .children(
                                    (page == Page::Settings && update)
                                        .then(|| dot(palette.accent).size(px(7.))),
                                )
                                .on_click(cx.listener(move |view, _, _, cx| view.go(page, cx)))
                        }),
                ),
            )
            .children(profiles)
            .child(div().flex_1())
            .child(
                card(palette)
                    .px(px(10.))
                    .py(px(10.))
                    .gap(px(7.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .child(dot(color))
                            .child(
                                div()
                                    .min_w_0()
                                    .flex_1()
                                    .truncate()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .child(
                                        status
                                            .map_or("本机", |status| status.self_name.as_str())
                                            .to_owned(),
                                    ),
                            )
                            .child(badge(label, color, palette)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .rounded(px(7.))
                            .bg(palette.subtle)
                            .p(px(6.))
                            .child(rate("↓ 下载", mesh.map_or(0, |mesh| mesh.total_rx_bps)))
                            .child(rate("↑ 上传", mesh.map_or(0, |mesh| mesh.total_tx_bps))),
                    )
                    .child(button(
                        "pause",
                        if paused {
                            "▶ 恢复连接"
                        } else {
                            "Ⅱ 暂停连接"
                        },
                        palette,
                        paused,
                        status.is_some() && !app.busy,
                        move |_, _, cx| {
                            state.update(cx, |app, cx| {
                                app.change(
                                    hypha_protocol::ControlRequest::SetPaused { paused: !paused },
                                    cx,
                                )
                            });
                        },
                    )),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_1()
                    .child(
                        mono(format!("v{}", app.update.current_version)).text_color(palette.quiet),
                    )
                    .children(status.map(|status| {
                        copy_chip(
                            "sidebar-ip",
                            status.self_ip.to_string(),
                            self.app.clone(),
                            palette,
                            false,
                            cx,
                        )
                    })),
            )
    }
}

impl gpui::Render for MainWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let app = self.app.read(cx);
        let dark = app.preferences.theme.dark(window.appearance());
        let page = if app.page == Page::Security && !app.state.has_ca_key {
            Page::Devices
        } else {
            app.page
        };
        let state = app.state.clone();
        let selected_profile = app
            .profile
            .as_deref()
            .unwrap_or(hypha_config::DEFAULT_PROFILE);
        let profile_offline = state.profiles_supported
            && state
                .profiles
                .iter()
                .any(|profile| profile.profile == selected_profile && !profile.active);
        let jump_to_logs = app.jump_to_logs && page == Page::Settings;
        let invite = app.invite && app.state.can_invite;
        let busy = app.busy;
        let palette = Palette::new(dark);
        use_theme(dark, window, cx);
        if let Some(status) = &state.status {
            let changed_identity = self.identity != Some(status.self_id);
            let advertised = status.advertised_routes.join(", ");
            if changed_identity
                || (self.route_editor.routes.read(cx).value().as_str()
                    == self.route_editor.route_baseline
                    && self.route_editor.route_baseline != advertised)
            {
                self.route_editor.routes.update(cx, |field, cx| {
                    field.set_value(advertised.clone(), window, cx)
                });
            }
            self.route_editor.route_baseline = advertised;
            if changed_identity {
                self.identity = Some(status.self_id);
                self.devices.expanded = None;
                self.topology.perspective = None;
                self.topology.matrix = None;
                self.devices.ping = None;
                self.security.revoke = None;
                self.invitation.invite_token = None;
                self.invitation.invite_generation =
                    self.invitation.invite_generation.wrapping_add(1);
            }
        }
        if jump_to_logs {
            self.log_view.log_anchor.scroll_to(window, cx);
            let app = self.app.clone();
            window.on_next_frame(move |_, cx| app.update(cx, |app, _| app.jump_to_logs = false));
        }
        let content = if page != Page::Settings && state.status.is_none() {
            let app = self.app.clone();
            card(palette)
                .child(line_icon("network", palette.quiet, 22.))
                .child(heading(if state.initial {
                    "正在连接后台服务…"
                } else if profile_offline {
                    "网络未连接"
                } else {
                    "后台服务离线"
                }))
                .child(muted(
                    if profile_offline {
                        "在网络列表中启用后，可查看此网络的设备、路由和安全策略。"
                    } else if state.has_config {
                        "启动已保存的网络以恢复设备连接。"
                    } else {
                        "创建网络或使用邀请码连接设备。"
                    },
                    palette,
                ))
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .flex_wrap()
                        .children((!profile_offline).then(|| {
                            button(
                                "offline-setup",
                                if state.has_config {
                                    "启动后台服务"
                                } else {
                                    "设置 Hypha 网络"
                                },
                                palette,
                                true,
                                !busy,
                                move |_, _, cx| {
                                    app.update(cx, |_, cx| {
                                        open(cx, WindowKind::Setup(SetupPurpose::Default))
                                    })
                                },
                            )
                        }))
                        .child(action(
                            "offline-switch",
                            "添加网络",
                            palette,
                            ButtonStyle::Secondary,
                            !busy,
                            cx.listener(|view, _, _, cx| {
                                view.app.update(cx, |_, cx| {
                                    open(cx, WindowKind::Setup(SetupPurpose::AddProfile))
                                })
                            }),
                        )),
                )
        } else {
            match page {
                Page::Devices => self.devices(&state, palette, cx),
                Page::Routes => self.routes(&state, palette, cx),
                Page::Topology => self.topology(&state, palette, cx),
                Page::Security => self.security(&state, palette, window, cx),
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
                        view.show_logs(cx);
                    }),
                ))
        });
        let location = platform::portable_macos_location().then(|| {
            card(palette).child(muted(
                "请将 Hypha 拖到「应用程序」文件夹后再安装后台服务。",
                palette,
            ))
        });
        let exit_strip = state.status.as_ref().and_then(|status| {
            let exit_state = status.exit_node_status.state;
            if status.exit_off()
                || exit_state == hypha_protocol::ExitNodeState::Unknown && !status.can_close_exit()
            {
                return None;
            }
            let message = if exit_state == hypha_protocol::ExitNodeState::Active {
                status
                    .active_exit_node
                    .as_ref()
                    .filter(|_| {
                        status
                            .readiness
                            .as_ref()
                            .is_some_and(|ready| ready.tunnel_ready)
                            && !status.paused
                    })
                    .map(|node| {
                        let rtt = status
                            .peers
                            .iter()
                            .find(|peer| &peer.name == node)
                            .and_then(|peer| peer.rtt_ms)
                            .map_or_else(String::new, |ms| format!(" ({ms} ms)"));
                        format!("当前全局出口：{node}{rtt}")
                    })
                    .or_else(|| status.exit_description())?
            } else {
                status.exit_description()?
            };
            let app = self.app.clone();
            let color = if status.active_exit_node.is_some() {
                palette.purple
            } else {
                palette.warning
            };
            Some(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .p_2()
                    .rounded(px(8.))
                    .debug_selector(|| "global-exit".into())
                    .bg(color.opacity(0.12))
                    .text_color(color)
                    .child(message)
                    .child(action(
                        "close-global-exit",
                        "关闭出口",
                        palette,
                        ButtonStyle::Secondary,
                        status.can_close_exit() && !busy,
                        move |_, _, cx| {
                            app.update(cx, |app, cx| {
                                app.change(
                                    hypha_protocol::ControlRequest::SetExitNode { target: None },
                                    cx,
                                )
                            })
                        },
                    )),
            )
        });
        let activity = self.working.map(|message| muted(message, palette));
        let overlay = invite.then(|| self.invite_modal(palette, cx));
        let revoke = self.revoke_confirmation(palette, cx);
        let confirmation = self
            .settings
            .confirm
            .clone()
            .map(|action| self.confirmation(action, palette, cx));
        div()
            .track_focus(&self.focus)
            .relative()
            .flex()
            .when(cfg!(windows), |window| window.pt(px(32.)))
            .size_full()
            .bg(palette.surface)
            .text_color(palette.text)
            .font_family(ui_font())
            .text_size(px(13.))
            .on_action(cx.listener(|view, _: &ShowDevices, _, cx| view.go(Page::Devices, cx)))
            .on_action(cx.listener(|view, _: &ShowRoutes, _, cx| view.go(Page::Routes, cx)))
            .on_action(cx.listener(|view, _: &ShowTopology, _, cx| view.go(Page::Topology, cx)))
            .on_action(cx.listener(|view, _: &ShowSecurity, _, cx| {
                let page = if view.app.read(cx).state.has_ca_key {
                    Page::Security
                } else {
                    Page::Settings
                };
                view.go(page, cx);
            }))
            .on_action(cx.listener(|view, _: &ShowSettings, _, cx| view.go(Page::Settings, cx)))
            .on_action(cx.listener(|view, _: &FocusSearch, window, cx| {
                view.go(Page::Devices, cx);
                view.devices
                    .search
                    .update(cx, |search, cx| search.focus(window, cx));
            }))
            .on_action(cx.listener(|view, _: &ClosePanel, _, cx| {
                view.settings.confirm = None;
                view.security.revoke = None;
                view.dismiss_invite(cx);
                view.devices.ping = None;
                cx.notify();
            }))
            .children(cfg!(windows).then(|| {
                div()
                    .absolute()
                    .top_0()
                    .left_0()
                    .w(px(224.))
                    .h(px(32.))
                    .bg(palette.sidebar)
                    .border_r_1()
                    .border_color(palette.border)
            }))
            .child(self.sidebar(palette, cx))
            .child(
                div()
                    .id("content")
                    .debug_selector(|| "content".into())
                    .track_scroll(&self.content_scroll)
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .overflow_x_hidden()
                    .overflow_y_scroll()
                    .px(px(24.))
                    .pt(px(if cfg!(windows) {
                        8.
                    } else if cfg!(target_os = "linux") {
                        20.
                    } else {
                        40.
                    }))
                    .pb(px(20.))
                    .child(
                        div()
                            .max_w(px(780.))
                            .w_full()
                            .min_w_0()
                            .mx_auto()
                            .flex()
                            .flex_col()
                            .gap(px(14.))
                            .children(exit_strip)
                            .children(location)
                            .children(warning)
                            .children(activity)
                            .child(content),
                    ),
            )
            .children((!cfg!(target_os = "linux")).then(|| {
                div()
                    .debug_selector(|| "main-titlebar".into())
                    .absolute()
                    .top_0()
                    .left_0()
                    .right_0()
                    .h(px(32.))
                    .child(
                        gpui_component::TitleBar::new()
                            .h(px(32.))
                            .border_b_0()
                            .bg(gpui::transparent_black())
                            .text_color(palette.muted),
                    )
            }))
            .children(overlay)
            .children(confirmation)
            .children(revoke)
            .children(toast(&self.app, palette, cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::{AppContext, TestAppContext};
    use gpui_component::Root;

    #[gpui::test]
    fn long_live_logs_scroll_without_widening_settings(cx: &mut TestAppContext) {
        let directory = tempfile::tempdir().unwrap();
        let paths = crate::desktop::Paths {
            config: directory.path().join("node.toml"),
            explicit_socket: None,
        };
        cx.update(gpui_component::init);
        let app = cx.new(|_| {
            let mut app = AppState::for_tests(paths);
            app.page = Page::Settings;
            app
        });
        let (root, mut visual) = cx.add_window_view({
            let app = app.clone();
            move |window, cx| {
                let main = cx.new(|cx| MainWindow::new(app, window, cx));
                Root::new(main, window, cx)
            }
        });
        let window_width = px(760.);
        visual.simulate_resize(gpui::size(window_width, px(560.)));
        visual.run_until_parked();
        #[cfg(windows)]
        assert!(
            visual.debug_bounds("content").unwrap().top()
                >= visual.debug_bounds("main-titlebar").unwrap().bottom()
        );
        let selectors = [
            "content",
            "settings-preferences",
            "settings-updates",
            "settings-security",
            "settings-maintenance",
            "external-endpoint",
            "auto-update",
            "export-diagnostics",
        ];
        let horizontal_bounds = |visual: &mut gpui::VisualTestContext| {
            selectors.map(|selector| {
                let bounds = visual
                    .debug_bounds(selector)
                    .unwrap_or_else(|| panic!("Missing settings element {selector}"));
                assert!(
                    bounds.right() <= window_width,
                    "{selector} exceeds window width"
                );
                (bounds.left(), bounds.right())
            })
        };
        let before = horizontal_bounds(&mut visual);
        let main = visual.update(|_, cx| {
            root.read(cx)
                .view()
                .clone()
                .downcast::<MainWindow>()
                .unwrap()
        });
        let scroll = visual.update(|_, cx| {
            main.update(cx, |main, cx| {
                main.log_view.logs = Some(format!(
                    "INFO {}\n{}",
                    "x".repeat(8192),
                    "WARN sample\n".repeat(32)
                ));
                cx.notify();
                main.log_view.log_scroll.clone()
            })
        });
        for expanded in [true, false] {
            visual.update(|_, cx| {
                // Use an in-memory log snapshot so the drawer never reads host logs.
                app.update(cx, |app, cx| {
                    app.settings_logs = expanded;
                    cx.notify();
                })
            });
            visual.run_until_parked();
            assert_eq!(horizontal_bounds(&mut visual), before);
            let drawer = visual.debug_bounds("log-drawer");
            assert_eq!(drawer.is_some(), expanded);
            if let Some(drawer) = drawer {
                assert_eq!(drawer.size.height, px(220.));
                assert!(drawer.right() < before[4].1);
                assert!(scroll.max_offset().x > px(1000.));
                assert!(scroll.max_offset().y > px(0.));
            }
        }
    }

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
        assert_eq!(view.update(|_, cx| app.read(cx).page), Page::Settings);
        view.update(|_, cx| {
            app.update(cx, |app, cx| {
                app.state.has_ca_key = true;
                cx.notify();
            })
        });
        view.simulate_keystrokes(shortcut);
        assert_eq!(view.update(|_, cx| app.read(cx).page), Page::Security);
        view.simulate_keystrokes(if cfg!(target_os = "macos") {
            "cmd-5"
        } else {
            "ctrl-5"
        });
        assert_eq!(view.update(|_, cx| app.read(cx).page), Page::Settings);
    }

    #[gpui::test]
    fn visual_acceptance_for_role_routes_copy_logs_and_empty_states(cx: &mut TestAppContext) {
        let directory = tempfile::tempdir().unwrap();
        let paths = crate::desktop::Paths {
            config: directory.path().join("node.toml"),
            explicit_socket: None,
        };
        cx.update(gpui_component::init);
        let response: hypha_protocol::ControlResponse = serde_json::from_value(serde_json::json!({"Status": {
            "network_name": "qa-mesh", "self_id": 1, "self_name": "desktop", "self_ip": "100.64.0.1",
            "listen_addr": "127.0.0.1:51820", "external_addr": null, "is_relay": false, "dns_domain": "hypha",
            "peers": [{"node_id": 2, "name": "offline", "virtual_ip": "100.64.0.2", "is_relay": false,
                "direct_addr": null, "next_hop": null, "path": [], "rtt_ms": null, "session_established": false, "last_seen_secs_ago": 600}],
            "advertised_routes": ["10.0.0.0/24"], "exit_node_status": { "state": "off", "remaining_split_routes": [], "error": null }
        }})).unwrap();
        let status = crate::desktop::Status::try_from(response).unwrap();
        let app = cx.new(|_| {
            let mut app = AppState::for_tests(paths);
            app.state.initial = false;
            app.state.status = Some(status.clone());
            app
        });
        let (main, mut visual) = cx.add_window_view({
            let app = app.clone();
            move |window, cx| {
                let main = cx.new(|cx| MainWindow::new(app, window, cx));
                Root::new(main, window, cx)
            }
        });
        visual.simulate_resize(gpui::size(px(760.), px(560.)));
        visual.run_until_parked();
        let click = |visual: &mut gpui::VisualTestContext, id| {
            let bounds = visual
                .debug_bounds(id)
                .unwrap_or_else(|| panic!("missing control: {id}"));
            visual.simulate_click(bounds.center(), gpui::Modifiers::default());
            visual.run_until_parked();
        };
        assert!(visual.debug_bounds("nav-3").is_none());
        let download = visual.debug_bounds("sidebar-rate-↓ 下载").unwrap();
        let upload = visual.debug_bounds("sidebar-rate-↑ 上传").unwrap();
        assert_eq!(download.size, upload.size);
        assert!(download.bottom() <= upload.top());
        click(&mut visual, "device-ip-2");
        assert_eq!(
            visual.update(|_, cx| cx.read_from_clipboard().unwrap().text().unwrap()),
            "100.64.0.2"
        );
        assert!(visual.debug_bounds("node-id-2").is_none());
        click(&mut visual, "device-domain-2");
        assert_eq!(
            visual.update(|_, cx| cx.read_from_clipboard().unwrap().text().unwrap()),
            "offline.hypha"
        );
        assert!(visual.debug_bounds("node-id-2").is_none());
        click(&mut visual, "device-row-2");
        assert!(visual.debug_bounds("node-id-2").is_some());
        click(&mut visual, "nav-1");
        assert_eq!(
            visual.debug_bounds("advertise-exit").unwrap().size,
            gpui::size(px(38.), px(22.))
        );
        assert_eq!(
            visual.debug_bounds("accept-routes").unwrap().size,
            gpui::size(px(38.), px(22.))
        );
        assert!(visual.debug_bounds("reset-routes").is_none());
        assert!(visual.debug_bounds("global-exit").is_none());
        click(&mut visual, "sidebar-ip");
        assert_eq!(
            visual.update(|_, cx| cx.read_from_clipboard().unwrap().text().unwrap()),
            "100.64.0.1"
        );
        visual.update(|_, cx| {
            app.update(cx, |app, cx| {
                app.state.has_ca_key = true;
                let status = app.state.status.as_mut().unwrap();
                status.requested_exit_node = Some("gateway".into());
                status.exit_node_status.state = hypha_protocol::ExitNodeState::Waiting;
                cx.notify();
            })
        });
        visual.run_until_parked();
        assert!(visual.debug_bounds("nav-3").is_some());
        assert!(visual.debug_bounds("global-exit").is_some());
        click(&mut visual, "nav-4");
        assert!(visual.debug_bounds("global-exit").is_some());
        assert!(visual.debug_bounds("log-drawer").is_none());
        visual.update(|_, cx| {
            app.update(cx, |app, cx| {
                // The drawer renders through its usual state while log I/O stays out of this test.
                app.settings_logs = true;
                app.state.status = Some(status.clone());
                cx.notify();
            })
        });
        visual.run_until_parked();
        assert!(visual.debug_bounds("log-drawer").is_some());
        visual.update(|_, cx| {
            app.update(cx, |app, cx| {
                app.page = Page::Devices;
                app.state.status.as_mut().unwrap().peers.clear();
                app.state.can_invite = true;
                cx.notify();
            })
        });
        visual.run_until_parked();
        assert!(visual.debug_bounds("first-device-empty").is_some());
        visual.update(|_, cx| {
            app.update(cx, |app, cx| {
                app.state.status = None;
                cx.notify();
            })
        });
        visual.run_until_parked();
        assert!(visual.debug_bounds("offline-setup").is_some());
        assert!(visual.debug_bounds("offline-switch").is_some());
        drop(main);
    }
}
