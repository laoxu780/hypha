use gpui::{
    div, prelude::*, px, Context, Div, Entity, ExternalPaths, FocusHandle, Subscription, Window,
};
use gpui_component::input::{Input, InputState, Textarea, TextareaState};
use hypha_config::{NodeConfig, DEFAULT_CIDR};

use super::{open, widgets::*, SetupPurpose, WindowKind};
use crate::{
    app_state::{choose_file, AppState},
    desktop::{self, CreateNetwork, SetupInput, State},
    theme::{ui_font, Palette},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SetupMode {
    Saved,
    Join,
    Create,
}

enum SetupSubmission {
    ActivateDefault(SetupInput),
    SaveProfile { name: String, input: SetupInput },
}

fn submission(purpose: SetupPurpose, name: String, mut input: SetupInput) -> SetupSubmission {
    input.switching = purpose == SetupPurpose::ReplaceDefault;
    match purpose {
        SetupPurpose::AddProfile => SetupSubmission::SaveProfile { name, input },
        SetupPurpose::Default | SetupPurpose::ReplaceDefault => {
            SetupSubmission::ActivateDefault(input)
        }
    }
}

fn default_activation_state(app: &AppState) -> State {
    let mut state = State {
        has_config: app.paths.config.is_file(),
        ..State::default()
    };
    state.read_activation(&app.paths);
    state
}

fn initial_mode(state: &State, purpose: SetupPurpose) -> SetupMode {
    if purpose == SetupPurpose::Default
        && (state.has_config || state.has_pending || state.recovery_needed)
    {
        SetupMode::Saved
    } else {
        SetupMode::Join
    }
}

pub struct SetupWindow {
    app: Entity<AppState>,
    mode: SetupMode,
    purpose: SetupPurpose,
    profile_name: Entity<InputState>,
    advanced: bool,
    token: Entity<TextareaState>,
    join_name: Entity<InputState>,
    network: Entity<InputState>,
    name: Entity<InputState>,
    cidr: Entity<InputState>,
    domain: Entity<InputState>,
    imported: Option<(String, NodeConfig)>,
    copied: Option<&'static str>,
    focus: FocusHandle,
    _appearance: Subscription,
}

impl SetupWindow {
    pub fn new(
        app: Entity<AppState>,
        purpose: SetupPurpose,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        watch(&app, cx);
        let appearance = cx.observe_window_appearance(window, |_, _, cx| cx.notify());
        let mode = initial_mode(&default_activation_state(app.read(cx)), purpose);
        let token =
            cx.new(|cx| TextareaState::new(window, cx).placeholder("邀请码或 hyphactl join 命令"));
        watch(&token, cx);
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        let join_name = entry(window, cx, "设备名（选填）", "");
        let profile_name = entry(window, cx, "例如 office 或 home", "");
        let network = entry(window, cx, "网络名称", "my-mesh");
        let name = entry(window, cx, "本机设备名称", default_name());
        let cidr = entry(window, cx, "IPv4 网段", DEFAULT_CIDR);
        let domain = entry(window, cx, "MagicDNS 后缀", "hypha");
        for field in [&join_name, &network, &name, &cidr, &domain, &profile_name] {
            watch(field, cx);
        }
        Self {
            app,
            mode,
            purpose,
            profile_name,
            advanced: false,
            token,
            join_name,
            network,
            name,
            cidr,
            domain,
            imported: None,
            copied: None,
            focus,
            _appearance: appearance,
        }
    }

    fn create(&self, cx: &gpui::App) -> CreateNetwork {
        CreateNetwork {
            network: self.network.read(cx).value().trim().into(),
            name: self.name.read(cx).value().trim().into(),
            cidr: self.cidr.read(cx).value().trim().into(),
            domain: self.domain.read(cx).value().trim().into(),
        }
    }

    fn activate(&mut self, cx: &mut Context<Self>) {
        let use_saved = self.mode == SetupMode::Saved;
        let input = SetupInput {
            input: (self.mode == SetupMode::Join).then(|| self.token.read(cx).value().to_string()),
            name: (self.mode == SetupMode::Join)
                .then(|| self.join_name.read(cx).value().to_string()),
            config_toml: self
                .imported
                .as_ref()
                .filter(|_| self.mode == SetupMode::Join)
                .map(|(toml, _)| toml.clone()),
            create: (self.mode == SetupMode::Create).then(|| self.create(cx)),
            use_saved,
            switching: false,
            recover: use_saved && default_activation_state(self.app.read(cx)).recovery_needed,
        };
        let profile = self.profile_name.read(cx).value().trim().to_string();
        match submission(self.purpose, profile, input) {
            SetupSubmission::SaveProfile { name, input } => self
                .app
                .update(cx, |app, cx| app.add_profile(name, input, cx)),
            SetupSubmission::ActivateDefault(input) => {
                self.app.update(cx, |app, cx| app.activate(input, cx))
            }
        }
    }

    fn set_purpose(&mut self, purpose: SetupPurpose, mode: SetupMode, cx: &mut Context<Self>) {
        self.purpose = purpose;
        self.mode = mode;
        self.app
            .update(cx, |app, _| app.setup_purpose = Some(purpose));
        cx.notify();
    }

    fn import(&mut self, path: std::path::PathBuf, cx: &mut Context<Self>) {
        let result = (|| -> anyhow::Result<_> {
            anyhow::ensure!(
                std::fs::metadata(&path)?.len() <= 128 * 1024,
                "配置文件过大"
            );
            let text = std::fs::read_to_string(path)?;
            let config = NodeConfig::from_toml(&text)?;
            config.validate_identity()?;
            Ok((text, config))
        })();
        match result {
            Ok(config) => {
                self.mode = SetupMode::Join;
                self.imported = Some(config);
                cx.notify();
            }
            Err(error) => self.app.update(cx, |app, cx| {
                app.toast(format!("无法导入配置 · {error:#}"), true, cx)
            }),
        }
    }

    fn copy(&mut self, label: &'static str, value: String, cx: &mut Context<Self>) {
        self.app.update(cx, |app, cx| app.copy(value, false, cx));
        self.copied = Some(label);
        let timer = cx.background_executor().clone();
        cx.spawn(async move |view, cx| {
            timer.timer(std::time::Duration::from_millis(2500)).await;
            let _ = view.update(cx, |view, cx| {
                if view.copied == Some(label) {
                    view.copied = None;
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    fn dismiss(&self, window: &mut Window, cx: &mut Context<Self>) {
        self.app.update(cx, |app, cx| {
            app.preferences(|prefs| prefs.offered_setup = true, cx)
        });
        window.remove_window();
    }

    fn saved(&self, palette: Palette, cx: &mut Context<Self>) -> Div {
        let app = self.app.read(cx);
        let state = default_activation_state(app);
        let identity = NodeConfig::load(&app.paths.config).ok().and_then(|cfg| {
            let cert = cfg.cert().ok()?;
            Some(format!(
                "{}  ·  {}  ·  {}",
                cfg.network_name, cert.name, cert.virtual_ip
            ))
        });
        let pending_error = state.pending_error.clone();
        let has_pending = state.has_pending;
        let recover = state.recovery_needed;
        let busy = app.busy;
        card(palette)
            .child(title(if recover {
                "恢复上次切换"
            } else {
                "启动已保存网络"
            }))
            .children(identity.map(|info| mono(info)))
            .children(has_pending.then(|| muted("已保存待启用的新身份。", palette)))
            .children(
                pending_error
                    .clone()
                    .map(|error| div().text_color(palette.danger).child(error)),
            )
            .child(button(
                "saved-start",
                if recover {
                    "恢复上次切换"
                } else if has_pending {
                    "启用已保存的新身份"
                } else {
                    "启动后台服务"
                },
                palette,
                true,
                !busy && (recover || pending_error.is_none()),
                cx.listener(|view, _, _, cx| view.activate(cx)),
            ))
            .children((has_pending && !recover).then(|| {
                button(
                    "discard-pending",
                    "放弃待启用身份",
                    palette,
                    false,
                    !busy,
                    cx.listener(|view, _, _, cx| {
                        view.app
                            .update(cx, |app, cx| match desktop::discard_pending(&app.paths) {
                                Ok(()) => {
                                    app.state.read_activation(&app.paths);
                                    app.refresh(cx);
                                }
                                Err(error) => app.toast(format!("{error:#}"), true, cx),
                            });
                    }),
                )
            }))
            .child(button(
                "switch-network",
                "切换默认网络",
                palette,
                false,
                !busy && !recover,
                cx.listener(|view, _, _, cx| {
                    view.set_purpose(SetupPurpose::ReplaceDefault, SetupMode::Join, cx);
                }),
            ))
    }

    fn join(&self, palette: Palette, cx: &mut Context<Self>) -> Div {
        let token = self.token.read(cx).value();
        let name = self.join_name.read(cx).value();
        let preview = (!token.trim().is_empty()).then(|| desktop::preview(&token));
        let name_error = if name.trim().is_empty() {
            None
        } else {
            desktop::validate_name(name.trim()).err()
        };
        let busy = self.app.read(cx).busy;
        let input_valid = self.imported.is_some()
            || (name_error.is_none()
                && preview
                    .as_ref()
                    .is_some_and(|p| p.as_ref().is_ok_and(|data| data["expired"] == false)));
        let details = if let Some((_, config)) = &self.imported {
            config.cert().ok().map(|cert| {
                card(palette)
                    .child(title("离线身份"))
                    .child(mono(format!(
                        "{}  ·  {}  ·  {}",
                        config.network_name, cert.name, cert.virtual_ip
                    )))
                    .child(muted(
                        format!(
                            "证书有效期 · {} · {} CA 私钥",
                            desktop::display_time(cert.expires_at),
                            if config.ca_secret_hex.is_some() {
                                "包含"
                            } else {
                                "无"
                            }
                        ),
                        palette,
                    ))
            })
        } else {
            preview.map(|preview| match preview {
                Ok(info) => card(palette)
                    .child(title(if info["expired"] == true {
                        "邀请码已过期"
                    } else {
                        "邀请码有效"
                    }))
                    .child(mono(format!(
                        "{}  ·  {}  ·  {}",
                        info["network"].as_str().unwrap_or_default(),
                        info["name"].as_str().unwrap_or_default(),
                        info["ip"].as_str().unwrap_or_default()
                    )))
                    .child(muted(
                        format!(
                            "有效期 · {} · TCP 回退{}",
                            desktop::display_time(info["expires_at"].as_u64().unwrap_or(0)),
                            if info["tcp"] == true {
                                "可用"
                            } else {
                                "未配置"
                            }
                        ),
                        palette,
                    )),
                Err(error) => div()
                    .text_sm()
                    .text_color(palette.danger)
                    .child(format!("邀请码无效 · {error}")),
            })
        };
        card(palette)
            .child(title("加入已有网络"))
            .child(muted("粘贴邀请码或 hyphactl join 命令", palette))
            .child(
                Textarea::new(&self.token)
                    .h(px(58.))
                    .disabled(busy || self.imported.is_some()),
            )
            .children(details)
            .child(muted("本机设备名", palette))
            .child(Input::new(&self.join_name).disabled(busy || self.imported.is_some()))
            .children(name_error.map(|error| {
                div()
                    .text_sm()
                    .text_color(palette.danger)
                    .child(error.to_string())
            }))
            .child(
                div()
                    .flex()
                    .gap_2()
                    .flex_wrap()
                    .justify_center()
                    .rounded(px(8.))
                    .border_1()
                    .border_dashed()
                    .border_color(palette.border_strong)
                    .bg(palette.subtle)
                    .child(action(
                        "setup-import",
                        "点击选择或拖入离线 node.toml",
                        palette,
                        ButtonStyle::Ghost,
                        !busy,
                        cx.listener(|_view, _, _, cx| {
                            cx.spawn(async move |view, cx| {
                                match choose_file(cx, "选择 Hypha 节点配置").await {
                                    Ok(Some(path)) => {
                                        let _ = view.update(cx, |view, cx| view.import(path, cx));
                                    }
                                    Ok(None) => {}
                                    Err(error) => {
                                        let _ = view.update(cx, |view, cx| {
                                            view.app.update(cx, |app, cx| {
                                                app.toast(format!("{error:#}"), true, cx)
                                            })
                                        });
                                    }
                                }
                            })
                            .detach();
                        }),
                    ))
                    .children(self.imported.is_some().then(|| {
                        button(
                            "clear-import",
                            "取消导入",
                            palette,
                            false,
                            !busy,
                            cx.listener(|view, _, _, cx| {
                                view.imported = None;
                                cx.notify();
                            }),
                        )
                    })),
            )
            .child(button(
                "join-start",
                match self.purpose {
                    SetupPurpose::AddProfile => "保存网络配置",
                    SetupPurpose::ReplaceDefault => "入网并替换默认网络",
                    SetupPurpose::Default => "入网并启用后台服务",
                },
                palette,
                true,
                input_valid && !busy,
                cx.listener(|view, _, _, cx| view.activate(cx)),
            ))
    }

    fn build(&self, palette: Palette, cx: &mut Context<Self>) -> Div {
        let busy = self.app.read(cx).busy;
        let valid = self.create(cx).validate();
        card(palette)
            .child(title("创建新网络"))
            .child(muted("新网络名称", palette))
            .child(Input::new(&self.network).disabled(busy))
            .child(muted("本机设备名（将作为首个 CA 管理节点）", palette))
            .child(Input::new(&self.name).disabled(busy))
            .child(action(
                "setup-advanced",
                if self.advanced {
                    "高级配置 ⌃"
                } else {
                    "高级配置 ⌄"
                },
                palette,
                selection(self.advanced),
                !busy,
                cx.listener(|view, _, _, cx| {
                    view.advanced = !view.advanced;
                    cx.notify();
                }),
            ))
            .children(self.advanced.then(|| {
                div()
                    .flex()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .child(muted("虚拟网段 CIDR", palette))
                            .child(Input::new(&self.cidr).disabled(busy)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .child(muted("MagicDNS 后缀", palette))
                            .child(Input::new(&self.domain).disabled(busy)),
                    )
            }))
            .children(valid.as_ref().err().map(|error| {
                div()
                    .text_sm()
                    .text_color(palette.danger)
                    .child(error.to_string())
            }))
            .child(button(
                "create-start",
                match self.purpose {
                    SetupPurpose::AddProfile => "创建并保存网络",
                    SetupPurpose::ReplaceDefault => "创建并替换默认网络",
                    SetupPurpose::Default => "创建网络并启用后台服务",
                },
                palette,
                true,
                !busy && valid.is_ok(),
                cx.listener(|view, _, _, cx| view.activate(cx)),
            ))
    }
}

impl gpui::Render for SetupWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let app = self.app.read(cx);
        let dark = app.preferences.theme.dark(window.appearance());
        let busy = app.busy;
        let progress = app.setup_progress;
        let completed = app.setup_result.clone();
        let error = app.setup_error.clone();
        let palette = Palette::new(dark);
        use_theme(dark, window, cx);
        let body = if let Some(status) = completed {
            let ip = status.self_ip.to_string();
            let domain = status.domain(&status.self_name);
            card(palette)
                .child(title("网络已就绪"))
                .child(mono(format!(
                    "{}  ·  {}  ·  {}",
                    status.network_name, ip, domain
                )))
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .flex_wrap()
                        .child(button(
                            "setup-copy-ip",
                            if self.copied == Some("ip") {
                                "已复制"
                            } else {
                                "复制虚拟 IP"
                            },
                            palette,
                            false,
                            true,
                            cx.listener(move |view, _, _, cx| view.copy("ip", ip.clone(), cx)),
                        ))
                        .child(button(
                            "setup-copy-dns",
                            if self.copied == Some("domain") {
                                "已复制"
                            } else {
                                "复制 MagicDNS"
                            },
                            palette,
                            false,
                            true,
                            cx.listener(move |view, _, _, cx| {
                                view.copy("domain", domain.clone(), cx)
                            }),
                        )),
                )
                .child(button(
                    "setup-open-main",
                    "打开主界面",
                    palette,
                    true,
                    true,
                    cx.listener(|view, _, window, cx| {
                        view.app.update(cx, |_, cx| open(cx, WindowKind::Main));
                        window.remove_window();
                    }),
                ))
        } else if self.mode == SetupMode::Saved {
            self.saved(palette, cx)
        } else {
            div()
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    segment(palette)
                        .child(
                            segment_item(
                                "join-tab",
                                "加入已有网络",
                                palette,
                                self.mode == SetupMode::Join,
                                !busy,
                                cx.listener(|view, _, _, cx| {
                                    view.mode = SetupMode::Join;
                                    cx.notify();
                                }),
                            )
                            .flex_1(),
                        )
                        .child(
                            segment_item(
                                "create-tab",
                                "创建新网络",
                                palette,
                                self.mode == SetupMode::Create,
                                !busy,
                                cx.listener(|view, _, _, cx| {
                                    view.mode = SetupMode::Create;
                                    cx.notify();
                                }),
                            )
                            .flex_1(),
                        ),
                )
                .children((self.purpose == SetupPurpose::AddProfile).then(|| {
                    card(palette)
                        .child(title("配置名称"))
                        .child(Input::new(&self.profile_name).disabled(busy))
                }))
                .child(if self.mode == SetupMode::Join {
                    self.join(palette, cx)
                } else {
                    self.build(palette, cx)
                })
        };
        div()
            .id("setup-root")
            .track_focus(&self.focus)
            .relative()
            .size_full()
            .bg(palette.surface)
            .text_color(palette.text)
            .font_family(ui_font())
            .text_size(px(13.))
            .on_drop(cx.listener(|view, paths: &ExternalPaths, _, cx| {
                if !view.app.read(cx).busy && view.mode == SetupMode::Join {
                    if let Some(path) = paths.paths().first() {
                        view.import(path.clone(), cx);
                    }
                }
            }))
            .child(
                div()
                    .id("setup-scroll")
                    .size_full()
                    .overflow_y_scroll()
                    .px(px(22.))
                    .pt(px(if cfg!(target_os = "macos") { 42. } else { 16. }))
                    .pb(px(16.))
                    .flex()
                    .flex_col()
                    .gap_4()
                    .child(
                        div()
                            .flex()
                            .gap(px(10.))
                            .items_center()
                            .child(brand(palette))
                            .child(
                                div()
                                    .child(heading(match self.purpose {
                                        SetupPurpose::Default => "欢迎使用 Hypha",
                                        SetupPurpose::ReplaceDefault => "切换默认网络",
                                        SetupPurpose::AddProfile => "添加独立网络",
                                    }))
                                    .child(muted(
                                        match self.purpose {
                                            SetupPurpose::Default => {
                                                "加入已有网络，或创建自己的 Mesh 网络。"
                                            }
                                            SetupPurpose::ReplaceDefault => {
                                                "启用新身份会重启后台服务，并替换默认网络。"
                                            }
                                            SetupPurpose::AddProfile => {
                                                "保存后可在侧栏独立连接此网络。"
                                            }
                                        },
                                        palette,
                                    )),
                            ),
                    )
                    .children(progress.map(|stage| {
                        card(palette)
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(spinner(palette))
                                    .child(title("正在启用后台服务")),
                            )
                            .children(
                                ["准备身份", "等待管理员授权并安装", "验证隧道与 MagicDNS"]
                                    .into_iter()
                                    .enumerate()
                                    .map(|(i, name)| {
                                        let prefix = if i < usize::from(stage) {
                                            "✓ "
                                        } else if i == usize::from(stage) {
                                            "进行中 · "
                                        } else {
                                            "等待 · "
                                        };
                                        muted(format!("{prefix}{name}"), palette)
                                    }),
                            )
                    }))
                    .children(error.map(|error| {
                        card(palette)
                            .child(div().text_color(palette.danger).child(error))
                            .child(button(
                                "retry-saved",
                                "使用已保存的身份重试",
                                palette,
                                false,
                                !busy,
                                cx.listener(|view, _, _, cx| {
                                    view.set_purpose(SetupPurpose::Default, SetupMode::Saved, cx);
                                }),
                            ))
                    }))
                    .child(body)
                    .child(div().flex().justify_end().child(action(
                        "setup-later",
                        "最小化到托盘",
                        palette,
                        ButtonStyle::Ghost,
                        !busy,
                        cx.listener(|view, _, window, cx| view.dismiss(window, cx)),
                    ))),
            )
            .children(toast(&self.app, palette, cx))
    }
}

fn default_name() -> String {
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .or_else(|| {
            let output = std::process::Command::new("hostname").output().ok()?;
            Some(String::from_utf8_lossy(&output.stdout).into_owned())
        })
        .unwrap_or_default();
    let label = host
        .trim()
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .take(63)
        .collect::<String>();
    let label = label.trim_matches('-');
    if label.is_empty() {
        "desktop".into()
    } else {
        label.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_setup_replacement_and_named_add_have_distinct_entry_points() {
        let state = State {
            has_config: true,
            ..State::default()
        };
        assert_eq!(
            initial_mode(&state, SetupPurpose::Default),
            SetupMode::Saved
        );
        assert_eq!(
            initial_mode(&state, SetupPurpose::ReplaceDefault),
            SetupMode::Join
        );
        assert_eq!(
            initial_mode(&State::default(), SetupPurpose::Default),
            SetupMode::Join
        );
        assert_eq!(
            initial_mode(&state, SetupPurpose::AddProfile),
            SetupMode::Join
        );
        let input = || SetupInput {
            input: None,
            name: None,
            config_toml: None,
            create: None,
            use_saved: false,
            switching: false,
            recover: false,
        };
        assert!(matches!(
            submission(SetupPurpose::Default, String::new(), input()),
            SetupSubmission::ActivateDefault(SetupInput {
                switching: false,
                ..
            })
        ));
        assert!(matches!(
            submission(SetupPurpose::ReplaceDefault, String::new(), input()),
            SetupSubmission::ActivateDefault(SetupInput {
                switching: true,
                ..
            })
        ));
        assert!(
            matches!(submission(SetupPurpose::AddProfile, "office".into(), input()),
            SetupSubmission::SaveProfile { name, input: SetupInput { switching: false, .. } } if name == "office")
        );
        let mut input = CreateNetwork {
            network: "test".into(),
            name: "mac".into(),
            cidr: DEFAULT_CIDR.into(),
            domain: "hypha".into(),
        };
        assert!(input.validate().is_ok());
        input.name = "bad.name".into();
        assert!(input.validate().is_err());
    }
}
