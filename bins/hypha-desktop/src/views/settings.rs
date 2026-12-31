use crate::desktop::security::policy_request;
use gpui::{div, prelude::*, px, Context, Div};
use hypha_protocol::{ControlRequest, ControlResponse};
use hypha_updater::manifest::{Eligibility, Manifest};

use super::{main_window::MainWindow, open, widgets::*, Page, SetupPurpose, WindowKind};
use crate::{
    app_state::choose_file,
    desktop::{self, CopyPreference, SetupInput, State},
    platform,
    theme::{Palette, ThemeMode},
};

#[derive(Clone)]
pub enum Confirmation {
    Update,
    Uninstall,
    RemoveProfile(hypha_config::ProfileId),
}

fn release_notes<'a>(
    manifest: &'a Manifest,
    eligibility: &Eligibility,
    version: Option<&str>,
) -> (Option<&'a str>, Option<&'a str>) {
    match eligibility {
        Eligibility::Available if version.is_some() => {
            (manifest.notes.as_deref(), manifest.notes_url.as_deref())
        }
        Eligibility::MigrationRequired { .. } => (
            manifest.notes.as_deref(),
            manifest
                .notes_url
                .as_deref()
                .or(Some("https://github.com/laoxu780/hypha/releases")),
        ),
        _ => (None, None),
    }
}

impl MainWindow {
    pub fn settings(&mut self, state: &State, palette: Palette, cx: &mut Context<Self>) -> Div {
        let app = self.app.read(cx);
        let preferences = app.preferences.clone();
        let autostart = app.autostart;
        let update = app.update.clone();
        let busy = app.busy;
        let show_logs = app.settings_logs;
        let version = update
            .actionable_version(preferences.ignored_update_version.as_deref())
            .map(str::to_owned);
        let apply = version.is_some() && update.can_download();
        let download_label = version
            .as_ref()
            .and_then(|version| {
                update.available.as_ref()?.target().map(|target| {
                    format!(
                        "下载 v{version} ({:.1} MB)",
                        target.size as f64 / 1_000_000.
                    )
                })
            })
            .unwrap_or_else(|| "下载更新".into());
        let result = update
            .error
            .clone()
            .or_else(|| {
                update
                    .staged
                    .as_ref()
                    .map(|staged| format!("v{} 已下载，签名与完整性校验通过", staged.version))
            })
            .or_else(|| version.as_ref().map(|version| format!("已发现 v{version}")))
            .or_else(|| {
                update
                    .available
                    .as_ref()
                    .filter(|info| info.eligibility == Eligibility::Current)
                    .map(|_| "当前版本无需更新".into())
            });
        let (notes, notes_url) = update
            .available
            .as_ref()
            .map(|info| release_notes(&info.manifest, &info.eligibility, version.as_deref()))
            .unwrap_or_default();
        let migration = update
            .available
            .as_ref()
            .and_then(|info| match &info.eligibility {
                Eligibility::MigrationRequired { notice } => Some(notice.clone()),
                _ => None,
            });
        let strategy_hint = update
            .available
            .as_ref()
            .and_then(|info| match &info.strategy {
                hypha_updater::strategy::UpdateStrategy::SelfReplace { .. } => None,
                hypha_updater::strategy::UpdateStrategy::UnraidPlugin { .. } => {
                    Some("请在 Unraid 插件页面安装更新")
                }
                hypha_updater::strategy::UpdateStrategy::ExternalManaged { .. } => {
                    Some("请通过原安装方式升级 Hypha")
                }
                hypha_updater::strategy::UpdateStrategy::Blocked { .. } => {
                    Some("请将 Hypha 安装到可写位置后更新")
                }
            });
        let downloading = update.cancel.is_some();
        let update_idle = !update.checking && !downloading && !update.updating && !busy;
        let acl = state.mesh.as_ref().map(|mesh| mesh.acl.clone());
        let available = state.status.is_some();
        let saved = app.paths.config.is_file();
        let selected_profile = app.profile.as_deref().and_then(|name| {
            let id = hypha_config::ProfileId::new(name)
                .ok()
                .filter(|id| !id.is_default())?;
            let profile = state
                .profiles
                .iter()
                .find(|profile| profile.profile == id.as_str())?;
            Some((
                id,
                profile.network_name.clone(),
                profile.active || profile.reconnecting,
            ))
        });
        let app = self.app.clone();
        let folder = app.clone();
        let network_switch = app.clone();
        let check = app.clone();
        let reset = app.clone();
        let ignore = app.clone();
        let reinstall = app.clone();
        let prefs = card(palette)
            .debug_selector(|| "settings-preferences".into())
            .child(title("通用与外观"))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_0()
                    .child(setting_row(
                        "外观主题",
                        segment(palette).children(ThemeMode::OPTIONS.into_iter().enumerate().map(
                            |(i, (theme, label))| {
                                let app = app.clone();
                                segment_item(
                                    ("appearance", i),
                                    label,
                                    palette,
                                    theme == preferences.theme,
                                    true,
                                    move |_, _, cx| {
                                        app.update(cx, |app, cx| {
                                            app.preferences(|prefs| prefs.theme = theme, cx)
                                        })
                                    },
                                )
                            },
                        )),
                    ))
                    .child(
                        setting_row(
                            "托盘点击设备默认复制",
                            segment(palette).children(
                                [
                                    (CopyPreference::Ip, "虚拟 IP"),
                                    (CopyPreference::Domain, "MagicDNS"),
                                ]
                                .into_iter()
                                .enumerate()
                                .map(|(i, (copy, label))| {
                                    let app = app.clone();
                                    segment_item(
                                        ("tray-copy-option", i),
                                        label,
                                        palette,
                                        copy == preferences.copy,
                                        true,
                                        move |_, _, cx| {
                                            app.update(cx, |app, cx| {
                                                app.preferences(|prefs| prefs.copy = copy, cx)
                                            })
                                        },
                                    )
                                }),
                            ),
                        )
                        .border_t_1()
                        .border_color(palette.border),
                    )
                    .child(
                        setting_row(
                            "登录后自动启动托盘",
                            switch("autostart", palette, autostart, true, {
                                let app = app.clone();
                                move |_, _, cx| {
                                    app.update(cx, |app, cx| {
                                        match platform::set_autostart(!autostart) {
                                            Ok(()) => {
                                                app.autostart = platform::is_autostart_enabled();
                                                cx.notify();
                                            }
                                            Err(error) => app.toast(format!("{error:#}"), true, cx),
                                        }
                                    })
                                }
                            }),
                        )
                        .border_t_1()
                        .border_color(palette.border),
                    )
                    .child(
                        setting_row(
                            "显示外网反射地址",
                            switch(
                                "external-endpoint",
                                palette,
                                preferences.show_external,
                                true,
                                {
                                    let app = app.clone();
                                    move |_, _, cx| {
                                        app.update(cx, |app, cx| {
                                            app.preferences(
                                                |p| p.show_external = !p.show_external,
                                                cx,
                                            )
                                        })
                                    }
                                },
                            ),
                        )
                        .border_t_1()
                        .border_color(palette.border),
                    ),
            );
        let updates = card(palette)
            .debug_selector(|| "settings-updates".into())
            .child(
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .gap_2()
                    .flex_wrap()
                    .child(title("软件更新"))
                    .children(
                        version
                            .as_ref()
                            .map(|version| badge(format!("v{version}"), palette.accent, palette)),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_0()
                    .child(setting_row(
                        "更新通道",
                        segment(palette).children(
                            [
                                (hypha_updater::manifest::Channel::Stable, "稳定版"),
                                (hypha_updater::manifest::Channel::Beta, "测试版"),
                            ]
                            .into_iter()
                            .enumerate()
                            .map(|(i, (channel, label))| {
                                segment_item(
                                    ("update-channel", i),
                                    label,
                                    palette,
                                    update.channel == channel,
                                    update_idle,
                                    cx.listener(move |view, _, _, cx| {
                                        view.app.update(cx, |app, cx| {
                                            app.set_update_channel(channel, cx)
                                        })
                                    }),
                                )
                            }),
                        ),
                    ))
                    .child(
                        setting_row(
                            "自动检查更新",
                            switch(
                                "auto-update",
                                palette,
                                preferences.auto_check_updates,
                                true,
                                cx.listener(move |view, _, _, cx| {
                                    view.app.update(cx, |app, cx| {
                                        app.preferences(
                                            |prefs| {
                                                prefs.auto_check_updates = !prefs.auto_check_updates
                                            },
                                            cx,
                                        )
                                    })
                                }),
                            ),
                        )
                        .border_t_1()
                        .border_color(palette.border),
                    )
                    .child(
                        setting_row(
                            "自动下载更新",
                            switch(
                                "auto-download",
                                palette,
                                preferences.auto_download_updates,
                                update_idle,
                                cx.listener(move |view, _, _, cx| {
                                    view.app.update(cx, |app, cx| {
                                        app.preferences(
                                            |prefs| {
                                                prefs.auto_download_updates =
                                                    !prefs.auto_download_updates
                                            },
                                            cx,
                                        )
                                    })
                                }),
                            ),
                        )
                        .border_t_1()
                        .border_color(palette.border),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(10.))
                    .border_t_1()
                    .border_color(palette.border)
                    .pt(px(10.))
                    .child(muted(
                        format!(
                            "当前 v{} · {}{}",
                            update.current_version,
                            match update.channel {
                                hypha_updater::manifest::Channel::Stable => "稳定版",
                                hypha_updater::manifest::Channel::Beta => "测试版",
                            },
                            update
                                .last_checked_at
                                .map(|time| format!(
                                    " · 上次检查 {}",
                                    desktop::last_check_time(time)
                                ))
                                .unwrap_or_default()
                        ),
                        palette,
                    ))
                    .children(result.map(|message| muted(message, palette)))
                    .children(notes.map(|notes| muted(notes.to_owned(), palette)))
                    .children(migration.clone().map(|notice| muted(notice, palette)))
                    .children(strategy_hint.map(|hint| muted(hint, palette)))
                    .children(downloading.then(|| {
                        let progress = update.progress;
                        let fraction = progress
                            .map_or(0., |p| p.downloaded as f32 / p.total as f32)
                            .clamp(0., 1.);
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(muted(
                                progress.map_or_else(
                                    || "正在连接更新镜像…".into(),
                                    |p| {
                                        format!(
                                            "{:.1} / {:.1} MB · {:.1} MB/s · 镜像 {}",
                                            p.downloaded as f64 / 1e6,
                                            p.total as f64 / 1e6,
                                            p.speed_bps as f64 / 1e6,
                                            p.mirror_index + 1
                                        )
                                    },
                                ),
                                palette,
                            ))
                            .child(
                                div()
                                    .w_full()
                                    .h(px(5.))
                                    .bg(palette.surface)
                                    .rounded_md()
                                    .child(
                                        div()
                                            .w(gpui::relative(fraction))
                                            .h_full()
                                            .bg(palette.accent)
                                            .rounded_md(),
                                    ),
                            )
                    }))
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .flex_wrap()
                            .child(button(
                                "check-update",
                                if update.checking {
                                    "正在检查…"
                                } else {
                                    "检查更新"
                                },
                                palette,
                                false,
                                update_idle,
                                move |_, _, cx| {
                                    check.update(cx, |app, cx| app.check_update(true, cx))
                                },
                            ))
                            .children(downloading.then(|| {
                                button(
                                    "cancel-download",
                                    "取消下载",
                                    palette,
                                    false,
                                    true,
                                    cx.listener(|view, _, _, cx| {
                                        view.app.update(cx, |app, _| app.cancel_update_download())
                                    }),
                                )
                            }))
                            .children((apply && update.staged.is_none() && !downloading).then(
                                || {
                                    button(
                                        "download-update",
                                        download_label,
                                        palette,
                                        true,
                                        update_idle,
                                        cx.listener(|view, _, _, cx| {
                                            view.app.update(cx, |app, cx| app.download_update(cx))
                                        }),
                                    )
                                },
                            ))
                            .children(update.staged.as_ref().filter(|_| apply).map(|staged| {
                                button(
                                    "apply-update",
                                    if update.updating {
                                        "正在安装…".into()
                                    } else if update.error.is_some() {
                                        "重试安装".into()
                                    } else {
                                        format!("立即重启更新至 v{}", staged.version)
                                    },
                                    palette,
                                    true,
                                    update_idle,
                                    cx.listener(|view, _, _, cx| {
                                        view.settings.confirm = Some(Confirmation::Update);
                                        cx.notify();
                                    }),
                                )
                            }))
                            .children(notes_url.map(str::to_owned).map(|url| {
                                button(
                                    "update-notes",
                                    if migration.is_some() {
                                        "前往下载页面"
                                    } else {
                                        "查看发行说明"
                                    },
                                    palette,
                                    false,
                                    true,
                                    cx.listener(move |view, _, _, cx| {
                                        if let Err(error) = platform::open_release_notes(&url) {
                                            view.toast(
                                                format!("无法打开浏览器 · {error:#}"),
                                                true,
                                                cx,
                                            );
                                        }
                                    }),
                                )
                            }))
                            .children(
                                version
                                    .filter(|_| preferences.ignored_update_version.is_none())
                                    .map(|version| {
                                        button(
                                            "ignore-update",
                                            "忽略此版本",
                                            palette,
                                            false,
                                            !busy,
                                            move |_, _, cx| {
                                                ignore.update(cx, |app, cx| {
                                                    app.preferences(
                                                        |p| {
                                                            p.ignored_update_version =
                                                                Some(version.clone())
                                                        },
                                                        cx,
                                                    )
                                                })
                                            },
                                        )
                                    }),
                            )
                            .children(preferences.ignored_update_version.as_ref().map(|_| {
                                button(
                                    "reset-ignored-update",
                                    "恢复提醒",
                                    palette,
                                    false,
                                    true,
                                    move |_, _, cx| {
                                        reset.update(cx, |app, cx| {
                                            app.preferences(|p| p.ignored_update_version = None, cx)
                                        })
                                    },
                                )
                            })),
                    ),
            );
        let security = (!state.has_ca_key).then(|| {
            card(palette)
                .debug_selector(|| "settings-security".into())
                .child(title("网络安全策略"))
                .child(muted(
                    acl.and_then(|acl| acl.seq).map_or_else(
                        || {
                            if available {
                                "安全策略：未读取到生效策略".into()
                            } else {
                                "安全策略：后台服务离线".into()
                            }
                        },
                        |seq| format!("安全策略：已启用 · seq #{seq}（由管理员维护）"),
                    ),
                    palette,
                ))
                .child(div().flex().justify_start().child(action(
                    "offline-policy",
                    "离线管理员导入签名策略…",
                    palette,
                    ButtonStyle::Secondary,
                    true,
                    cx.listener(|view, _, _, cx| {
                        view.settings.offline_import = !view.settings.offline_import;
                        cx.notify();
                    }),
                )))
                .children(self.settings.offline_import.then(|| {
                    div()
                        .flex()
                        .gap_2()
                        .flex_wrap()
                        .child(button(
                            "import-acl",
                            "导入签名 ACL",
                            palette,
                            false,
                            available && !busy,
                            cx.listener(|view, _, _, cx| view.import_policy(false, cx)),
                        ))
                        .child(button(
                            "import-crl",
                            "导入签名 CRL",
                            palette,
                            false,
                            available && !busy,
                            cx.listener(|view, _, _, cx| view.import_policy(true, cx)),
                        ))
                        .child(button(
                            "export-acl-draft",
                            "导出 ACL 草稿",
                            palette,
                            false,
                            true,
                            cx.listener(|view, _, _, cx| view.export_acl_draft(cx)),
                        ))
                }))
        });
        let service = div()
            .flex()
            .gap_2()
            .flex_wrap()
            .child(button(
                "switch-network",
                "切换默认网络",
                palette,
                false,
                !busy,
                move |_, _, cx| {
                    network_switch.update(cx, |_, cx| {
                        open(cx, WindowKind::Setup(SetupPurpose::ReplaceDefault))
                    })
                },
            ))
            .child(button(
                "reinstall-daemon",
                "重装或升级后台服务",
                palette,
                false,
                saved && !busy,
                move |_, _, cx| {
                    reinstall.update(cx, |app, cx| {
                        app.activate(
                            SetupInput {
                                input: None,
                                name: None,
                                config_toml: None,
                                create: None,
                                use_saved: true,
                                switching: false,
                                recover: false,
                            },
                            cx,
                        )
                    })
                },
            ))
            .child(action(
                "uninstall-daemon",
                "卸载后台服务",
                palette,
                ButtonStyle::Danger,
                saved && !busy,
                cx.listener(|view, _, _, cx| {
                    view.settings.clear_identity = false;
                    view.settings.confirm = Some(Confirmation::Uninstall);
                    cx.notify();
                }),
            ))
            .child(button(
                "config-folder",
                "打开配置目录",
                palette,
                false,
                true,
                move |_, _, cx| {
                    folder.update(cx, |app, cx| {
                        if let Err(error) = platform::open_folder(app.paths.dir()) {
                            app.toast(format!("{error:#}"), true, cx);
                        }
                    })
                },
            ));
        #[cfg(target_os = "macos")]
        let service = {
            let app = self.app.clone();
            service.child(button(
                "install-cli",
                "安装 hyphactl 到 PATH",
                palette,
                false,
                !busy,
                move |_, _, cx| {
                    app.update(cx, |app, cx| {
                        app.maintenance(
                            |_| platform::install_cli_on_path(),
                            |app, (), cx| app.toast("已安装 hyphactl", false, cx),
                            cx,
                        )
                    })
                },
            ))
        };
        let logs = card(palette)
            .id("service-maintenance")
            .debug_selector(|| "settings-maintenance".into())
            .anchor_scroll(Some(self.log_view.log_anchor.clone()))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .flex_wrap()
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(145.))
                            .child(title("服务维护与后台日志"))
                            .child(muted("查看后台服务事件或导出诊断报告。", palette)),
                    )
                    .child(button(
                        "read-logs",
                        if show_logs {
                            "收起日志 ⌃"
                        } else {
                            "查看实时日志 ⌄"
                        },
                        palette,
                        false,
                        true,
                        cx.listener(move |view, _, _, cx| {
                            if show_logs {
                                view.app.update(cx, |app, cx| {
                                    app.settings_logs = false;
                                    cx.notify();
                                });
                            } else {
                                view.show_logs(cx);
                            }
                        }),
                    ))
                    .child(button(
                        "export-diagnostics",
                        "导出脱敏报告",
                        palette,
                        true,
                        !busy,
                        cx.listener(|view, _, _, cx| view.export_logs(cx)),
                    )),
            )
            .children(show_logs.then(|| self.render_logs(palette, cx)))
            .child(service);
        div()
            .flex()
            .flex_col()
            .gap(px(14.))
            .child(heading("系统设置"))
            .child(prefs)
            .child(updates)
            .children(security)
            .children(selected_profile.map(|(id, name, active)| {
                let name = name.unwrap_or_else(|| id.to_string());
                card(palette)
                    .child(title(format!("网络配置 · {name}")))
                    .children(
                        active.then(|| muted("请先在网络列表中断开此网络，再删除配置。", palette)),
                    )
                    .child(action(
                        "remove-profile",
                        "删除网络",
                        palette,
                        ButtonStyle::Danger,
                        !busy && !active,
                        cx.listener(move |view, _, _, cx| {
                            view.settings.confirm = Some(Confirmation::RemoveProfile(id.clone()));
                            cx.notify();
                        }),
                    ))
            }))
            .child(logs)
    }

    pub(super) fn show_logs(&mut self, cx: &mut Context<Self>) {
        self.app.update(cx, |app, cx| {
            app.jump_to_logs = app.page != Page::Settings;
            app.settings_logs = true;
            cx.notify();
        });
        self.go(Page::Settings, cx);
    }

    fn export_acl_draft(&self, cx: &mut Context<Self>) {
        let draft = hypha_protocol::AclPolicyFile {
            mode: hypha_protocol::AclMode::Audit,
            default_action: hypha_protocol::AclAction::Deny,
            groups: Default::default(),
            rules: Vec::new(),
        };
        let prompt = cx.prompt_for_new_path(self.app.read(cx).paths.dir(), Some("acl.toml"));
        cx.spawn(async move |view, cx| {
            let result = async {
                let Some(path) = prompt.await?? else {
                    return Ok(false);
                };
                std::fs::write(path, toml::to_string_pretty(&draft)?)?;
                Ok::<_, anyhow::Error>(true)
            }
            .await;
            let _ = view.update(cx, |view, cx| match result {
                Ok(true) => view.toast("已导出 ACL 草稿", false, cx),
                Ok(false) => {}
                Err(error) => view.toast(format!("无法导出 ACL 草稿 · {error:#}"), true, cx),
            });
        })
        .detach();
    }

    fn export_logs(&mut self, cx: &mut Context<Self>) {
        let app = self.app.clone();
        let path = app.read(cx).paths.dir().to_owned();
        let prompt = cx.prompt_for_new_path(&path, Some("hypha-diagnostics.txt"));
        cx.spawn(async move |_, cx| match prompt.await {
            Ok(Ok(Some(path))) => app.update(cx, |app, cx| {
                let state = app.state.clone();
                app.maintenance(
                    move |paths| {
                        std::fs::write(path, desktop::diagnostic(&paths, &state, true))?;
                        Ok(())
                    },
                    |app, (), cx| app.toast("已导出脱敏报告", false, cx),
                    cx,
                );
            }),
            Ok(Ok(None)) => {}
            Ok(Err(error)) => app.update(cx, |app, cx| app.toast(format!("{error:#}"), true, cx)),
            Err(_) => {}
        })
        .detach();
    }

    pub fn load_crl(&mut self, cx: &mut Context<Self>) {
        if self.app.read(cx).state.status.is_none() {
            return;
        }
        self.perform(
            "正在读取设备吊销列表…",
            ControlRequest::CrlStatus,
            |view, response, cx| match response {
                ControlResponse::CrlStatus { seq, revoked_ids } => {
                    view.crl = Some((seq, revoked_ids))
                }
                _ => view.toast("后台未返回设备吊销列表", true, cx),
            },
            cx,
        );
    }

    pub(super) fn import_policy(&mut self, crl: bool, cx: &mut Context<Self>) {
        cx.spawn(async move |view, cx| {
            let file = choose_file(
                cx,
                if crl {
                    "选择签名 CRL 文件"
                } else {
                    "选择签名 ACL 文件"
                },
            )
            .await;
            let request = match file {
                Ok(Some(path)) => std::fs::read_to_string(path)
                    .map(|payload| policy_request(crl, &payload))
                    .map_err(anyhow::Error::from),
                Ok(None) => return,
                Err(error) => Err(error),
            };
            let _ = view.update(cx, |view, cx| match request {
                Ok(request) => view.perform(
                    "正在应用已签名策略…",
                    request,
                    move |view, response, cx| match response {
                        ControlResponse::Ok { .. } => {
                            view.toast("策略已应用", false, cx);
                            if crl && view.app.read(cx).state.has_ca_key {
                                view.load_crl(cx);
                            } else if !crl {
                                view.refresh_imported_acl(cx);
                            }
                        }
                        _ => view.toast("后台未确认应用结果", true, cx),
                    },
                    cx,
                ),
                Err(error) => view.toast(format!("无法读取策略文件 · {error:#}"), true, cx),
            });
        })
        .detach();
    }

    pub fn confirmation(
        &self,
        confirmation: Confirmation,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let (label, description) = match &confirmation {
            Confirmation::Update => (
                "立即更新 Hypha",
                "更新包含后台服务重启，连接可能短暂中断。".into(),
            ),
            Confirmation::Uninstall => (
                "卸载后台服务",
                "将停止后台连接并移除系统服务。网络身份保留。".into(),
            ),
            Confirmation::RemoveProfile(id) => (
                "删除网络",
                format!(
                    "删除「{id}」的本地网络配置和身份。再次加入此网络需要新的邀请码或节点配置。"
                ),
            ),
        };
        div()
            .absolute()
            .inset_0()
            .occlude()
            .bg(gpui::black().opacity(0.36))
            .flex()
            .items_center()
            .justify_center()
            .child(
                card(palette)
                    .w(px(400.))
                    .child(title(label))
                    .child(muted(description, palette))
                    .children(matches!(confirmation, Confirmation::Uninstall).then(|| {
                        setting_row(
                            "同时备份并清除默认网络配置",
                            action(
                                "uninstall-clear",
                                if self.settings.clear_identity {
                                    "☑"
                                } else {
                                    "☐"
                                },
                                palette,
                                selection(self.settings.clear_identity),
                                true,
                                cx.listener(|view, _, _, cx| {
                                    view.settings.clear_identity = !view.settings.clear_identity;
                                    cx.notify();
                                }),
                            ),
                        )
                    }))
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(button(
                                "cancel-confirmation",
                                "取消",
                                palette,
                                false,
                                true,
                                cx.listener(|view, _, _, cx| {
                                    view.settings.confirm = None;
                                    cx.notify();
                                }),
                            ))
                            .child(action(
                                "accept-confirmation",
                                "确认",
                                palette,
                                if matches!(confirmation, Confirmation::Update) {
                                    ButtonStyle::Primary
                                } else {
                                    ButtonStyle::Danger
                                },
                                true,
                                cx.listener(move |view, _, _, cx| {
                                    view.settings.confirm = None;
                                    let clear_identity = view.settings.clear_identity;
                                    view.app.update(cx, |app, cx| match confirmation.clone() {
                                        Confirmation::Update => app.apply_update(cx),
                                        Confirmation::RemoveProfile(id) => {
                                            app.remove_profile(id, cx)
                                        }
                                        Confirmation::Uninstall if !clear_identity => app
                                            .maintenance(
                                                |paths| {
                                                    platform::uninstall_service_elevated(&paths)
                                                },
                                                |app, (), cx| {
                                                    app.state.status = None;
                                                    app.state.mesh = None;
                                                    app.toast("后台服务已卸载", false, cx);
                                                },
                                                cx,
                                            ),
                                        Confirmation::Uninstall => app.maintenance(
                                            |paths| desktop::forget_network(&paths),
                                            |app, backup, cx| {
                                                app.state = State::default();
                                                app.toast(
                                                    format!(
                                                        "已退出网络，身份备份至 {}",
                                                        backup.display()
                                                    ),
                                                    false,
                                                    cx,
                                                );
                                            },
                                            cx,
                                        ),
                                    });
                                    cx.notify();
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
    fn current_version_hides_release_notes_and_link() {
        let channel = hypha_updater::manifest::Channel::Stable;
        let manifest = Manifest {
            schema_version: 2,
            channel,
            version: "0.2.1".into(),
            release_seq: 1,
            published_at: "2026-01-01T00:00:00Z".into(),
            expires_at: "2026-12-31T00:00:00Z".into(),
            min_self_update_version: "0.2.0".into(),
            migration_notice: None,
            notes_url: Some("https://example.org/v0.2.1".into()),
            notes: Some("旧版发行说明".into()),
            mirrors: Vec::new(),
            targets: Default::default(),
        };
        let current = manifest.eligibility("0.2.2", 0, channel, false).unwrap();
        assert_eq!(current, Eligibility::Current);
        assert_eq!(release_notes(&manifest, &current, None), (None, None));

        let available = manifest.eligibility("0.2.0", 0, channel, false).unwrap();
        assert_eq!(
            release_notes(&manifest, &available, Some(&manifest.version)),
            (manifest.notes.as_deref(), manifest.notes_url.as_deref())
        );
        assert_eq!(release_notes(&manifest, &available, None), (None, None));

        let migration = manifest.eligibility("0.1.0", 0, channel, false).unwrap();
        assert_eq!(
            release_notes(
                &Manifest {
                    notes_url: None,
                    ..manifest
                },
                &migration,
                None
            )
            .1,
            Some("https://github.com/laoxu780/hypha/releases")
        );
    }

    #[test]
    fn crl_file_uses_signed_crl_request_and_preserves_payload() {
        assert!(
            matches!(policy_request(true, "  c2lnbmVk\n"), ControlRequest::ApplyCrl { crl_b64 } if crl_b64 == "c2lnbmVk")
        );
    }
}
