use gpui::{div, prelude::*, px, Context, Div};
use gpui_component::input::Input;
use hypha_protocol::{ControlRequest, ControlResponse};

use super::{main_window::MainWindow, open, widgets::*, WindowKind};
use crate::{
    app_state::choose_file,
    desktop::{self, CopyPreference, SetupInput, State},
    platform,
    theme::{Palette, ThemeMode},
};

#[derive(Clone, Copy)]
pub enum Confirmation {
    Update,
    Uninstall,
    Leave,
}

impl MainWindow {
    pub fn settings(&mut self, state: &State, palette: Palette, cx: &mut Context<Self>) -> Div {
        let app = self.app.read(cx);
        let preferences = app.preferences.clone();
        let autostart = app.autostart;
        let installed = app.did_install_service;
        let update = app.update.clone();
        let busy = app.busy;
        let show_logs = app.settings_logs;
        let version = update
            .actionable_version(preferences.ignored_update_version.as_deref())
            .map(str::to_owned);
        let apply = version.is_some() && update.can_download();
        let result = update
            .error
            .clone()
            .or_else(|| {
                update
                    .staged
                    .as_ref()
                    .map(|staged| format!("v{} 已下载就绪", staged.version))
            })
            .or_else(|| version.as_ref().map(|version| format!("已发现 v{version}")));
        let notes = update
            .available
            .as_ref()
            .and_then(|info| info.manifest.notes.clone());
        let notes_url = update
            .available
            .as_ref()
            .and_then(|info| info.manifest.notes_url.clone());
        let migration = update
            .available
            .as_ref()
            .and_then(|info| match &info.eligibility {
                hypha_updater::manifest::Eligibility::MigrationRequired { notice } => {
                    Some(notice.clone())
                }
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
        let crl = self
            .crl
            .as_ref()
            .map(|(seq, ids)| format!("序列号 {seq} · 已吊销 {} 台设备", ids.len()));
        let available = state.status.is_some();
        let saved = state.has_config;
        let app = self.app.clone();
        let logs_click = app.clone();
        let folder = app.clone();
        let switch = app.clone();
        let check = app.clone();
        let reset = app.clone();
        let ignore = app.clone();
        let autostart_toggle = app.clone();
        let auto = app.clone();
        let external = app.clone();
        let copy = app.clone();
        let reinstall = app.clone();
        let diagnostics = app.clone();
        let prefs = card(palette)
            .child(title("通用偏好"))
            .child(
                div().flex().gap_2().flex_wrap().children(
                    ThemeMode::OPTIONS
                        .into_iter()
                        .enumerate()
                        .map(|(i, (mode, label))| {
                            let app = app.clone();
                            button(
                                ("appearance", i),
                                label,
                                palette,
                                mode == preferences.theme,
                                true,
                                move |_, _, cx| {
                                    app.update(cx, |app, cx| {
                                        app.preferences(|p| p.theme = mode, cx)
                                    })
                                },
                            )
                        }),
                ),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .flex_wrap()
                    .child(button(
                        "autostart",
                        format!("登录后启动：{}", toggle(autostart)),
                        palette,
                        autostart,
                        true,
                        move |_, _, cx| {
                            autostart_toggle.update(cx, |app, cx| {
                                match platform::set_autostart(!autostart) {
                                    Ok(()) => {
                                        app.autostart = platform::is_autostart_enabled();
                                        cx.notify();
                                    }
                                    Err(error) => app.toast(format!("{error:#}"), true, cx),
                                }
                            })
                        },
                    ))
                    .child(button(
                        "auto-update",
                        format!("自动检查更新：{}", toggle(preferences.auto_check_updates)),
                        palette,
                        preferences.auto_check_updates,
                        true,
                        move |_, _, cx| {
                            auto.update(cx, |app, cx| {
                                app.preferences(
                                    |p| p.auto_check_updates = !p.auto_check_updates,
                                    cx,
                                )
                            })
                        },
                    ))
                    .child(button(
                        "external-endpoint",
                        format!("外网反射地址：{}", toggle(preferences.show_external)),
                        palette,
                        preferences.show_external,
                        true,
                        move |_, _, cx| {
                            external.update(cx, |app, cx| {
                                app.preferences(|p| p.show_external = !p.show_external, cx)
                            })
                        },
                    ))
                    .child(button(
                        "copy-preference",
                        format!(
                            "托盘复制：{}",
                            if matches!(preferences.copy, CopyPreference::Ip) {
                                "虚拟 IP"
                            } else {
                                "MagicDNS"
                            }
                        ),
                        palette,
                        false,
                        true,
                        move |_, _, cx| {
                            copy.update(cx, |app, cx| {
                                app.preferences(
                                    |p| {
                                        p.copy = match p.copy {
                                            CopyPreference::Ip => CopyPreference::Domain,
                                            CopyPreference::Domain => CopyPreference::Ip,
                                        }
                                    },
                                    cx,
                                )
                            })
                        },
                    )),
            );
        let updates = card(palette)
            .child(title("软件更新"))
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
                        .map(|time| format!(" · 上次检查 {}", desktop::display_time(time)))
                        .unwrap_or_default()
                ),
                palette,
            ))
            .children(result.map(|message| muted(message, palette)))
            .children(notes.map(|notes| muted(notes, palette)))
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
                        move |_, _, cx| check.update(cx, |app, cx| app.check_update(true, cx)),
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
                    .children((apply && update.staged.is_none() && !downloading).then(|| {
                        button(
                            "download-update",
                            "下载更新",
                            palette,
                            true,
                            update_idle,
                            cx.listener(|view, _, _, cx| {
                                view.app.update(cx, |app, cx| app.download_update(cx))
                            }),
                        )
                    }))
                    .children((apply && update.staged.is_some()).then(|| {
                        button(
                            "apply-update",
                            if update.updating {
                                "正在安装…"
                            } else if update.error.is_some() {
                                "重试安装"
                            } else {
                                "立即重启更新"
                            },
                            palette,
                            true,
                            update_idle,
                            cx.listener(|view, _, _, cx| {
                                view.confirm = Some(Confirmation::Update);
                                cx.notify();
                            }),
                        )
                    }))
                    .children(
                        notes_url
                            .or_else(|| {
                                migration
                                    .as_ref()
                                    .map(|_| "https://github.com/laoxu780/hypha/releases".into())
                            })
                            .map(|url| {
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
                            }),
                    )
                    .child(button(
                        "update-channel",
                        "切换更新通道",
                        palette,
                        false,
                        update_idle,
                        cx.listener(move |view, _, _, cx| {
                            let next = match update.channel {
                                hypha_updater::manifest::Channel::Stable => {
                                    hypha_updater::manifest::Channel::Beta
                                }
                                hypha_updater::manifest::Channel::Beta => {
                                    hypha_updater::manifest::Channel::Stable
                                }
                            };
                            view.app
                                .update(cx, |app, cx| app.set_update_channel(next, cx));
                        }),
                    ))
                    .child(button(
                        "auto-download",
                        if preferences.auto_download_updates {
                            "关闭后台自动下载"
                        } else {
                            "开启后台自动下载"
                        },
                        palette,
                        preferences.auto_download_updates,
                        update_idle,
                        cx.listener(|view, _, _, cx| {
                            view.app.update(cx, |app, cx| {
                                app.preferences(
                                    |p| p.auto_download_updates = !p.auto_download_updates,
                                    cx,
                                )
                            });
                        }),
                    ))
                    .children(version.map(|version| {
                        button(
                            "ignore-update",
                            "忽略此版本",
                            palette,
                            false,
                            !busy,
                            move |_, _, cx| {
                                ignore.update(cx, |app, cx| {
                                    app.preferences(
                                        |p| p.ignored_update_version = Some(version.clone()),
                                        cx,
                                    )
                                })
                            },
                        )
                    }))
                    .children(preferences.ignored_update_version.as_ref().map(|_| {
                        button(
                            "reset-ignored-update",
                            "恢复提示",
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
            );
        let security = card(palette)
            .child(title("安全策略"))
            .child(muted(
                acl.map(|acl| {
                    format!(
                        "ACL · 序列号 {} · 模式 {} · 默认 {} · {} 条规则 · 允许 {} / 拒绝 {}",
                        acl.seq
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "无".into()),
                        acl.mode.as_deref().unwrap_or("—"),
                        acl.default_action.as_deref().unwrap_or("—"),
                        acl.rule_count,
                        acl.allowed_packets,
                        acl.denied_packets
                    )
                })
                .unwrap_or_else(|| "ACL 状态暂不可读".into()),
                palette,
            ))
            .child(muted(
                crl.unwrap_or_else(|| "尚未读取设备吊销列表".into()),
                palette,
            ))
            .child(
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
                        "read-crl",
                        "刷新吊销列表",
                        palette,
                        false,
                        available && self.working.is_none(),
                        cx.listener(|view, _, _, cx| view.load_crl(cx)),
                    ))
                    .child(button(
                        "import-crl",
                        "导入签名 CRL",
                        palette,
                        false,
                        available && !busy,
                        cx.listener(|view, _, _, cx| view.import_policy(true, cx)),
                    )),
            );
        let mut service = card(palette).child(title("后台服务")).child(
            div()
                .flex()
                .gap_2()
                .flex_wrap()
                .child(button(
                    "switch-network",
                    "切换网络",
                    palette,
                    false,
                    !busy,
                    move |_, _, cx| {
                        switch.update(cx, |_, cx| open(cx, WindowKind::Setup { switching: true }))
                    },
                ))
                .child(button(
                    "reinstall-daemon",
                    if installed {
                        "完成"
                    } else {
                        "重装或升级后台服务"
                    },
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
                .child(button(
                    "uninstall-daemon",
                    "卸载后台服务",
                    palette,
                    false,
                    saved && !busy,
                    cx.listener(|view, _, _, cx| {
                        view.confirm = Some(Confirmation::Uninstall);
                        cx.notify();
                    }),
                ))
                .child(button(
                    "leave-network",
                    "退出当前网络",
                    palette,
                    false,
                    saved && !busy,
                    cx.listener(|view, _, _, cx| {
                        view.confirm = Some(Confirmation::Leave);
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
                )),
        );
        #[cfg(target_os = "macos")]
        {
            let app = self.app.clone();
            service = service.child(button(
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
            ));
        }
        let logs = card(palette)
            .child(title("后台日志与诊断"))
            .child(
                div()
                    .flex()
                    .gap_2()
                    .flex_wrap()
                    .child(button(
                        "read-logs",
                        "查看或刷新日志",
                        palette,
                        false,
                        true,
                        cx.listener(move |view, _, _, cx| {
                            logs_click.update(cx, |app, cx| {
                                app.settings_logs = true;
                                cx.notify();
                            });
                            view.read_logs(cx);
                        }),
                    ))
                    .child(button(
                        "copy-diagnostics",
                        "复制诊断包",
                        palette,
                        false,
                        !busy,
                        move |_, _, cx| {
                            diagnostics.update(cx, |app, cx| {
                                let state = app.state.clone();
                                app.maintenance(
                                    move |paths| Ok(desktop::diagnostic(&paths, &state, true)),
                                    |app, report, cx| app.copy(report, false, cx),
                                    cx,
                                );
                            })
                        },
                    ))
                    .child(button(
                        "export-diagnostics",
                        "导出脱敏报告",
                        palette,
                        false,
                        !busy,
                        cx.listener(|view, _, _, cx| view.export_logs(cx)),
                    )),
            )
            .children(show_logs.then(|| self.log_view(palette, cx)));
        let layout = div()
            .flex()
            .flex_col()
            .gap_4()
            .child(title("设置与安全"))
            .child(prefs)
            .child(updates)
            .child(security)
            .child(service)
            .child(logs);
        layout
    }

    pub fn read_logs(&mut self, cx: &mut Context<Self>) {
        let paths = self.app.read(cx).paths.clone();
        cx.spawn(async move |view, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { desktop::logs(&paths) })
                .await;
            let _ = view.update(cx, |view, cx| {
                view.logs = Some(result.unwrap_or_else(|error| format!("{error:#}")));
                if view.log_autoscroll {
                    view.log_scroll.scroll_to_bottom();
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn log_view(&self, palette: Palette, cx: &mut Context<Self>) -> Div {
        let query = self.log_search.read(cx).value().to_lowercase();
        let filtered = self
            .logs
            .as_deref()
            .unwrap_or("正在读取日志…")
            .lines()
            .filter(|line| {
                (self.log_level == "全部" || line.contains(self.log_level))
                    && (query.is_empty() || line.to_lowercase().contains(&query))
            })
            .collect::<Vec<_>>()
            .join("\n");
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(Input::new(&self.log_search))
            .child(
                div()
                    .flex()
                    .gap_2()
                    .children(["全部", "WARN", "ERROR"].into_iter().enumerate().map(
                        |(i, level)| {
                            button(
                                ("log-level", i),
                                level,
                                palette,
                                level == self.log_level,
                                true,
                                cx.listener(move |view, _, _, cx| {
                                    view.log_level = level;
                                    cx.notify();
                                }),
                            )
                        },
                    ))
                    .child(button(
                        "log-auto-scroll",
                        format!("自动滚动：{}", toggle(self.log_autoscroll)),
                        palette,
                        self.log_autoscroll,
                        true,
                        cx.listener(|view, _, _, cx| {
                            view.log_autoscroll = !view.log_autoscroll;
                            if view.log_autoscroll {
                                view.log_scroll.scroll_to_bottom();
                            }
                            cx.notify();
                        }),
                    )),
            )
            .child(
                div()
                    .id("log-lines")
                    .track_scroll(&self.log_scroll)
                    .h(px(225.))
                    .overflow_y_scroll()
                    .p_3()
                    .bg(palette.surface)
                    .child(mono(filtered)),
            )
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

    fn import_policy(&mut self, crl: bool, cx: &mut Context<Self>) {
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
                            if crl {
                                view.load_crl(cx);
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
        action: Confirmation,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let (label, description) = match action {
            Confirmation::Update => ("立即更新 Hypha", "更新包含后台服务重启，连接可能短暂中断。"),
            Confirmation::Uninstall => (
                "卸载后台服务",
                "将停止后台连接并移除系统服务。网络身份保留。",
            ),
            Confirmation::Leave => (
                "退出当前网络",
                "将卸载后台服务、备份网络身份并移除当前配置。",
            ),
        };
        div()
            .absolute()
            .inset_0()
            .bg(gpui::black().opacity(0.36))
            .flex()
            .items_center()
            .justify_center()
            .child(
                card(palette)
                    .w(px(400.))
                    .child(title(label))
                    .child(muted(description, palette))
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
                                    view.confirm = None;
                                    cx.notify();
                                }),
                            ))
                            .child(button(
                                "accept-confirmation",
                                "确认",
                                palette,
                                true,
                                true,
                                cx.listener(move |view, _, _, cx| {
                                    view.confirm = None;
                                    view.app.update(cx, |app, cx| match action {
                                        Confirmation::Update => app.apply_update(cx),
                                        Confirmation::Uninstall => app.maintenance(
                                            |paths| platform::uninstall_service_elevated(&paths),
                                            |app, (), cx| {
                                                app.state.status = None;
                                                app.state.mesh = None;
                                                app.toast("后台服务已卸载", false, cx);
                                            },
                                            cx,
                                        ),
                                        Confirmation::Leave => app.maintenance(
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

fn toggle(enabled: bool) -> &'static str {
    if enabled {
        "开"
    } else {
        "关"
    }
}

fn policy_request(crl: bool, payload: &str) -> ControlRequest {
    if crl {
        ControlRequest::ApplyCrl {
            crl_b64: payload.trim().into(),
        }
    } else {
        ControlRequest::ApplyAcl {
            policy_b64: payload.trim().into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crl_file_uses_signed_crl_request_and_preserves_payload() {
        assert!(
            matches!(policy_request(true, "  c2lnbmVk\n"), ControlRequest::ApplyCrl { crl_b64 } if crl_b64 == "c2lnbmVk")
        );
    }
}
