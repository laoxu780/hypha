mod devices;
mod invite_modal;
mod main_window;
mod routes;
mod settings;
mod setup;
mod topology;
mod widgets;

use gpui::{
    actions, prelude::*, px, size, App, Bounds, Context, KeyBinding, TitlebarOptions, WindowBounds,
    WindowOptions,
};
use gpui_component::Root;

use crate::app_state::AppState;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Page {
    #[default]
    Devices,
    Routes,
    Topology,
    Settings,
}

impl Page {
    const ALL: [(Self, &'static str); 4] = [
        (Self::Devices, "设备"),
        (Self::Routes, "路由与出口"),
        (Self::Topology, "拓扑与诊断"),
        (Self::Settings, "设置与安全"),
    ];
}

#[derive(Clone, Copy)]
pub enum WindowKind {
    Main,
    Setup { switching: bool },
}

actions!(
    hypha_desktop,
    [
        ShowDevices,
        ShowRoutes,
        ShowTopology,
        ShowSettings,
        FocusSearch,
        ClosePanel
    ]
);

pub fn bind_keys(cx: &mut App) {
    let [devices, routes, topology, settings, preferences, search] = if cfg!(target_os = "macos") {
        ["cmd-1", "cmd-2", "cmd-3", "cmd-4", "cmd-,", "cmd-k"]
    } else {
        ["ctrl-1", "ctrl-2", "ctrl-3", "ctrl-4", "ctrl-,", "ctrl-k"]
    };
    cx.bind_keys([
        KeyBinding::new(devices, ShowDevices, None),
        KeyBinding::new(routes, ShowRoutes, None),
        KeyBinding::new(topology, ShowTopology, None),
        KeyBinding::new(settings, ShowSettings, None),
        KeyBinding::new(preferences, ShowSettings, None),
        KeyBinding::new(search, FocusSearch, None),
        KeyBinding::new("escape", ClosePanel, None),
    ]);
}

pub fn open(cx: &mut Context<AppState>, kind: WindowKind) {
    let state = cx.entity();
    cx.defer(move |cx| {
        state.update(cx, |state, cx| {
            let (handle, opening) = match kind {
                WindowKind::Main => (&mut state.main, &mut state.main_opening),
                WindowKind::Setup { .. } => (&mut state.setup, &mut state.setup_opening),
            };
            if let Some(window) = *handle {
                if window
                    .update(cx, |_, window, cx| {
                        crate::platform::show_window(window, cx);
                    })
                    .is_ok()
                {
                    return;
                }
                *handle = None;
            }
            if *opening {
                return;
            }
            *opening = true;
            if matches!(kind, WindowKind::Setup { .. }) {
                state.setup_result = None;
                state.setup_error = None;
            }
            let state = cx.entity();
            let view_state = state.clone();
            let (title, width, height) = match kind {
                WindowKind::Main => ("Hypha", 1050., 740.),
                WindowKind::Setup { .. } => ("设置 Hypha 网络", 660., 670.),
            };
            let bounds = Bounds::centered(None, size(px(width), px(height)), cx);
            let task = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: Some(TitlebarOptions {
                        title: Some(title.into()),
                        ..Default::default()
                    }),
                    window_min_size: Some(size(px(500.), px(460.))),
                    ..Default::default()
                },
                move |window, cx| {
                    let close_state = view_state.clone();
                    window.on_window_should_close(cx, move |_, cx| {
                        close_state.update(cx, |state, cx| {
                            if state.setup_progress.is_some()
                                && matches!(kind, WindowKind::Setup { .. })
                            {
                                state.toast("后台服务正在启用，请等待当前步骤完成", false, cx);
                                false
                            } else {
                                true
                            }
                        })
                    });
                    match kind {
                        WindowKind::Main => {
                            let root =
                                cx.new(|cx| main_window::MainWindow::new(view_state, window, cx));
                            cx.new(|cx| Root::new(root, window, cx))
                        }
                        WindowKind::Setup { switching } => {
                            let root = cx.new(|cx| {
                                setup::SetupWindow::new(view_state, switching, window, cx)
                            });
                            cx.new(|cx| Root::new(root, window, cx))
                        }
                    }
                },
            );
            cx.spawn(async move |_, cx| {
                let result = task.await;
                state.update(cx, |state, cx| {
                    let (slot, pending) = match kind {
                        WindowKind::Main => (&mut state.main, &mut state.main_opening),
                        WindowKind::Setup { .. } => (&mut state.setup, &mut state.setup_opening),
                    };
                    *pending = false;
                    match result {
                        Ok(window) => {
                            *slot = Some(window.into());
                            cx.activate(true);
                        }
                        Err(error) => {
                            state.toast(format!("无法打开 Hypha 窗口 · {error:#}"), true, cx)
                        }
                    }
                    cx.notify();
                });
            })
            .detach();
        });
    });
}
