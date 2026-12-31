use hypha_protocol::recover_lock;

use std::future::Future;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use gpui::{prelude::*, AnyWindowHandle, App, Context};
use hypha_protocol::{ControlRequest, ControlResponse, ExitNodeState};
#[cfg(not(target_os = "macos"))]
use tray_icon::menu::MenuEvent;
#[cfg(not(target_os = "linux"))]
use tray_icon::TrayIconEvent;

use crate::desktop::{self, Paths, Preferences, SetupInput, State, UpdateState};
use crate::platform;
use crate::tray::{Tray, TrayAction};
use crate::views::{self, Page, SetupPurpose, WindowKind};

pub struct Toast {
    pub id: u64,
    pub text: String,
    pub error: bool,
}

pub enum TrayEvent {
    #[cfg(target_os = "windows")]
    Menu(MenuEvent),
    Open,
    #[cfg(not(target_os = "linux"))]
    Popover(platform::TrayAnchor),
    #[cfg(target_os = "linux")]
    Action(TrayAction),
}

#[cfg(target_os = "linux")]
struct TrayRefresh {
    state: State,
    preferences: Preferences,
    busy: bool,
    update: UpdateState,
}

pub struct AppState {
    pub paths: Paths,
    pub profile: Option<String>,
    pub preferences: Preferences,
    pub state: State,
    pub update: UpdateState,
    pub autostart: bool,
    pub toast: Option<Toast>,
    pub copied: Option<String>,
    pub setup_progress: Option<u8>,
    pub setup_result: Option<desktop::Status>,
    pub setup_error: Option<String>,
    pub busy: bool,
    pub main: Option<AnyWindowHandle>,
    pub setup: Option<AnyWindowHandle>,
    pub setup_purpose: Option<SetupPurpose>,
    #[cfg(not(target_os = "linux"))]
    pub popover: Option<AnyWindowHandle>,
    #[cfg(not(target_os = "linux"))]
    pub popover_opening: bool,
    #[cfg(not(target_os = "linux"))]
    pub popover_closed_at: Option<Instant>,
    pub main_opening: bool,
    pub setup_opening: bool,
    pub page: Page,
    pub invite: bool,
    pub settings_logs: bool,
    pub jump_to_logs: bool,
    runtime: tokio::runtime::Runtime,
    #[cfg(not(target_os = "linux"))]
    tray: Option<Tray>,
    #[cfg(target_os = "linux")]
    tray: async_channel::Sender<TrayRefresh>,
    toast_id: u64,
    copy_id: u64,
    generation: u64,
    dns_probe: Option<(Option<std::net::SocketAddr>, u32, Instant, Option<String>)>,
    next_update: Instant,
}

pub fn start(cx: &mut App, paths: Paths, runtime: tokio::runtime::Runtime, show: bool) {
    let (send, events) = async_channel::unbounded();
    #[cfg(target_os = "windows")]
    {
        let menu = send.clone();
        MenuEvent::set_event_handler(Some(move |event| {
            let _ = menu.try_send(TrayEvent::Menu(event));
        }));
    }
    #[cfg(not(target_os = "linux"))]
    {
        let icon_events = send.clone();
        TrayIconEvent::set_event_handler(Some(move |event| {
            let action = match event {
                TrayIconEvent::Click {
                    button,
                    button_state: tray_icon::MouseButtonState::Up,
                    rect,
                    ..
                } if button == tray_icon::MouseButton::Left
                    || (cfg!(target_os = "macos") && button == tray_icon::MouseButton::Right) =>
                {
                    #[cfg(target_os = "macos")]
                    let rect = {
                        if button == tray_icon::MouseButton::Right {
                            platform::clear_tray_highlight();
                        }
                        platform::tray_anchor(rect)
                    };
                    TrayEvent::Popover(rect)
                }
                TrayIconEvent::DoubleClick {
                    button: tray_icon::MouseButton::Left,
                    ..
                } => TrayEvent::Open,
                _ => return,
            };
            let _ = icon_events.try_send(action);
        }));
    }

    #[cfg(not(target_os = "linux"))]
    let tray = Tray::new()
        .map_err(|error| eprintln!("Hypha tray: {error:#}"))
        .ok();
    #[cfg(target_os = "linux")]
    let tray = {
        let (refresh, receiver) = async_channel::bounded::<TrayRefresh>(1);
        std::thread::spawn(move || {
            if let Err(error) = gtk::init() {
                eprintln!("Hypha tray: {error:#}");
                let _ = send.try_send(TrayEvent::Open);
                return;
            }
            let mut tray = match Tray::new() {
                Ok(tray) => tray,
                Err(error) => {
                    eprintln!("Hypha tray: {error:#}");
                    let _ = send.try_send(TrayEvent::Open);
                    return;
                }
            };
            gtk::glib::timeout_add_local(Duration::from_millis(60), move || {
                while let Ok(update) = receiver.try_recv() {
                    tray.update(
                        &update.state,
                        &update.preferences,
                        update.busy,
                        &update.update,
                    );
                }
                while let Ok(event) = MenuEvent::receiver().try_recv() {
                    if let Some(action) = tray.action(&event.id) {
                        let _ = send.try_send(TrayEvent::Action(action));
                    }
                }
                gtk::glib::ControlFlow::Continue
            });
            gtk::main();
        });
        refresh
    };

    let state = cx.new(|_| AppState::new(paths, runtime, tray, platform::is_autostart_enabled()));
    observe_window_closes(&state, cx);
    let actions = state.clone();
    cx.spawn(async move |cx| {
        while let Ok(event) = events.recv().await {
            actions.update(cx, |state, cx| state.tray_event(event, cx));
        }
    })
    .detach();
    #[cfg(not(target_os = "linux"))]
    let show = show || state.read(cx).tray.is_none();
    state.update(cx, |state, cx| state.poll_loop(show, cx));
}

fn observe_window_closes(state: &gpui::Entity<AppState>, cx: &mut App) {
    let state = state.downgrade();
    cx.on_window_closed(move |cx, id| {
        let state = state.clone();
        // GPUI can report the close synchronously while a tray action is updating AppState.
        cx.defer(move |cx| {
            let _ = state.update(cx, |state, cx| {
                if state.main.is_some_and(|window| window.window_id() == id) {
                    state.main = None;
                    state.invite = false;
                }
                if state.setup.is_some_and(|window| window.window_id() == id) {
                    state.setup = None;
                    state.setup_purpose = None;
                }
                #[cfg(not(target_os = "linux"))]
                if state.popover.is_some_and(|window| window.window_id() == id) {
                    state.popover = None;
                }
                cx.notify();
            });
        });
    })
    .detach();
}

fn poll_interval(visible: bool) -> Duration {
    Duration::from_secs(if visible { 2 } else { 5 })
}

impl AppState {
    fn new(
        paths: Paths,
        runtime: tokio::runtime::Runtime,
        #[cfg(not(target_os = "linux"))] tray: Option<Tray>,
        #[cfg(target_os = "linux")] tray: async_channel::Sender<TrayRefresh>,
        autostart: bool,
    ) -> Self {
        Self {
            preferences: Preferences::load(&paths),
            paths,
            profile: None,
            runtime,
            tray,
            state: State {
                initial: true,
                ..Default::default()
            },
            update: UpdateState::default(),
            autostart,
            toast: None,
            copied: None,
            setup_progress: None,
            setup_result: None,
            setup_error: None,
            busy: false,
            main: None,
            setup: None,
            setup_purpose: None,
            #[cfg(not(target_os = "linux"))]
            popover: None,
            #[cfg(not(target_os = "linux"))]
            popover_opening: false,
            #[cfg(not(target_os = "linux"))]
            popover_closed_at: None,
            main_opening: false,
            setup_opening: false,
            page: Page::Devices,
            invite: false,
            settings_logs: false,
            jump_to_logs: false,
            generation: 0,
            toast_id: 0,
            copy_id: 0,
            dns_probe: None,
            next_update: Instant::now(),
        }
    }

    #[cfg(test)]
    pub fn for_tests(paths: Paths) -> Self {
        Self::new(
            paths,
            tokio::runtime::Runtime::new().unwrap(),
            #[cfg(not(target_os = "linux"))]
            None,
            #[cfg(target_os = "linux")]
            async_channel::bounded(1).0,
            false,
        )
    }

    fn tray_event(&mut self, event: TrayEvent, cx: &mut Context<Self>) {
        let action = match event {
            #[cfg(target_os = "windows")]
            TrayEvent::Menu(event) => self.tray.as_ref().and_then(|tray| tray.action(&event.id)),
            TrayEvent::Open => Some(TrayAction::Open),
            #[cfg(not(target_os = "linux"))]
            TrayEvent::Popover(anchor) => {
                views::toggle_popover(anchor, cx);
                return;
            }
            #[cfg(target_os = "linux")]
            TrayEvent::Action(action) => Some(action),
        };
        self.dispatch_tray(action, cx);
    }

    pub fn dispatch_tray(&mut self, action: Option<TrayAction>, cx: &mut Context<Self>) {
        match action {
            Some(TrayAction::Open) => views::open(cx, WindowKind::Main),
            Some(TrayAction::Repair) => {
                self.page = Page::Settings;
                views::open(cx, WindowKind::Main);
            }
            Some(TrayAction::Setup) => views::open(cx, WindowKind::Setup(SetupPurpose::Default)),
            Some(TrayAction::Copy(text)) => self.copy(text, true, cx),
            #[cfg(not(target_os = "macos"))]
            Some(TrayAction::Invite) => {
                self.page = Page::Devices;
                self.invite = true;
                views::open(cx, WindowKind::Main);
            }
            Some(TrayAction::Diagnostics) => {
                let snapshot = self.state.clone();
                self.maintenance(
                    move |paths| Ok(desktop::diagnostic(&paths, &snapshot, true)),
                    |state, report, cx| state.copy(report, true, cx),
                    cx,
                );
            }
            Some(TrayAction::Change(request)) => self.change(request, cx),
            #[cfg(not(target_os = "macos"))]
            Some(TrayAction::CheckUpdate) => self.check_update(true, cx),
            Some(TrayAction::OpenUpdate) => {
                self.page = Page::Settings;
                views::open(cx, WindowKind::Main);
            }
            Some(TrayAction::Quit) => {
                platform::notify("Hypha", "托盘已退出，后台连接会继续运行");
                cx.quit();
            }
            None => {}
        }
    }

    pub fn refresh(&mut self, cx: &mut Context<Self>) {
        #[cfg(not(target_os = "linux"))]
        if let Some(tray) = &mut self.tray {
            tray.update(&self.state, &self.preferences, self.busy, &self.update);
        }
        #[cfg(target_os = "linux")]
        let _ = self.tray.force_send(TrayRefresh {
            state: self.state.clone(),
            preferences: self.preferences.clone(),
            busy: self.busy,
            update: self.update.clone(),
        });
        cx.notify();
    }

    pub fn toast(&mut self, message: impl Into<String>, error: bool, cx: &mut Context<Self>) {
        self.toast_id += 1;
        let id = self.toast_id;
        self.toast = Some(Toast {
            id,
            text: message.into(),
            error,
        });
        cx.notify();
        if error {
            return;
        }
        let timer = cx.background_executor().clone();
        cx.spawn(async move |state, cx| {
            timer.timer(Duration::from_millis(2600)).await;
            let _ = state.update(cx, |state, cx| {
                state.dismiss_toast(id, cx);
            });
        })
        .detach();
    }

    pub fn dismiss_toast(&mut self, id: u64, cx: &mut Context<Self>) {
        if self.toast.as_ref().is_some_and(|toast| toast.id == id) {
            self.toast = None;
            cx.notify();
        }
    }

    pub fn copy(&mut self, text: String, notify: bool, cx: &mut Context<Self>) {
        self.copy_with_message(text, notify, "已复制到剪贴板", cx);
    }

    pub fn copy_with_message(
        &mut self,
        text: String,
        notify: bool,
        message: &'static str,
        cx: &mut Context<Self>,
    ) {
        cx.write_to_clipboard(gpui::ClipboardItem::new_string(text.clone()));
        self.copied = Some(text);
        self.copy_id = self.copy_id.wrapping_add(1);
        let id = self.copy_id;
        let timer = cx.background_executor().clone();
        cx.spawn(async move |state, cx| {
            timer.timer(Duration::from_millis(900)).await;
            let _ = state.update(cx, |state, cx| {
                if state.copy_id == id {
                    state.copied = None;
                    cx.notify();
                }
            });
        })
        .detach();
        if notify {
            platform::notify("Hypha", message);
        }
        self.toast(message, false, cx);
    }

    pub fn preferences(&mut self, update: impl FnOnce(&mut Preferences), cx: &mut Context<Self>) {
        let mut preferences = self.preferences.clone();
        update(&mut preferences);
        match preferences.save(&self.paths) {
            Ok(()) => {
                self.preferences = preferences;
                self.refresh(cx);
            }
            Err(error) => self.toast(format!("无法保存偏好 · {error:#}"), true, cx),
        }
    }

    fn panel_visible(&self) -> bool {
        #[cfg(not(target_os = "linux"))]
        if self.popover.is_some() {
            return true;
        }
        self.main.is_some() || self.setup.is_some()
    }

    fn poll_loop(&mut self, mut open: bool, cx: &mut Context<Self>) {
        let timer = cx.background_executor().clone();
        cx.spawn(async move |entity, cx| loop {
            let Ok((runtime, paths, profile, visible, generation, probe, busy)) =
                entity.update(cx, |state, _| {
                    (
                        state.runtime.handle().clone(),
                        state.paths.clone(),
                        state.profile.clone(),
                        state.panel_visible() || open,
                        state.generation,
                        state.dns_probe.clone(),
                        state.busy,
                    )
                })
            else {
                break;
            };
            if !busy {
                let result = runtime
                    .spawn(async move {
                        let mut state =
                            desktop::query_profile(&paths, profile.as_deref(), visible).await;
                        let mut probe = probe;
                        if let Some(status) = state
                            .status
                            .as_mut()
                            .filter(|status| !status.paused && status.warning().is_none())
                        {
                            let address = status.readiness.as_ref().and_then(|r| r.dns_addr);
                            let should_probe = probe.as_ref().is_none_or(|(old, id, time, _)| {
                                *old != address
                                    || *id != status.self_id
                                    || time.elapsed() >= Duration::from_secs(30)
                            });
                            if should_probe {
                                let error = desktop::verify_system_dns(status)
                                    .await
                                    .err()
                                    .map(|error| error.to_string());
                                probe = Some((address, status.self_id, Instant::now(), error));
                            }
                            if let Some((_, _, _, Some(error))) = &probe {
                                if let Some(readiness) = &mut status.readiness {
                                    readiness.dns_error = Some(error.clone());
                                }
                            }
                        } else {
                            probe = None;
                        }
                        state.update_warning();
                        (state, probe)
                    })
                    .await;
                if let Ok((snapshot, probe)) = result {
                    let _ = entity.update(cx, |state, cx| {
                        if state.generation != generation {
                            return;
                        }
                        let initial = state.state.initial;
                        let previous = health_problem(&state.state);
                        let current = health_problem(&snapshot);
                        if !initial && current != previous {
                            if let Some(problem) = current {
                                platform::notify("Hypha", &problem);
                            }
                        }
                        state.dns_probe = probe;
                        state.state = snapshot;
                        if open {
                            views::open(cx, WindowKind::Main);
                            open = false;
                        } else if initial
                            && (state.state.recovery_needed
                                || (!state.preferences.offered_setup
                                    && state.state.status.is_none()))
                        {
                            views::open(cx, WindowKind::Setup(SetupPurpose::Default));
                        }
                        if state.preferences.auto_check_updates
                            && Instant::now() >= state.next_update
                        {
                            state.check_update(false, cx);
                        }
                        state.refresh(cx);
                    });
                }
            }
            let Ok(visible) = entity.update(cx, |state, _| state.panel_visible()) else {
                break;
            };
            timer.timer(poll_interval(visible)).await;
        })
        .detach();
    }

    pub fn spawn_background<T: Send + 'static>(
        &self,
        job: impl Future<Output = T> + Send + 'static,
    ) -> tokio::task::JoinHandle<T> {
        self.runtime.spawn(job)
    }

    pub fn select_profile(&mut self, profile: String, cx: &mut Context<Self>) {
        let profile = (profile != hypha_config::DEFAULT_PROFILE).then_some(profile);
        if self.profile == profile || self.busy {
            return;
        }
        self.profile = profile;
        self.invite = false;
        let profiles = self.state.profiles.clone();
        self.state.status = None;
        self.state.mesh = None;
        self.state.has_ca_key = false;
        self.state.can_invite = false;
        let paths = self.paths.clone();
        let selected = self.profile.clone();
        let query = self
            .runtime
            .spawn(async move { desktop::query_profile(&paths, selected.as_deref(), true).await });
        self.state.profiles = profiles;
        self.run(
            async move { Ok(query.await?) },
            |app, snapshot, _| app.state = snapshot,
            cx,
        );
    }

    pub fn profile_config(&self) -> PathBuf {
        let id = self
            .profile
            .as_deref()
            .and_then(|name| hypha_config::ProfileId::new(name).ok())
            .unwrap_or_default();
        hypha_config::ProfileStore::new(self.paths.config.clone()).path(&id)
    }

    pub fn toggle_profile(&mut self, profile: String, active: bool, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let socket = self
            .state
            .socket
            .clone()
            .unwrap_or_else(|| self.paths.socket());
        let request = if active {
            ControlRequest::StopProfile { profile }
        } else {
            ControlRequest::StartProfile { profile }
        };
        let paths = self.paths.clone();
        let selected = self.profile.clone();
        let job = self.runtime.spawn(async move {
            desktop::request(&socket, request).await?;
            Ok(desktop::query_profile(&paths, selected.as_deref(), true).await)
        });
        self.run(
            async move { job.await? },
            move |app, snapshot, cx| {
                app.state = snapshot;
                app.toast(
                    if active {
                        "网络已断开"
                    } else {
                        "网络已连接"
                    },
                    false,
                    cx,
                );
            },
            cx,
        );
    }

    pub fn remove_profile(&mut self, id: hypha_config::ProfileId, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if self.state.profiles.iter().any(|profile| {
            profile.profile == id.as_str() && (profile.active || profile.reconnecting)
        }) {
            self.toast("请先断开此网络，再删除配置", true, cx);
            return;
        }
        let paths = self.paths.clone();
        let socket = self.state.socket.clone();
        let job = self
            .runtime
            .spawn(async move { desktop::remove_profile(&paths, socket, &id).await });
        self.run(
            async move { job.await? },
            |app, snapshot, cx| {
                app.profile = None;
                app.invite = false;
                app.state = snapshot;
                app.toast("网络已删除", false, cx);
            },
            cx,
        );
    }

    pub fn add_profile(&mut self, name: String, setup: SetupInput, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let id = match hypha_config::ProfileId::new(&name) {
            Ok(id) if !id.is_default() => id,
            _ => {
                self.toast(
                    "请输入以小写字母开头的配置名称，可用小写字母、数字、短横线和下划线。",
                    true,
                    cx,
                );
                return;
            }
        };
        let paths = self.paths.clone();
        let store = hypha_config::ProfileStore::new(paths.config.clone());
        let job = self.runtime.spawn(async move {
            anyhow::ensure!(
                !store.path(&id).exists(),
                "配置「{id}」已存在，请换一个名称"
            );
            let config = desktop::build_identity(setup, None).await?;
            store.add(&id, &config).context("无法保存网络配置")?;
            let snapshot = desktop::query_profile(&paths, Some(id.as_str()), true).await;
            Ok((id.to_string(), snapshot))
        });
        self.run(
            async move { job.await? },
            |app, (id, snapshot), cx| {
                app.profile = Some(id);
                app.state = snapshot;
                if let Some(window) = app.setup.take() {
                    app.setup_purpose = None;
                    let _ = window.update(cx, |_, window, _| window.remove_window());
                }
                app.toast("网络已保存，可在网络列表中启用。", false, cx);
            },
            cx,
        );
    }

    pub fn control(
        &self,
        request: ControlRequest,
    ) -> tokio::task::JoinHandle<Result<ControlResponse>> {
        let socket = self
            .state
            .socket
            .clone()
            .unwrap_or_else(|| self.paths.socket());
        let request = request.for_profile(self.profile.as_deref());
        self.runtime
            .spawn(async move { desktop::request(&socket, request).await })
    }

    pub fn change(&mut self, request: ControlRequest, cx: &mut Context<Self>) {
        if self.busy {
            self.toast("请等待当前操作完成", true, cx);
            return;
        }
        let job = self.control(request);
        let paths = self.paths.clone();
        let runtime = self.runtime.handle().clone();
        let profile = self.profile.clone();
        self.run(
            async move {
                job.await??;
                let state =
                    runtime
                        .spawn(async move {
                            desktop::query_profile(&paths, profile.as_deref(), true).await
                        })
                        .await?;
                Ok(state)
            },
            |state, state_after, cx| {
                state.state = state_after;
                state.toast("设置已更新", false, cx);
            },
            cx,
        );
    }

    pub fn run<T: 'static>(
        &mut self,
        job: impl Future<Output = Result<T>> + 'static,
        success: impl FnOnce(&mut Self, T, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) {
        if self.busy {
            self.toast("请等待当前操作完成", true, cx);
            return;
        }
        self.busy = true;
        self.generation += 1;
        self.refresh(cx);
        cx.spawn(async move |entity, cx| {
            let result = job.await;
            let _ = entity.update(cx, |state, cx| {
                state.busy = false;
                match result {
                    Ok(value) => success(state, value, cx),
                    Err(error) => state.toast(format!("{error:#}"), true, cx),
                }
                state.refresh(cx);
            });
        })
        .detach();
    }

    pub fn activate(&mut self, input: SetupInput, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.generation += 1;
        self.setup_progress = Some(0);
        self.setup_error = None;
        self.setup_result = None;
        self.refresh(cx);
        let paths = self.paths.clone();
        let (progress, updates) = async_channel::unbounded();
        let job = self.runtime.spawn(async move {
            let result = desktop::setup_service(&paths, input, |stage| {
                let _ = progress.try_send(stage);
            })
            .await;
            (result, desktop::query(&paths).await)
        });
        cx.spawn(async move |entity, cx| {
            while let Ok(stage) = updates.recv().await {
                let _ = entity.update(cx, |state, cx| {
                    state.setup_progress = Some(stage);
                    cx.notify();
                });
            }
            let result = job.await;
            let _ = entity.update(cx, |state, cx| {
                state.setup_progress = None;
                state.busy = false;
                match result {
                    Ok((result, snapshot)) => {
                        state.profile = None;
                        state.state = snapshot;
                        match result {
                            Ok(status) => {
                                state.setup_result = Some(status);
                                state.preferences(|p| p.offered_setup = true, cx);
                                state.toast("后台服务已就绪", false, cx);
                            }
                            Err(error) => {
                                state.setup_error = Some(format!("{error:#}"));
                                state.toast(format!("{error:#}"), true, cx);
                            }
                        }
                    }
                    Err(error) => state.toast(error.to_string(), true, cx),
                }
                state.refresh(cx);
            });
        })
        .detach();
    }

    pub fn check_update(&mut self, manual: bool, cx: &mut Context<Self>) {
        if self.update.checking || self.update.updating || self.update.cancel.is_some() {
            return;
        }
        self.update.checking = true;
        self.next_update = Instant::now() + Duration::from_secs(12 * 3600);
        self.refresh(cx);
        let job = self
            .runtime
            .spawn_blocking(desktop::check_for_updates_blocking);
        cx.spawn(async move |entity, cx| {
            let result = job
                .await
                .context("更新检查已中断")
                .and_then(|result| result);
            let _ = entity.update(cx, |state, cx| {
                state.update.checking = false;
                state.update.last_checked_at = Some(hypha_config::now_unix_secs());
                match result {
                    Ok((info, cached)) => {
                        let message =
                            if info.eligibility == hypha_updater::manifest::Eligibility::Current {
                                "已是最新版本".into()
                            } else {
                                format!("发现新版本 v{}", info.manifest.version)
                            };
                        state.update.channel = info.manifest.channel;
                        state.update.staged = cached;
                        state.update.available = Some(info);
                        if state.preferences.auto_download_updates
                            && state
                                .update
                                .actionable_version(
                                    state.preferences.ignored_update_version.as_deref(),
                                )
                                .is_some()
                            && state.update.staged.is_none()
                        {
                            state.download_update(cx);
                        }
                        state.update.error = None;
                        if manual {
                            state.toast(message, false, cx);
                        }
                    }
                    Err(error) => {
                        state.update.error =
                            Some(desktop::localize_update_error(&error, "更新检查失败"));
                        if manual {
                            if let Some(message) = state.update.error.clone() {
                                state.toast(message, true, cx);
                            }
                        }
                    }
                }
                state.refresh(cx);
            });
        })
        .detach();
    }

    pub fn download_update(&mut self, cx: &mut Context<Self>) {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        if self.update.updating || self.update.cancel.is_some() || !self.update.can_download() {
            return;
        }
        let info = self.update.available.clone().expect("downloadable release");
        let cancel = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(std::sync::Mutex::new(None));
        self.update.cancel = Some(cancel.clone());
        self.update.error = None;
        self.update.progress = None;
        self.refresh(cx);
        let worker_progress = progress.clone();
        let job = self.runtime.spawn_blocking(move || {
            hypha_updater::stage(&info, &hypha_updater::stage::cache_dir()?, &mut |sample| {
                *recover_lock(worker_progress.lock()) = Some(sample);
                !cancel.load(Ordering::Relaxed)
            })
        });
        let timer = cx.background_executor().clone();
        cx.spawn(async move |entity, cx| {
            while !job.is_finished() {
                timer.timer(Duration::from_millis(100)).await;
                let sample = *recover_lock(progress.lock());
                let _ = entity.update(cx, |state, cx| {
                    state.update.progress = sample;
                    state.refresh(cx);
                });
            }
            let result = job
                .await
                .context("下载任务已中断")
                .and_then(|result| result);
            let _ = entity.update(cx, |state, cx| {
                state.update.cancel = None;
                state.update.progress = None;
                match result {
                    Ok(staged) => {
                        state.toast(format!("v{} 已下载，准备安装", staged.version), false, cx);
                        state.update.staged = Some(staged);
                    }
                    Err(error) if error.is::<hypha_updater::http::DownloadCancelled>() => {
                        state.toast("已取消下载，稍后可以续传", false, cx)
                    }
                    Err(error) => {
                        state.update.error =
                            Some(desktop::localize_update_error(&error, "下载更新失败"))
                    }
                }
                state.refresh(cx);
            });
        })
        .detach();
    }

    pub fn cancel_update_download(&mut self) {
        if let Some(cancel) = &self.update.cancel {
            cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    pub fn set_update_channel(
        &mut self,
        channel: hypha_updater::manifest::Channel,
        cx: &mut Context<Self>,
    ) {
        let result = hypha_updater::stage::cache_dir()
            .and_then(|cache| hypha_updater::stage::Preferences { channel }.save(&cache));
        match result {
            Ok(()) => {
                self.update.channel = channel;
                self.update.available = None;
                self.update.staged = None;
                self.check_update(true, cx);
            }
            Err(error) => self.toast(format!("无法保存更新通道 · {error:#}"), true, cx),
        }
    }

    pub fn apply_update(&mut self, cx: &mut Context<Self>) {
        use hypha_updater::strategy::UpdateStrategy;
        if self.busy || self.update.updating {
            return;
        }
        let Some(staged) = self.update.staged.clone() else {
            return;
        };
        let Some(info) = self.update.available.as_ref() else {
            return;
        };
        let UpdateStrategy::SelfReplace { layout } = info.strategy.clone() else {
            return;
        };
        let channel = info.manifest.channel;
        let expected_seq = info.manifest.release_seq;
        self.update.updating = true;
        self.update.error = None;
        let paths = self.paths.clone();
        let cli = layout.cli_path();
        let install_paths = paths.clone();
        let job = self.runtime.spawn_blocking(move || {
            platform::install_staged_update(
                &cli,
                &staged.dir,
                &install_paths,
                channel,
                expected_seq,
            )
        });
        self.run(
            async move {
                Ok(job
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(|result| result))
            },
            move |state, result, cx| {
                state.update.updating = false;
                match result {
                    Ok(()) => match platform::relaunch_updated(&layout, &paths) {
                        Ok(()) => cx.quit(),
                        Err(error) => {
                            state.update.staged = None;
                            state.update.error =
                                Some(format!("更新已安装，请手动重新打开 Hypha · {error:#}"));
                        }
                    },
                    Err(error) => {
                        state.update.error =
                            Some(desktop::localize_update_error(&error, "安装更新失败"))
                    }
                }
            },
            cx,
        );
    }

    pub fn maintenance<T: Send + 'static>(
        &mut self,
        job: impl FnOnce(Paths) -> Result<T> + Send + 'static,
        success: impl FnOnce(&mut Self, T, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) {
        if self.busy {
            self.toast("请等待当前操作完成", true, cx);
            return;
        }
        let paths = self.paths.clone();
        let job = self.runtime.spawn_blocking(move || job(paths));
        self.run(async move { job.await? }, success, cx);
    }
}

fn health_problem(state: &State) -> Option<String> {
    if state.status.is_none() && state.has_config {
        return Some("后台连接已断开".into());
    }
    state.warning.clone().or_else(|| {
        let status = state.status.as_ref()?;
        (status.exit_node_status.state == ExitNodeState::Failed)
            .then(|| status.exit_description())
            .flatten()
    })
}

pub async fn choose_file(cx: &gpui::AsyncApp, prompt: &'static str) -> Result<Option<PathBuf>> {
    let selected = cx
        .update(|cx| {
            cx.prompt_for_paths(gpui::PathPromptOptions {
                files: true,
                directories: false,
                multiple: false,
                prompt: Some(prompt.into()),
            })
        })
        .await??;
    Ok(selected.and_then(|paths| paths.into_iter().next()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::ThemeMode;
    use gpui::{TestAppContext, WindowAppearance};

    #[gpui::test]
    fn toast_dismissal_and_theme_preference_survive_updates(cx: &mut TestAppContext) {
        let temp = tempfile::tempdir().unwrap();
        let paths = Paths {
            config: temp.path().join("node.toml"),
            explicit_socket: None,
        };
        let state = cx.new(|_| AppState::for_tests(paths.clone()));
        state.update(cx, |state, cx| {
            state.toast("first", false, cx);
            let old = state.toast.as_ref().unwrap().id;
            state.toast("new", true, cx);
            state.dismiss_toast(old, cx);
            let current = state.toast.as_ref().unwrap();
            assert_eq!(current.text, "new");
            assert!(current.error);
            state.dismiss_toast(current.id, cx);
            assert!(state.toast.is_none());
            state.preferences(|preferences| preferences.theme = ThemeMode::Dark, cx);
        });
        let preferences = Preferences::load(&paths);
        assert_eq!(preferences.theme, ThemeMode::Dark);
        assert!(preferences.theme.dark(WindowAppearance::Light));
        assert!(!ThemeMode::Light.dark(WindowAppearance::Dark));
        assert!(ThemeMode::System.dark(WindowAppearance::Dark));
    }

    #[gpui::test]
    fn closing_a_window_during_tray_state_update_clears_the_handle(cx: &mut TestAppContext) {
        let temp = tempfile::tempdir().unwrap();
        let state = cx.new(|_| {
            AppState::for_tests(Paths {
                config: temp.path().join("node.toml"),
                explicit_socket: None,
            })
        });
        cx.update(|cx| observe_window_closes(&state, cx));
        let window = cx.add_empty_window();
        let handle = window.update(|window, _| window.window_handle());
        cx.update(|cx| {
            state.update(cx, |state, cx| {
                state.main = Some(handle);
                state.invite = true;
                handle
                    .update(cx, |_, window, _| window.remove_window())
                    .unwrap();
            });
        });
        assert!(cx.read(|cx| state.read(cx).main.is_none() && !state.read(cx).invite));
    }

    #[test]
    fn polling_relaxes_without_a_visible_window() {
        assert_eq!(poll_interval(true), Duration::from_secs(2));
        assert_eq!(poll_interval(false), Duration::from_secs(5));
    }
}
