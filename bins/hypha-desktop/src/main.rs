#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod desktop;
mod icon;
mod platform;
mod tray;
mod window;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use clap::Parser;
use hypha_protocol::{ControlRequest, ControlResponse};
use serde::Deserialize;
use serde_json::{json, Value};
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy, EventLoopWindowTarget};
use tray_icon::menu::{MenuEvent, MenuId};
use tray_icon::TrayIconEvent;

use crate::desktop::{Action, Paths, Preferences, SetupInput, State, Status, UpdateState};
use crate::tray::{Tray, TrayAction};
use crate::window::{DesktopWindow, Page};

#[derive(Parser)]
#[command(name = hypha_updater::desktop_bin_name(), version, about = "Hypha Mesh VPN desktop client")]
struct Args {
    /// Path to node.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Path to the local daemon IPC socket.
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Open the main window at launch.
    #[arg(long)]
    open: bool,
}

#[derive(Deserialize)]
struct Message {
    id: u64,
    #[serde(flatten)]
    action: Action,
}

enum UserEvent {
    Menu(MenuId),
    TrayClick,
    Bridge(Page, String),
    Poll(u64, Box<State>),
    Result(Page, u64, Result<Value>),
    Mutation(Option<(Page, u64)>, Result<(String, Box<State>)>),
    SetupProgress(u8),
    SetupResult(Page, u64, Result<Status>, Box<State>),
    UpdateChecked(Option<(Page, u64)>, bool, Result<hypha_updater::UpdateCheckResult>),
    UpdateApplied(Option<(Page, u64)>, Result<String>),
}

struct App {
    paths: Paths,
    preferences: Preferences,
    autostart: bool,
    state: State,
    update: UpdateState,
    tray: Tray,
    main: Option<DesktopWindow>,
    setup: Option<DesktopWindow>,
    setup_switching: bool,
    setup_running: bool,
    show_settings_when_ready: bool,
    mutating: bool,
    querying: bool,
    generation: u64,
    next_poll: Instant,
    next_update_check: Instant,
    first_poll: bool,
    runtime: tokio::runtime::Runtime,
    proxy: EventLoopProxy<UserEvent>,
}

impl App {
    fn poll(&mut self) {
        self.next_poll = Instant::now() + Duration::from_secs(2);
        if self.querying || self.mutating || self.setup_running {
            return;
        }
        self.querying = true;
        let proxy = self.proxy.clone();
        let paths = self.paths.clone();
        let generation = self.generation;
        self.runtime.spawn(async move {
            let mut state = desktop::query(&paths).await;
            if let Some(status) = state.status.as_mut() {
                if !status.paused
                    && status
                        .readiness
                        .as_ref()
                        .is_some_and(|ready| ready.tunnel_ready)
                    && status.warning().is_none()
                {
                    if let Err(error) = desktop::verify_system_dns(status).await {
                        if let Some(ready) = &mut status.readiness {
                            ready.dns_error = Some(error.to_string());
                        }
                    }
                }
            }
            state.update_warning();
            let _ = proxy.send_event(UserEvent::Poll(generation, Box::new(state)));
        });
    }

    fn refresh(&mut self) {
        self.tray.update(
            &self.state,
            self.preferences.copy,
            self.setup_running || self.mutating || self.update.updating,
            &self.update,
            self.preferences.ignored_update_version.as_deref(),
        );
        let exit = self.state.status.as_ref();
        let data = json!({
            "state": &self.state,
            "update": &self.update,
            "preferences": &self.preferences,
            "autostart": self.autostart,
            "busy": self.mutating || self.setup_running || self.update.updating,
            "exit_description": exit.and_then(Status::exit_description),
            "requested_exit": exit.and_then(Status::requested_exit),
            "exit_off": exit.is_some_and(Status::exit_off),
            "can_close_exit": exit.is_some_and(Status::can_close_exit),
            "accept_routes_description": exit.map(Status::accept_routes_description),
        });
        if let Some(main) = &self.main {
            main.send("state", &data);
        }
    }

    fn begin_update_check(&mut self, reply: Option<(Page, u64)>, manual: bool) {
        self.next_update_check = Instant::now() + Duration::from_secs(12 * 3600);
        if self.update.checking || self.update.updating {
            if let Some((page, id)) = reply {
                self.result(page, id, Err(anyhow::anyhow!("正在检查或安装更新")));
            }
            return;
        }
        self.update.checking = true;
        if manual {
            self.update.error = None;
        }
        self.refresh();
        let proxy = self.proxy.clone();
        self.runtime.spawn_blocking(move || {
            let result = desktop::check_for_updates_blocking();
            let _ = proxy.send_event(UserEvent::UpdateChecked(reply, manual, result));
        });
    }

    fn begin_update_apply(&mut self, reply: Option<(Page, u64)>) -> Result<()> {
        if self.update.updating || self.mutating || self.setup_running {
            bail!("正在执行另一项操作");
        }
        self.update.updating = true;
        self.update.error = None;
        self.refresh();
        let paths = self.paths.clone();
        let proxy = self.proxy.clone();
        self.runtime.spawn_blocking(move || {
            let result = desktop::apply_update_blocking(&paths);
            let _ = proxy.send_event(UserEvent::UpdateApplied(reply, result));
        });
        Ok(())
    }

    fn window(&self, page: Page) -> Option<&DesktopWindow> {
        match page {
            Page::Main => self.main.as_ref(),
            Page::Setup => self.setup.as_ref(),
        }
    }

    fn open_main(
        &mut self,
        event_loop: &EventLoopWindowTarget<UserEvent>,
        settings: bool,
    ) -> Result<()> {
        let creating = self.main.is_none();
        if creating {
            self.main = Some(DesktopWindow::new(
                event_loop,
                self.proxy.clone(),
                Page::Main,
            )?);
        }
        if let Some(main) = &self.main {
            main.open();
            if settings {
                if creating {
                    self.show_settings_when_ready = true;
                } else {
                    main.send("settings", &Value::Null);
                }
            }
        }
        self.refresh();
        Ok(())
    }

    fn open_setup(
        &mut self,
        event_loop: &EventLoopWindowTarget<UserEvent>,
        switching: bool,
    ) -> Result<()> {
        if self.setup_switching != switching && !self.setup_running {
            self.setup = None;
        }
        if self.setup.is_none() {
            self.setup_switching = switching;
            self.setup = Some(DesktopWindow::new(
                event_loop,
                self.proxy.clone(),
                Page::Setup,
            )?);
        }
        if let Some(setup) = &self.setup {
            setup.open();
        }
        Ok(())
    }

    fn result(&self, page: Page, id: u64, result: Result<Value>) {
        if let Some(window) = self.window(page) {
            let data = match result {
                Ok(value) => json!({"id": id, "value": value}),
                Err(error) => json!({"id": id, "error": format!("{error:#}")}),
            };
            window.send("result", &data);
        }
    }

    fn notify_error(error: &anyhow::Error) {
        eprintln!("{error:#}");
        platform::notify("Hypha 操作失败", &format!("{error:#}"));
    }

    fn change(&mut self, request: ControlRequest, reply: Option<(Page, u64)>) -> Result<()> {
        let socket = self.state.socket.clone().context("尚未连接本机后台服务")?;
        if self.mutating || self.setup_running {
            bail!("正在执行另一项操作");
        }
        self.mutating = true;
        self.generation += 1;
        self.refresh();
        let proxy = self.proxy.clone();
        let paths = self.paths.clone();
        self.runtime.spawn(async move {
            let accept_routes = matches!(request, ControlRequest::SetAcceptRoutes { .. });
            let response = desktop::request(&socket, request).await;
            let result = match response {
                Ok(ControlResponse::Ok { message }) => {
                    let state = desktop::query(&paths).await;
                    let message = if accept_routes {
                        let detail = state.status.as_ref().map(Status::accept_routes_description);
                        match detail {
                            Some(detail)
                                if state
                                    .status
                                    .as_ref()
                                    .is_some_and(|status| status.accept_routes_mode.is_some()) =>
                            {
                                format!("已接受请求 · {detail}")
                            }
                            _ => message,
                        }
                    } else {
                        message
                    };
                    Ok((message, Box::new(state)))
                }
                Ok(_) => Err(anyhow::anyhow!("后台服务返回了无法识别的结果")),
                Err(error) => Err(error),
            };
            let _ = proxy.send_event(UserEvent::Mutation(reply, result));
        });
        Ok(())
    }

    fn read_control(&self, request: ControlRequest, page: Page, id: u64) -> Result<()> {
        let socket = self.state.socket.clone().context("尚未连接本机后台服务")?;
        let proxy = self.proxy.clone();
        self.runtime.spawn(async move {
            let result = desktop::request(&socket, request).await.and_then(|response| match response {
                ControlResponse::MeshSnapshot(snapshot) => Ok(serde_json::to_value(snapshot)?),
                ControlResponse::MeshMatrix(matrix) => Ok(serde_json::to_value(matrix)?),
                ControlResponse::RemotePing { results, .. } | ControlResponse::Ping { results } => Ok(serde_json::to_value(results)?),
                ControlResponse::Invite { token, assigned_ip, expires_at } => Ok(json!({"token": token, "assigned_ip": assigned_ip, "expires_at": expires_at})),
                _ => bail!("后台服务返回了无法识别的结果"),
            });
            let _ = proxy.send_event(UserEvent::Result(page, id, result));
        });
        Ok(())
    }

    fn begin_setup(&mut self, page: Page, id: u64, input: SetupInput) -> Result<()> {
        if self.setup_running || self.mutating {
            bail!("正在执行另一项操作");
        }
        self.setup_running = true;
        self.generation += 1;
        self.refresh();
        let mut paths = self.paths.clone();
        if let Some(socket) = &self.state.socket {
            paths.explicit_socket = Some(socket.clone());
        }
        let proxy = self.proxy.clone();
        self.runtime.spawn(async move {
            let result = desktop::setup_service(&paths, input, |stage| {
                let _ = proxy.send_event(UserEvent::SetupProgress(stage));
            })
            .await;
            let state = desktop::query(&paths).await;
            let _ = proxy.send_event(UserEvent::SetupResult(page, id, result, Box::new(state)));
        });
        Ok(())
    }

    fn bridge(
        &mut self,
        event_loop: &EventLoopWindowTarget<UserEvent>,
        page: Page,
        message: Message,
    ) -> Result<()> {
        let Message { id, action } = message;
        let value = match (page, action) {
            (Page::Main, Action::Ready) => {
                self.refresh();
                if std::mem::take(&mut self.show_settings_when_ready) {
                    if let Some(main) = &self.main {
                        main.send("settings", &Value::Null);
                    }
                }
                Value::Null
            }
            (Page::Setup, Action::Ready) => {
                self.state.read_activation(&self.paths);
                let mut info = self.state.activation_info();
                info["switching"] = json!(self.setup_switching);
                info["has_config"] = json!(self.paths.config.is_file());
                info
            }
            (Page::Setup, Action::OpenMain) => {
                self.open_main(event_loop, false)?;
                self.setup = None;
                return Ok(());
            }
            (Page::Main, Action::OpenSetup { switching }) => {
                self.open_setup(event_loop, switching)?;
                Value::Null
            }
            (Page::Setup, Action::Hide) if !self.setup_running => {
                self.setup = None;
                return Ok(());
            }
            (_, Action::Copy { text }) => {
                platform::copy_to_clipboard(&text)?;
                Value::Null
            }
            (Page::Setup, Action::Preview { input }) => desktop::preview(&input)?,
            (Page::Setup, Action::DiscardPending) if !self.setup_running && !self.mutating => {
                desktop::discard_pending(&self.paths)?;
                self.state.read_activation(&self.paths);
                self.state.activation_info()
            }
            (
                Page::Setup,
                Action::Setup {
                    input,
                    name,
                    config_toml,
                    use_saved,
                },
            ) => {
                return self.begin_setup(
                    page,
                    id,
                    SetupInput {
                        input,
                        name,
                        config_toml,
                        use_saved,
                        switching: self.setup_switching,
                        recover: false,
                    },
                );
            }
            (Page::Main, Action::Upgrade) | (Page::Setup, Action::Recover) => {
                return self.begin_setup(
                    page,
                    id,
                    SetupInput {
                        input: None,
                        name: None,
                        config_toml: None,
                        use_saved: true,
                        switching: false,
                        recover: matches!(page, Page::Setup),
                    },
                );
            }
            (Page::Main, Action::Autostart { enabled }) => {
                platform::set_autostart(enabled)?;
                self.autostart = platform::is_autostart_enabled();
                self.refresh();
                if self.autostart != enabled {
                    bail!("无法更新登录自动启动设置");
                }
                Value::Null
            }
            (Page::Main, Action::CopyPreference { preference }) => {
                let mut preferences = self.preferences.clone();
                preferences.copy = preference;
                preferences.save(&self.paths)?;
                self.preferences = preferences;
                self.refresh();
                Value::Null
            }
            (Page::Main, Action::AutoCheckUpdates { enabled }) => {
                let mut preferences = self.preferences.clone();
                preferences.auto_check_updates = enabled;
                preferences.save(&self.paths)?;
                self.preferences = preferences;
                if enabled {
                    self.next_update_check = Instant::now() + Duration::from_secs(12 * 3600);
                }
                self.refresh();
                Value::Null
            }
            (Page::Main, Action::CheckUpdate) => {
                self.begin_update_check(Some((page, id)), true);
                return Ok(());
            }
            (Page::Main, Action::ApplyUpdate) => {
                self.begin_update_apply(Some((page, id)))?;
                return Ok(());
            }
            (Page::Main, Action::IgnoreUpdate { version }) => {
                let mut preferences = self.preferences.clone();
                preferences.ignored_update_version = Some(version);
                preferences.save(&self.paths)?;
                self.preferences = preferences;
                self.refresh();
                Value::Null
            }
            (Page::Main, Action::OpenUrl { url }) => {
                platform::open_url(&url)?;
                Value::Null
            }
            (Page::Main, Action::Folder) => {
                platform::open_folder(self.paths.dir())?;
                Value::Null
            }
            (Page::Main, Action::Logs { copy }) => {
                let proxy = self.proxy.clone();
                let paths = self.paths.clone();
                let status = json!({"connection": self.state.status, "acl": self.state.mesh.as_ref().map(|mesh| &mesh.acl), "warning": self.state.warning});
                self.runtime.spawn_blocking(move || {
                    let result = if copy {
                        let log =
                            desktop::logs(&paths).unwrap_or_else(|error| format!("{error:#}"));
                        let text = format!(
                            "Hypha {} ({})\n\n{}\n\n后台日志\n{}",
                            env!("CARGO_PKG_VERSION"),
                            std::env::consts::OS,
                            serde_json::to_string_pretty(&status).unwrap_or_default(),
                            log
                        );
                        platform::copy_to_clipboard(&text).map(|()| Value::Null)
                    } else {
                        desktop::logs(&paths).map(Value::String)
                    };
                    let _ = proxy.send_event(UserEvent::Result(page, id, result));
                });
                return Ok(());
            }
            (
                Page::Main,
                action @ (Action::Pause { .. }
                | Action::AcceptRoutes { .. }
                | Action::AdvertiseRoutes { .. }
                | Action::ExitNode { .. }
                | Action::Acl { .. }),
            ) => {
                return self.change(action.control_request()?, Some((page, id)));
            }
            (
                Page::Main,
                action @ (Action::View { .. }
                | Action::Matrix
                | Action::Ping { .. }
                | Action::RemotePing { .. }
                | Action::Invite { .. }),
            ) => {
                return self.read_control(action.control_request()?, page, id);
            }
            _ => bail!("该窗口无法执行此操作"),
        };
        self.result(page, id, Ok(value));
        Ok(())
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            hypha_updater::cleanup_stale_backups(dir);
        }
    }
    let paths = Paths {
        config: std::path::absolute(
            args.config
                .unwrap_or_else(|| hypha_config::default_config_dir().join("node.toml")),
        )?,
        explicit_socket: args.socket.map(std::path::absolute).transpose()?,
    };
    std::fs::create_dir_all(paths.dir())?;
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    #[cfg(target_os = "macos")]
    let event_loop = {
        use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
        let mut event_loop = event_loop;
        event_loop.set_activation_policy(ActivationPolicy::Accessory);
        event_loop
    };
    let proxy = event_loop.create_proxy();
    let menu_proxy = proxy.clone();
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        let _ = menu_proxy.send_event(UserEvent::Menu(event.id));
    }));
    let click_proxy = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |event| {
        if matches!(
            event,
            TrayIconEvent::Click {
                button: tray_icon::MouseButton::Left,
                button_state: tray_icon::MouseButtonState::Up,
                ..
            }
        ) {
            let _ = click_proxy.send_event(UserEvent::TrayClick);
        }
    }));
    let mut app = App {
        preferences: Preferences::load(&paths),
        autostart: platform::is_autostart_enabled(),
        state: State {
            has_config: paths.config.is_file(),
            initial: true,
            ..State::default()
        },
        paths,
        update: UpdateState::default(),
        tray: Tray::new()?,
        main: None,
        setup: None,
        setup_switching: false,
        setup_running: false,
        show_settings_when_ready: false,
        mutating: false,
        querying: false,
        generation: 0,
        next_poll: Instant::now(),
        next_update_check: Instant::now() + Duration::from_secs(30),
        first_poll: true,
        runtime: tokio::runtime::Runtime::new()?,
        proxy,
    };
    app.refresh();
    event_loop.run(move |event, event_loop, flow| {
        match event {
            Event::NewEvents(tao::event::StartCause::Init) if args.open => {
                if let Err(error) = app.open_main(event_loop, false) {
                    App::notify_error(&error);
                }
            }
            Event::UserEvent(UserEvent::Menu(id)) => {
                if let Some(action) = app.tray.action(&id) {
                    let result = match action {
                        TrayAction::Open => app.open_main(event_loop, false),
                        TrayAction::Repair => app.open_main(event_loop, true),
                        TrayAction::Setup => app.open_setup(event_loop, false),
                        TrayAction::Copy(text) => platform::copy_to_clipboard(&text),
                        TrayAction::Change(request) => app.change(request, None),
                        TrayAction::CheckUpdate => {
                            app.begin_update_check(None, true);
                            Ok(())
                        }
                        TrayAction::OpenUpdate => app.open_main(event_loop, true),
                        TrayAction::Quit => {
                            *flow = ControlFlow::Exit;
                            return;
                        }
                    };
                    if let Err(error) = result {
                        App::notify_error(&error);
                    }
                }
            }
            #[cfg(not(target_os = "macos"))]
            Event::UserEvent(UserEvent::TrayClick) => {
                if let Err(error) = app.open_main(event_loop, false) {
                    App::notify_error(&error);
                }
            }
            Event::UserEvent(UserEvent::Bridge(page, body)) => {
                if let Ok(message) = serde_json::from_str::<Message>(&body) {
                    let id = message.id;
                    if let Err(error) = app.bridge(event_loop, page, message) {
                        app.result(page, id, Err(error));
                    }
                }
            }
            Event::UserEvent(UserEvent::Result(page, id, result)) => app.result(page, id, result),
            Event::UserEvent(UserEvent::Poll(generation, state)) => {
                app.querying = false;
                if generation == app.generation {
                    app.state = *state;
                    app.refresh();
                    if app.first_poll
                        && (app.state.has_pending
                            || app.state.recovery_needed
                            || (app.state.status.is_none() && !app.preferences.offered_setup))
                    {
                        app.preferences.offered_setup = true;
                        if let Err(error) = app
                            .preferences
                            .save(&app.paths)
                            .and_then(|()| app.open_setup(event_loop, false))
                        {
                            App::notify_error(&error);
                        }
                    }
                    app.first_poll = false;
                }
            }
            Event::UserEvent(UserEvent::Mutation(reply, result)) => {
                app.mutating = false;
                let result = result.map(|(message, state)| {
                    app.state = *state;
                    json!(message)
                });
                app.refresh();
                app.next_poll = Instant::now();
                if let Some((page, id)) = reply {
                    app.result(page, id, result);
                } else {
                    match result {
                        Ok(Value::String(message)) => platform::notify("Hypha", &message),
                        Err(error) => App::notify_error(&error),
                        _ => (),
                    }
                }
            }
            Event::UserEvent(UserEvent::SetupProgress(stage)) => {
                if let Some(setup) = &app.setup {
                    setup.send("progress", &json!(stage));
                }
            }
            Event::UserEvent(UserEvent::SetupResult(page, id, result, state)) => {
                app.setup_running = false;
                app.state = *state;
                app.refresh();
                if let Some(setup) = &app.setup {
                    setup.send("activation", &app.state.activation_info());
                }
                app.next_poll = Instant::now();
                app.result(
                    page,
                    id,
                    result.and_then(|status| Ok(serde_json::to_value(status)?)),
                );
            }
            Event::UserEvent(UserEvent::UpdateChecked(reply, manual, result)) => {
                app.update.checking = false;
                app.update.last_checked_at = Some(hypha_config::now_unix_secs());
                match result {
                    Ok(info) => {
                        app.update.error = None;
                        if manual && info.update_available {
                            // Clear ignored version if the user manually checks and finds an update.
                            if app.preferences.ignored_update_version.as_deref()
                                == Some(info.latest_version.as_str())
                            {
                                app.preferences.ignored_update_version = None;
                                let _ = app.preferences.save(&app.paths);
                            }
                        }
                        let actionable = info.update_available
                            && app.preferences.ignored_update_version.as_deref()
                                != Some(info.latest_version.as_str());
                        let message = if info.update_available {
                            format!(
                                "发现新版本 v{}（当前 v{}）",
                                info.latest_version, info.current_version
                            )
                        } else {
                            format!("当前已是最新版本 v{}", info.current_version)
                        };
                        app.update.available = Some(info);
                        app.refresh();
                        if let Some((page, id)) = reply {
                            app.result(page, id, Ok(json!(message)));
                        } else if manual || actionable {
                            platform::notify("Hypha 更新", &message);
                        }
                    }
                    Err(error) => {
                        let text = format!("{error:#}");
                        if manual {
                            app.update.error = Some(text);
                        }
                        app.refresh();
                        if let Some((page, id)) = reply {
                            app.result(page, id, Err(error));
                        } else if manual {
                            App::notify_error(&error);
                        }
                    }
                }
            }
            Event::UserEvent(UserEvent::UpdateApplied(reply, result)) => {
                app.update.updating = false;
                match result {
                    Ok(message) => {
                        app.update.error = None;
                        app.refresh();
                        if let Some((page, id)) = reply {
                            app.result(page, id, Ok(json!(message)));
                        } else {
                            platform::notify("Hypha 更新完成", &message);
                        }
                        if let Err(err) = platform::relaunch_self(app.main.is_some()) {
                            App::notify_error(&err);
                        } else {
                            *flow = ControlFlow::Exit;
                            return;
                        }
                    }
                    Err(error) => {
                        app.update.error = Some(format!("{error:#}"));
                        app.refresh();
                        if let Some((page, id)) = reply {
                            app.result(page, id, Err(error));
                        } else {
                            App::notify_error(&error);
                        }
                    }
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::CloseRequested,
                ..
            } => {
                if let Some(main) = &app.main {
                    if main.id() == window_id {
                        main.hide();
                    }
                }
                if app
                    .setup
                    .as_ref()
                    .is_some_and(|setup| setup.id() == window_id)
                    && !app.setup_running
                {
                    app.setup = None;
                }
            }
            Event::MainEventsCleared => {
                let now = Instant::now();
                if now >= app.next_poll {
                    app.poll();
                }
                if app.preferences.auto_check_updates && now >= app.next_update_check {
                    app.begin_update_check(None, false);
                }
            }
            _ => {}
        }
        *flow = ControlFlow::WaitUntil(app.next_poll);
    });
}
