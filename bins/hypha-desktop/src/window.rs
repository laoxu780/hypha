use std::borrow::Cow;

use anyhow::Result;
use serde_json::Value;
use tao::dpi::{LogicalSize, PhysicalPosition};
use tao::event_loop::{EventLoopProxy, EventLoopWindowTarget};
use tao::window::{Window, WindowBuilder, WindowId};
use wry::http::{Request, Response};
use wry::{WebView, WebViewBuilder};

use crate::UserEvent;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Page {
    Main,
    Setup,
}

pub struct DesktopWindow {
    webview: WebView,
    window: Window,
}

impl DesktopWindow {
    pub fn new(
        event_loop: &EventLoopWindowTarget<UserEvent>,
        proxy: EventLoopProxy<UserEvent>,
        page: Page,
    ) -> Result<Self> {
        let (title, size, path) = match page {
            Page::Main => ("Hypha", LogicalSize::new(880., 580.), "/main"),
            Page::Setup => ("加入 Hypha 网络", LogicalSize::new(480., 560.), "/setup"),
        };
        let mut builder = WindowBuilder::new()
            .with_title(title)
            .with_inner_size(size)
            .with_visible(false)
            .with_maximizable(page == Page::Main)
            .with_min_inner_size(if page == Page::Main {
                LogicalSize::new(700., 450.)
            } else {
                LogicalSize::new(430., 470.)
            });
        if let Some(monitor) = event_loop.primary_monitor() {
            let origin = monitor.position();
            let area = monitor.size();
            let size = size.to_physical::<u32>(monitor.scale_factor());
            builder = builder.with_position(PhysicalPosition::new(
                origin.x + (area.width.saturating_sub(size.width) / 2) as i32,
                origin.y + (area.height.saturating_sub(size.height) / 2) as i32,
            ));
        }
        let window = builder.build(event_loop)?;
        let url = format!("hypha://desktop{path}");
        let webview = WebViewBuilder::new()
            .with_url(&url)
            .with_incognito(true)
            .with_devtools(false)
            .with_background_color((247, 250, 249, 255))
            .with_custom_protocol("hypha".into(), move |_, request| asset(page, request))
            .with_navigation_handler(move |url| local_document(&url, path))
            .with_new_window_req_handler(|_| false)
            .with_ipc_handler(move |request| {
                if local_document(&request.uri().to_string(), path)
                    && request.body().len() <= 2 * 1024 * 1024
                {
                    let _ = proxy.send_event(UserEvent::Bridge(page, request.into_body()));
                }
            });
        #[cfg(target_os = "linux")]
        let webview = {
            use tao::platform::unix::WindowExtUnix;
            use wry::WebViewBuilderExtUnix;
            webview.build_gtk(window.default_vbox().expect("GTK window container"))?
        };
        #[cfg(not(target_os = "linux"))]
        let webview = webview.build(&window)?;
        Ok(Self { webview, window })
    }

    pub fn id(&self) -> WindowId {
        self.window.id()
    }

    pub fn open(&self) {
        self.window.set_visible(true);
        self.window.set_focus();
    }

    pub fn hide(&self) {
        self.window.set_visible(false);
    }

    pub fn send(&self, event: &str, value: &Value) {
        let data = serde_json::to_string(value).expect("JSON value");
        if let Err(error) = self
            .webview
            .evaluate_script(&format!("window.hyphaReceive?.('{event}', {data});"))
        {
            eprintln!("无法更新 Hypha 窗口: {error}");
        }
    }
}

fn local_document(url: &str, path: &str) -> bool {
    url.strip_prefix("hypha://desktop")
        .or_else(|| url.strip_prefix("http://hypha.desktop"))
        == Some(path)
}

fn asset(page: Page, request: Request<Vec<u8>>) -> Response<Cow<'static, [u8]>> {
    let (status, mime, body): (u16, &str, &[u8]) =
        match (page, request.method().as_str(), request.uri().path()) {
            (Page::Main, "GET", "/main") => (200, "text/html", include_bytes!("../ui/main.html")),
            (Page::Setup, "GET", "/setup") => {
                (200, "text/html", include_bytes!("../ui/setup.html"))
            }
            (_, "GET", "/theme.css") => (200, "text/css", include_bytes!("../ui/theme.css")),
            (_, "GET", "/bridge.js") => (200, "text/javascript", include_bytes!("../ui/bridge.js")),
            (Page::Main, "GET", "/main.js") => {
                (200, "text/javascript", include_bytes!("../ui/main.js"))
            }
            (Page::Setup, "GET", "/setup.js") => {
                (200, "text/javascript", include_bytes!("../ui/setup.js"))
            }
            _ => (404, "text/plain", b"Not found"),
        };
    Response::builder().status(status)
        .header("Content-Type", format!("{mime}; charset=utf-8"))
        .header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        .header("X-Content-Type-Options", "nosniff")
        .body(Cow::Borrowed(body)).expect("valid desktop asset response")
}
