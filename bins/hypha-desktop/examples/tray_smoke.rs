use gpui::prelude::*;
use gpui::{div, ActivationPolicy, App, Context, QuitMode, Render, Window, WindowOptions};
use std::time::Duration;
use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

struct Probe;
impl Render for Probe {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl gpui::IntoElement {
        div().child("Hypha 托盘验证")
    }
}

fn tray() -> TrayIcon {
    let menu = Menu::new();
    menu.append(&MenuItem::with_id("hypha.open", "打开 Hypha", true, None))
        .unwrap();
    TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("Hypha GPUI")
        .with_icon(Icon::from_rgba([22, 120, 92, 255].repeat(16 * 16), 16, 16).unwrap())
        .build()
        .unwrap()
}

fn main() {
    gpui_platform::application()
        .with_quit_mode(QuitMode::Explicit)
        .run(|cx: &mut App| {
            cx.set_activation_policy(ActivationPolicy::Accessory);
            let (send, recv) = async_channel::unbounded();
            let sender = send.clone();
            MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
                let _ = sender.try_send(event);
            }));
            #[cfg(not(target_os = "linux"))]
            let icon = tray();
            #[cfg(target_os = "linux")]
            std::thread::spawn(|| {
                gtk::init().unwrap();
                let _icon = tray();
                gtk::main();
            });
            let timer = cx.background_executor().clone();
            cx.spawn(async move |cx| {
                #[cfg(not(target_os = "linux"))]
                let _icon = icon;
                timer.timer(Duration::from_millis(200)).await;
                for step in 1..=2 {
                    let event = MenuEvent {
                        id: "hypha.open".into(),
                    };
                    send.send(event).await.unwrap();
                    let _ = recv.recv().await.unwrap();
                    let handle = cx
                        .update(|cx| {
                            assert!(cx.windows().is_empty());
                            cx.open_window(WindowOptions::default(), |_, cx| cx.new(|_| Probe))
                        })
                        .await
                        .unwrap();
                    timer.timer(Duration::from_millis(350)).await;
                    handle
                        .update(cx, |_, window, _| window.remove_window())
                        .unwrap();
                    timer.timer(Duration::from_millis(200)).await;
                    cx.update(|cx| assert!(cx.windows().is_empty()));
                    eprintln!("Tray event {step}: opened and released window");
                }
                cx.update(|cx| cx.quit());
            })
            .detach();
        });
}
