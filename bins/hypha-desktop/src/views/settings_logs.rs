use gpui::{div, prelude::*, px, Context, Div};
use gpui_component::input::Input;

use super::{main_window::MainWindow, widgets::*, Page};
use crate::{desktop, theme::Palette};

impl MainWindow {
    pub(super) fn start_log_polling(&mut self, cx: &mut Context<Self>) {
        self.read_logs(cx);
        if self.log_view.log_polling {
            return;
        }
        self.log_view.log_polling = true;
        let timer = cx.background_executor().clone();
        cx.spawn(async move |view, cx| loop {
            timer.timer(std::time::Duration::from_secs(1)).await;
            let Ok(visible) = view.update(cx, |view, cx| {
                let app = view.app.read(cx);
                let visible = app.page == Page::Settings && app.settings_logs;
                if visible {
                    view.read_logs(cx);
                } else {
                    view.log_view.log_polling = false;
                }
                visible
            }) else {
                break;
            };
            if !visible {
                break;
            }
        })
        .detach();
    }

    pub fn read_logs(&mut self, cx: &mut Context<Self>) {
        if self.log_view.log_reading {
            return;
        }
        self.log_view.log_reading = true;
        let paths = self.app.read(cx).paths.clone();
        cx.spawn(async move |view, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { desktop::logs(&paths) })
                .await;
            let _ = view.update(cx, |view, cx| {
                view.log_view.log_reading = false;
                let logs = result.unwrap_or_else(|error| format!("{error:#}"));
                if view.log_view.logs.as_deref() != Some(logs.as_str()) {
                    view.log_view.logs = Some(logs);
                    if view.log_view.log_autoscroll {
                        view.log_view.log_scroll.scroll_to_bottom();
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(super) fn render_logs(&self, p: Palette, cx: &mut Context<Self>) -> Div {
        let query = self.log_view.log_search.read(cx).value().to_lowercase();
        let filtered = self
            .log_view
            .logs
            .as_deref()
            .unwrap_or("正在读取日志…")
            .lines()
            .filter(|line| {
                (self.log_view.log_level == "全部" || line.contains(self.log_view.log_level))
                    && (query.is_empty() || line.to_lowercase().contains(&query))
            })
            .collect::<Vec<_>>();
        let copy = filtered.join("\n");
        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .flex_wrap()
                    .child(
                        segment(p).children(
                            ["全部", "INFO", "WARN", "ERROR"]
                                .into_iter()
                                .enumerate()
                                .map(|(i, level)| {
                                    segment_item(
                                        ("log-level", i),
                                        level,
                                        p,
                                        level == self.log_view.log_level,
                                        true,
                                        cx.listener(move |view, _, _, cx| {
                                            view.log_view.log_level = level;
                                            cx.notify();
                                        }),
                                    )
                                    .px(px(6.))
                                }),
                        ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(110.))
                            .child(Input::new(&self.log_view.log_search)),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_1()
                            .items_center()
                            .child(muted("自动滚动", p))
                            .child(switch(
                                "log-auto-scroll",
                                p,
                                self.log_view.log_autoscroll,
                                true,
                                cx.listener(|view, _, _, cx| {
                                    view.log_view.log_autoscroll = !view.log_view.log_autoscroll;
                                    if view.log_view.log_autoscroll {
                                        view.log_view.log_scroll.scroll_to_bottom();
                                    }
                                    cx.notify();
                                }),
                            )),
                    )
                    .child(
                        action(
                            "refresh-logs",
                            "刷新",
                            p,
                            ButtonStyle::Ghost,
                            true,
                            cx.listener(|view, _, _, cx| view.read_logs(cx)),
                        )
                        .px(px(6.)),
                    )
                    .child(
                        action(
                            "copy-logs",
                            "复制",
                            p,
                            ButtonStyle::Ghost,
                            !copy.is_empty(),
                            cx.listener(move |view, _, _, cx| {
                                view.app
                                    .update(cx, |app, cx| app.copy(copy.clone(), false, cx))
                            }),
                        )
                        .px(px(6.)),
                    ),
            )
            .child(
                div()
                    .id("log-lines")
                    .debug_selector(|| "log-drawer".into())
                    .track_scroll(&self.log_view.log_scroll)
                    .w_full()
                    .min_w_0()
                    .h(px(220.))
                    .overflow_scroll()
                    .flex()
                    .flex_col()
                    .items_start()
                    .p_3()
                    .rounded(px(9.))
                    .bg(p.log_bg)
                    .children(filtered.into_iter().map(|line| {
                        mono(line.to_owned())
                            .flex_shrink_0()
                            .whitespace_nowrap()
                            .text_color(if line.contains("ERROR") {
                                p.danger
                            } else if line.contains("WARN") {
                                p.warning
                            } else if line.contains("INFO") {
                                p.log_info
                            } else {
                                p.log_text
                            })
                    })),
            )
    }
}
