use gpui::{
    canvas, div, fill, point, prelude::*, px, size, App, Bounds, Canvas, ClickEvent, Context, Div,
    ElementId, Entity, Hsla, PathBuilder, SharedString, Stateful, Styled, Window,
};
use gpui_component::{input::InputState, Theme};
use hypha_protocol::{NatType, PingResult, TrafficSample};

use crate::{
    app_state::AppState,
    theme::{mono_font, Palette},
};

pub fn card(palette: Palette) -> Div {
    div()
        .w_full()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(px(10.))
        .px(px(17.))
        .py(px(15.))
        .rounded(px(12.))
        .border_1()
        .border_color(palette.border)
        .bg(palette.card)
}

pub fn heading(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(19.))
        .font_weight(gpui::FontWeight::BOLD)
        .child(text.into())
}

pub fn title(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(14.))
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .child(text.into())
}

pub fn muted(text: impl Into<SharedString>, palette: Palette) -> Div {
    div()
        .text_size(px(12.5))
        .text_color(palette.muted)
        .child(text.into())
}

pub fn mono(text: impl Into<SharedString>) -> Div {
    div()
        .font_family(mono_font())
        .text_size(px(11.5))
        .child(text.into())
}

#[derive(Clone, Copy)]
pub enum ButtonStyle {
    Primary,
    Secondary,
    Ghost,
    Danger,
    Active,
}

pub fn action(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    palette: Palette,
    style: ButtonStyle,
    enabled: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let clear = gpui::transparent_black();
    let (bg, fg, border, hover) = match style {
        ButtonStyle::Primary => (palette.accent, gpui::white(), clear, palette.accent_hover),
        ButtonStyle::Secondary => (
            palette.card,
            palette.text,
            palette.border_strong,
            palette.subtle,
        ),
        ButtonStyle::Ghost => (clear, palette.muted, clear, palette.nav_hover),
        ButtonStyle::Danger => (
            palette.danger_soft,
            palette.danger,
            palette.danger.opacity(0.28),
            palette.danger.opacity(0.20),
        ),
        ButtonStyle::Active => (
            palette.selected,
            palette.accent_text,
            clear,
            palette.selected,
        ),
    };
    let id = id.into();
    let item = div()
        .debug_selector(|| id.to_string())
        .id(id)
        .role(gpui::Role::Button)
        .flex()
        .items_center()
        .justify_center()
        .flex_shrink_0()
        .whitespace_nowrap()
        .px(px(12.))
        .py(px(6.))
        .rounded(px(8.))
        .border_1()
        .border_color(border)
        .bg(bg)
        .text_color(fg)
        .text_size(px(12.5))
        .font_weight(
            if matches!(style, ButtonStyle::Primary | ButtonStyle::Danger) {
                gpui::FontWeight::SEMIBOLD
            } else {
                gpui::FontWeight::MEDIUM
            },
        )
        .child(label.into());
    if enabled {
        item.cursor_pointer()
            .hover(move |s| s.bg(hover))
            .on_click(on_click)
    } else {
        item.opacity(0.42)
    }
}

pub fn button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    palette: Palette,
    primary: bool,
    enabled: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    action(
        id,
        label,
        palette,
        if primary {
            ButtonStyle::Primary
        } else {
            ButtonStyle::Secondary
        },
        enabled,
        on_click,
    )
}

pub fn segment(palette: Palette) -> Div {
    div()
        .flex()
        .items_center()
        .gap_1()
        .rounded(px(9.))
        .bg(palette.sidebar)
        .p_1()
}

pub fn segment_item(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    palette: Palette,
    selected: bool,
    enabled: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    action(id, label, palette, ButtonStyle::Ghost, enabled, on_click).when(selected, |item| {
        item.bg(palette.card).text_color(palette.text).shadow_sm()
    })
}

pub fn setting_row(label: &'static str, control: impl IntoElement) -> Div {
    div()
        .flex()
        .justify_between()
        .items_center()
        .gap_2()
        .flex_wrap()
        .min_h(px(42.))
        .py(px(8.))
        .child(label)
        .child(control)
}

pub fn switch(
    id: impl Into<ElementId>,
    palette: Palette,
    on: bool,
    enabled: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let id = id.into();
    let track = div()
        .debug_selector(|| id.to_string())
        .id(id)
        .role(gpui::Role::Switch)
        .aria_toggled(if on {
            gpui::Toggled::True
        } else {
            gpui::Toggled::False
        })
        .w(px(38.))
        .h(px(22.))
        .flex_shrink_0()
        .flex()
        .items_center()
        .px(px(2.))
        .rounded_full()
        .bg(if on {
            palette.accent
        } else {
            palette.toggle_off
        })
        .when(on, |track| track.justify_end())
        .child(
            div()
                .size(px(18.))
                .rounded_full()
                .bg(gpui::white())
                .shadow_sm(),
        );
    if enabled {
        track.cursor_pointer().on_click(on_click)
    } else {
        track.opacity(0.42)
    }
}

pub fn copy_chip(
    id: impl Into<ElementId>,
    text: String,
    app: Entity<AppState>,
    palette: Palette,
    notify: bool,
    cx: &App,
) -> Stateful<Div> {
    let copied = app.read(cx).copied.as_deref() == Some(text.as_str());
    let id = id.into();
    div()
        .debug_selector(|| id.to_string())
        .id(id)
        .role(gpui::Role::Button)
        .flex()
        .items_center()
        .gap(px(4.))
        .px(px(7.))
        .py(px(2.))
        .max_w_full()
        .rounded(px(5.))
        .border_1()
        .border_color(if copied {
            palette.success
        } else {
            palette.border
        })
        .bg(if copied {
            palette.success_soft
        } else {
            palette.subtle
        })
        .text_color(if copied {
            palette.success_text
        } else {
            palette.muted
        })
        .aria_label(format!("复制 {text}"))
        .cursor_pointer()
        .hover(move |s| s.bg(palette.selected).border_color(palette.accent))
        .child(mono(text.clone()).truncate())
        .child(line_icon(
            if copied { "check" } else { "copy" },
            if copied {
                palette.success_text
            } else {
                palette.quiet
            },
            11.,
        ))
        .on_click(move |_, _, cx| {
            cx.stop_propagation();
            app.update(cx, |app, cx| app.copy(text.clone(), notify, cx));
        })
}

pub fn dot(color: Hsla) -> Div {
    div().size(px(8.)).flex_shrink_0().rounded_full().bg(color)
}

pub fn callout(text: impl Into<SharedString>, color: Hsla, bg: Hsla) -> Div {
    div()
        .flex()
        .gap_2()
        .rounded(px(8.))
        .p_2()
        .border_1()
        .border_color(color.opacity(0.25))
        .bg(bg)
        .text_color(color)
        .text_size(px(12.))
        .child("ⓘ")
        .child(div().flex_1().child(text.into()))
}

pub fn entry(
    window: &mut Window,
    cx: &mut App,
    label: &'static str,
    value: impl Into<SharedString>,
) -> Entity<InputState> {
    let value = value.into();
    cx.new(|cx| {
        InputState::new(window, cx)
            .placeholder(label)
            .default_value(value)
    })
}

pub fn use_theme(dark: bool, window: &mut Window, cx: &mut App) {
    let mode = if dark {
        gpui_component::theme::ThemeMode::Dark
    } else {
        gpui_component::theme::ThemeMode::Light
    };
    if Theme::global(cx).mode != mode {
        Theme::change(mode, Some(window), cx);
    }
}

pub fn spinner(palette: Palette) -> impl gpui::IntoElement {
    use gpui::AnimationExt as _;
    div()
        .id("spinner")
        .size_3()
        .rounded_full()
        .bg(palette.accent)
        .with_animation(
            "setup-spinner",
            gpui::Animation::new(std::time::Duration::from_millis(900)).repeat(),
            |indicator, progress| {
                indicator.opacity(0.3 + 0.7 * (progress * std::f32::consts::PI).sin())
            },
        )
}

pub fn toast(state: &Entity<AppState>, palette: Palette, cx: &App) -> Option<Div> {
    let item = state.read(cx).toast.as_ref()?;
    let id = item.id;
    let state = state.clone();
    Some(
        div()
            .absolute()
            .bottom(px(18.))
            .right(px(18.))
            .max_w(px(450.))
            .p_3()
            .bg(palette.log_bg)
            .text_color(palette.log_text)
            .border_1()
            .border_color(if item.error {
                palette.danger
            } else {
                palette.success
            })
            .rounded_lg()
            .shadow_lg()
            .flex()
            .items_start()
            .gap_3()
            .child(div().flex_1().text_sm().child(item.text.clone()))
            .child(
                action(
                    "dismiss-toast",
                    "×",
                    palette,
                    ButtonStyle::Ghost,
                    true,
                    move |_, _, cx| {
                        state.update(cx, |state, cx| {
                            state.dismiss_toast(id, cx);
                        })
                    },
                )
                .text_color(palette.log_text)
                .px(px(4.))
                .py_0(),
            ),
    )
}

pub fn watch<S: 'static, T: 'static>(state: &Entity<S>, cx: &mut Context<T>) {
    cx.observe(state, |_, _, cx| cx.notify()).detach();
}

pub fn badge(text: impl Into<SharedString>, color: Hsla, palette: Palette) -> Div {
    let (bg, fg) = if color == palette.success {
        (palette.success_soft, palette.success_text)
    } else if color == palette.warning {
        (palette.warning_soft, palette.warning_text)
    } else if color == palette.purple {
        (palette.purple_soft, palette.purple)
    } else if color == palette.danger {
        (palette.danger_soft, palette.danger)
    } else if color == palette.accent {
        (palette.selected, palette.accent_text)
    } else {
        (palette.subtle, color)
    };
    div()
        .px_2()
        .py_0p5()
        .rounded_full()
        .bg(bg)
        .text_color(fg)
        .text_size(px(11.))
        .whitespace_nowrap()
        .child(text.into())
}

pub fn nat(kind: NatType) -> &'static str {
    match kind {
        NatType::Unknown => "未知",
        NatType::Untranslated => "未观察到 NAT",
        NatType::Translated => "已检测到 NAT，类型待确认",
        NatType::EndpointIndependent => "端点无关映射",
        NatType::EndpointDependent => "端点相关映射",
    }
}

pub fn bytes(value: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut size = value as f64;
    let mut unit = 0;
    while size >= 1024. && unit < UNITS.len() - 1 {
        size /= 1024.;
        unit += 1;
    }
    format!("{size:.1} {}", UNITS[unit])
}

pub fn ping_summary(results: &[PingResult]) -> String {
    let times: Vec<_> = results.iter().filter_map(|result| result.rtt_ms).collect();
    let loss = if results.is_empty() {
        100.
    } else {
        100. * (1. - times.len() as f64 / results.len() as f64)
    };
    let mut summary = format!(
        "发送 {} · 收到 {} · 丢包 {:.0}%",
        results.len(),
        times.len(),
        loss
    );
    if !times.is_empty() {
        let min = times.iter().copied().fold(f64::INFINITY, f64::min);
        let max = times.iter().copied().fold(0., f64::max);
        let mean = times.iter().sum::<f64>() / times.len() as f64;
        summary.push_str(&format!(
            " · 最小 / 平均 / 最大 {min:.1} / {mean:.1} / {max:.1} ms"
        ));
    }
    summary
}

pub fn traffic(samples: Vec<TrafficSample>, palette: Palette) -> Canvas<()> {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let max = samples
                .iter()
                .map(|point| point.rx_bps.max(point.tx_bps))
                .max()
                .unwrap_or(0)
                .max(1) as f32;
            for i in 0..=4 {
                let y = bounds.top() + bounds.size.height * (i as f32 / 4.);
                window.paint_quad(fill(
                    Bounds::new(point(bounds.left(), y), size(bounds.size.width, px(1.))),
                    palette.border,
                ));
            }
            if samples.len() < 2 {
                return;
            }
            let points = |upload| {
                samples
                    .iter()
                    .enumerate()
                    .map(|(index, sample)| {
                        let value = if upload { sample.tx_bps } else { sample.rx_bps };
                        point(
                            bounds.left()
                                + bounds.size.width * (index as f32 / (samples.len() - 1) as f32),
                            bounds.bottom() - (bounds.size.height - px(2.)) * (value as f32 / max),
                        )
                    })
                    .collect::<Vec<_>>()
            };
            let download = points(false);
            let mut area = PathBuilder::fill();
            area.move_to(point(bounds.left(), bounds.bottom()));
            for point in &download {
                area.line_to(*point);
            }
            area.line_to(point(bounds.right(), bounds.bottom()));
            area.close();
            if let Ok(area) = area.build() {
                window.paint_path(
                    area,
                    gpui::linear_gradient(
                        180.,
                        gpui::linear_color_stop(palette.accent.opacity(0.28), 0.),
                        gpui::linear_color_stop(palette.accent.opacity(0.), 1.),
                    ),
                );
            }
            for (points, mut path, color) in [
                (download, PathBuilder::stroke(px(1.8)), palette.accent),
                (
                    points(true),
                    PathBuilder::stroke(px(1.3)).dash_array(&[px(3.), px(2.)]),
                    palette.purple,
                ),
            ] {
                path.move_to(points[0]);
                for point in points.into_iter().skip(1) {
                    path.line_to(point);
                }
                if let Ok(path) = path.build() {
                    window.paint_path(path, color);
                }
            }
        },
    )
    .w_full()
    .h(px(34.))
}

pub fn line_icon(name: &str, color: Hsla, width: f32) -> gpui_component::Icon {
    let paths = match name {
        "waypoints" => {
            r#"<circle cx="12" cy="12" r="3"/><circle cx="5" cy="6" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="5" cy="18" r="2"/><circle cx="19" cy="18" r="2"/><path d="M9.8 10.2 6.5 7.5M14.2 10.2 17.5 7.5M9.8 13.8 6.5 16.5M14.2 13.8 17.5 16.5"/>"#
        }
        "monitor" => {
            r#"<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M7 20h10M12 16v4"/>"#
        }
        "route" => r#"<path d="M7 17L17 7M17 7H8M17 7v9"/><path d="M17 17H7v-9" opacity=".35"/>"#,
        "network" => {
            r#"<circle cx="6" cy="12" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="18" cy="18" r="2.5"/><path d="M8.3 10.8 15.7 7.2M8.3 13.2 15.7 16.8M18 8.5v7"/>"#
        }
        "shield" => {
            r#"<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>"#
        }
        "settings" => {
            r#"<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>"#
        }
        "copy" => {
            r#"<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/>"#
        }
        "check" => r#"<path d="m5 12 4 4L19 6"/>"#,
        _ => "",
    };
    let svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">{paths}</svg>"#
    );
    gpui_component::Icon::default()
        .data(svg.as_bytes())
        .size(px(width))
        .flex_shrink_0()
        .text_color(color)
}

pub fn brand(palette: Palette) -> Div {
    div()
        .size(px(30.))
        .rounded(px(8.))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .bg(gpui::linear_gradient(
            145.,
            gpui::linear_color_stop(palette.accent, 0.),
            gpui::linear_color_stop(palette.accent_hover, 1.),
        ))
        .child(line_icon("waypoints", gpui::white(), 19.))
}

pub fn selection(active: bool) -> ButtonStyle {
    if active {
        ButtonStyle::Active
    } else {
        ButtonStyle::Ghost
    }
}
