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
        .flex()
        .flex_col()
        .gap_3()
        .p_4()
        .rounded_lg()
        .border_1()
        .border_color(palette.border)
        .bg(palette.card)
}

pub fn title(text: impl Into<SharedString>) -> Div {
    div()
        .text_lg()
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .child(text.into())
}

pub fn muted(text: impl Into<SharedString>, palette: Palette) -> Div {
    div().text_sm().text_color(palette.muted).child(text.into())
}

pub fn mono(text: impl Into<SharedString>) -> Div {
    div().font_family(mono_font()).text_sm().child(text.into())
}

pub fn button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    palette: Palette,
    active: bool,
    enabled: bool,
    action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let item = div()
        .id(id)
        .role(gpui::Role::Button)
        .px_3()
        .py_1p5()
        .rounded_md()
        .border_1()
        .border_color(palette.border)
        .bg(if active {
            palette.selected
        } else {
            palette.card
        })
        .text_color(if active { palette.accent } else { palette.text })
        .text_sm()
        .child(label.into());
    if enabled {
        item.cursor_pointer()
            .hover(move |style| style.bg(palette.selected))
            .on_click(action)
    } else {
        item.opacity(0.55)
    }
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
            .bottom_4()
            .right_4()
            .max_w(px(450.))
            .p_3()
            .bg(palette.card)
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
            .child(button(
                "dismiss-toast",
                "×",
                palette,
                false,
                true,
                move |_, _, cx| {
                    state.update(cx, |state, cx| {
                        state.dismiss_toast(id, cx);
                    })
                },
            )),
    )
}

pub fn watch<S: 'static, T: 'static>(state: &Entity<S>, cx: &mut Context<T>) {
    cx.observe(state, |_, _, cx| cx.notify()).detach();
}

pub fn badge(text: impl Into<SharedString>, color: Hsla, palette: Palette) -> Div {
    div()
        .px_2()
        .py_0p5()
        .rounded_md()
        .bg(palette.surface)
        .text_color(color)
        .text_xs()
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
            for (upload, color) in [(false, palette.accent), (true, palette.success)] {
                let mut path = PathBuilder::stroke(px(1.8));
                for (index, sample) in samples.iter().enumerate() {
                    let value = if upload { sample.tx_bps } else { sample.rx_bps };
                    let point = point(
                        bounds.left()
                            + bounds.size.width * (index as f32 / (samples.len() - 1) as f32),
                        bounds.bottom() - bounds.size.height * (value as f32 / max),
                    );
                    if index == 0 {
                        path.move_to(point);
                    } else {
                        path.line_to(point);
                    }
                }
                if let Ok(path) = path.build() {
                    window.paint_path(path, color);
                }
            }
        },
    )
    .w_full()
    .h(px(110.))
}
