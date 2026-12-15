use gpui::{canvas, div, fill, point, prelude::*, px, rgb, size, Bounds, Canvas, Context, Div};
use gpui_component::input::Input;
use hypha_protocol::{ControlRequest, ControlResponse};
use qrcode::{Color, QrCode};

use super::{main_window::MainWindow, widgets::*};
use crate::{desktop, theme::Palette};

impl MainWindow {
    pub fn invite_modal(&mut self, palette: Palette, cx: &mut Context<Self>) -> Div {
        let name = self.invite_name.read(cx).value().trim().to_owned();
        let ip = self.invite_ip.read(cx).value().trim().to_owned();
        if ip.is_empty() {
            self.invite_replace = false;
        }
        let parsed = (!ip.is_empty())
            .then(|| ip.parse::<std::net::Ipv4Addr>())
            .transpose();
        let name_valid = desktop::validate_name(&name).is_ok();
        let valid = name_valid && parsed.is_ok();
        let token = self.invite_token.clone();
        let replace = self.invite_replace;
        let ca = self
            .app
            .read(cx)
            .state
            .mesh
            .as_ref()
            .is_some_and(|mesh| mesh.can_invite);
        div()
            .absolute()
            .inset_0()
            .flex()
            .justify_center()
            .items_center()
            .bg(gpui::black().opacity(0.36))
            .child(
                card(palette)
                    .w(px(520.))
                    .max_w_full()
                    .max_h_full()
                    .child(
                        div()
                            .flex()
                            .justify_between()
                            .child(title("邀请设备"))
                            .child(button(
                                "close-invite",
                                "×",
                                palette,
                                false,
                                true,
                                cx.listener(|view, _, _, cx| {
                                    view.invite_token = None;
                                    view.app.update(cx, |app, cx| {
                                        app.invite = false;
                                        cx.notify();
                                    });
                                }),
                            )),
                    )
                    .child(Input::new(&self.invite_name))
                    .child(Input::new(&self.invite_ip))
                    .children(
                        (!name.is_empty() && !name_valid)
                            .then(|| muted("设备名称须为合法的 DNS 标签", palette)),
                    )
                    .children(
                        parsed
                            .as_ref()
                            .err()
                            .map(|_| muted("请输入有效的 IPv4 地址", palette)),
                    )
                    .child(button(
                        "replace-invite-ip",
                        if replace {
                            "✓ 替换占用同 IP 的旧设备"
                        } else {
                            "替换占用同 IP 的旧设备"
                        },
                        palette,
                        replace,
                        !ip.is_empty() && parsed.is_ok(),
                        cx.listener(|view, _, _, cx| {
                            view.invite_replace = !view.invite_replace;
                            cx.notify();
                        }),
                    ))
                    .child(button(
                        "generate-invite",
                        "生成邀请 · 24 小时有效",
                        palette,
                        true,
                        valid && ca && self.working.is_none(),
                        cx.listener(move |view, _, _, cx| {
                            if let Ok(ip) = parsed {
                                view.perform(
                                    "正在签发邀请…",
                                    ControlRequest::CreateInvite {
                                        name: name.clone(),
                                        ip,
                                        is_relay: false,
                                        ttl_secs: 86400,
                                        replace,
                                    },
                                    |view, response, cx| match response {
                                        ControlResponse::Invite { token, .. } => {
                                            view.invite_token = Some(token)
                                        }
                                        _ => view.toast("后台未返回邀请码", true, cx),
                                    },
                                    cx,
                                );
                            }
                        }),
                    ))
                    .children(token.map(|token| {
                        let app = self.app.clone();
                        let command_app = app.clone();
                        let command = format!("hyphactl join {token}");
                        let qr = qr_canvas(&token);
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(
                                div()
                                    .id("invite-token")
                                    .p_2()
                                    .max_h(px(65.))
                                    .overflow_y_scroll()
                                    .bg(palette.surface)
                                    .child(mono(
                                        token
                                            .as_bytes()
                                            .chunks(52)
                                            .map(|bytes| String::from_utf8_lossy(bytes))
                                            .collect::<Vec<_>>()
                                            .join("\n"),
                                    )),
                            )
                            .children(qr)
                            .child(
                                div()
                                    .flex()
                                    .gap_2()
                                    .child(button(
                                        "copy-token",
                                        "复制邀请码",
                                        palette,
                                        false,
                                        true,
                                        move |_, _, cx| {
                                            app.update(cx, |app, cx| {
                                                app.copy(token.clone(), false, cx)
                                            })
                                        },
                                    ))
                                    .child(button(
                                        "copy-invite-command",
                                        "复制 CLI 命令",
                                        palette,
                                        false,
                                        true,
                                        move |_, _, cx| {
                                            command_app.update(cx, |app, cx| {
                                                app.copy(command.clone(), false, cx)
                                            })
                                        },
                                    )),
                            )
                    })),
            )
    }
}

fn qr_canvas(text: &str) -> Option<Canvas<()>> {
    let code = QrCode::new(text.as_bytes()).ok()?;
    let modules = code.to_colors();
    let width = code.width();
    Some(
        canvas(
            |_, _, _| (),
            move |bounds, _, window, _| {
                window.paint_quad(fill(bounds, rgb(0xffffff)));
                let scale = (bounds.size.width / (width as f32 + 8.)).floor();
                let inset = (bounds.size.width - scale * width as f32) / 2.;
                for (i, module) in modules.into_iter().enumerate() {
                    if module == Color::Dark {
                        let origin = point(
                            bounds.left() + inset + scale * (i % width) as f32,
                            bounds.top() + inset + scale * (i / width) as f32,
                        );
                        window.paint_quad(fill(
                            Bounds::new(origin, size(scale, scale)),
                            rgb(0x000000),
                        ));
                    }
                }
            },
        )
        .size(px(184.)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructs_qr_for_both_invite_envelopes() {
        assert!(qr_canvas(&format!("hypha1_{}", "A0-_".repeat(100))).is_some());
        assert!(qr_canvas(&format!("hypha2_{}", "A0-_".repeat(100))).is_some());
    }
}
