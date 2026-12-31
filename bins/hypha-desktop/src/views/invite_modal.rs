use gpui::{canvas, div, fill, point, prelude::*, px, rgb, size, Bounds, Canvas, Context, Div};
use gpui_component::input::Input;
use hypha_protocol::{ControlRequest, ControlResponse};
use qrcode::{Color, QrCode};

use super::{main_window::MainWindow, widgets::*};
use crate::{desktop, theme::Palette};

#[derive(Clone)]
pub(super) struct Invitation {
    token: String,
    ip: std::net::Ipv4Addr,
    expires_at: u64,
}

impl MainWindow {
    pub(super) fn dismiss_invite(&mut self, cx: &mut Context<Self>) {
        self.invitation.invite_generation = self.invitation.invite_generation.wrapping_add(1);
        self.invitation.invite_token = None;
        self.invitation.invite_replace = false;
        self.invitation.invite_relay = false;
        self.app.update(cx, |app, cx| {
            app.invite = false;
            cx.notify();
        });
    }

    pub fn invite_modal(&mut self, p: Palette, cx: &mut Context<Self>) -> Div {
        let name = self
            .invitation
            .invite_name
            .read(cx)
            .value()
            .trim()
            .to_lowercase();
        let ip = self.invitation.invite_ip.read(cx).value().trim().to_owned();
        let ip_value = (!ip.is_empty())
            .then(|| ip.parse::<std::net::Ipv4Addr>())
            .transpose();
        if ip_value.as_ref().ok().and_then(|ip| *ip).is_none() {
            self.invitation.invite_replace = false;
        }
        let hours = self.invitation.invite_hours.read(cx).value();
        let ttl = hours
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|hours| *hours > 0)
            .and_then(|hours| hours.checked_mul(3600))
            .filter(|ttl| hypha_config::now_unix_secs().checked_add(*ttl).is_some());
        let name_valid = desktop::validate_name(&name).is_ok();
        let replace = self.invitation.invite_replace;
        let relay = self.invitation.invite_relay;
        let generation = self.invitation.invite_generation;
        let app = self.app.read(cx);
        let enabled = app.state.can_invite && self.working.is_none() && !app.busy;
        let result = self
            .invitation
            .invite_token
            .clone()
            .filter(|_| app.state.can_invite);
        let field = |label, input: Input| {
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(muted(label, p))
                .child(input)
        };
        div()
            .absolute()
            .inset_0()
            .occlude()
            .flex()
            .justify_center()
            .items_center()
            .bg(gpui::black().opacity(0.36))
            .child(
                card(p)
                    .w(px(430.))
                    .max_w_full()
                    .max_h_full()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(title("邀请新设备加入").text_size(px(16.)))
                            .child(action(
                                "close-invite",
                                "×",
                                p,
                                ButtonStyle::Ghost,
                                true,
                                cx.listener(|view, _, _, cx| view.dismiss_invite(cx)),
                            )),
                    )
                    .child(field("设备名称", Input::new(&self.invitation.invite_name)))
                    .children(
                        (!name.is_empty() && !name_valid).then(|| {
                            callout("设备名称须为合法的 DNS 标签。", p.danger, p.danger_soft)
                        }),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(
                                field(
                                    "固定虚拟 IP（选填）",
                                    Input::new(&self.invitation.invite_ip),
                                )
                                .flex_1(),
                            )
                            .child(
                                field("有效期（小时）", Input::new(&self.invitation.invite_hours))
                                    .w(px(110.)),
                            ),
                    )
                    .children(
                        ip_value
                            .is_err()
                            .then(|| callout("请输入有效的 IPv4 地址。", p.danger, p.danger_soft)),
                    )
                    .children(
                        ttl.is_none().then(|| {
                            callout("有效期须为大于零的整数小时。", p.danger, p.danger_soft)
                        }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_0()
                            .child(
                                setting_row(
                                    "替换占用同 IP 的旧设备",
                                    switch(
                                        "replace-invite-ip",
                                        p,
                                        replace,
                                        enabled && !ip.is_empty() && ip_value.is_ok(),
                                        cx.listener(|view, _, _, cx| {
                                            view.invitation.invite_replace =
                                                !view.invitation.invite_replace;
                                            cx.notify();
                                        }),
                                    ),
                                )
                                .border_t_1()
                                .border_color(p.border),
                            )
                            .child(
                                setting_row(
                                    "允许作为中继",
                                    switch(
                                        "invite-relay",
                                        p,
                                        relay,
                                        enabled,
                                        cx.listener(|view, _, _, cx| {
                                            view.invitation.invite_relay =
                                                !view.invitation.invite_relay;
                                            cx.notify();
                                        }),
                                    ),
                                )
                                .border_t_1()
                                .border_color(p.border),
                            ),
                    )
                    .child(div().flex().justify_end().child(button(
                        "generate-invite",
                        "生成邀请码",
                        p,
                        true,
                        enabled && name_valid && ip_value.is_ok() && ttl.is_some(),
                        cx.listener(move |view, _, _, cx| {
                            let (Ok(ip), Some(ttl_secs)) = (ip_value.as_ref(), ttl) else {
                                return;
                            };
                            view.invitation.invite_token = None;
                            view.perform(
                                "正在签发邀请…",
                                ControlRequest::CreateInvite {
                                    name: name.clone(),
                                    ip: *ip,
                                    is_relay: relay,
                                    ttl_secs,
                                    replace,
                                },
                                move |view, response, cx| {
                                    if view.invitation.invite_generation != generation
                                        || !view.app.read(cx).invite
                                    {
                                        return;
                                    }
                                    match response {
                                        ControlResponse::Invite {
                                            token,
                                            assigned_ip,
                                            expires_at,
                                        } => {
                                            view.invitation.invite_token = Some(Invitation {
                                                token,
                                                ip: assigned_ip,
                                                expires_at,
                                            })
                                        }
                                        _ => view.toast("后台未返回邀请码", true, cx),
                                    }
                                },
                                cx,
                            );
                        }),
                    )))
                    .children(result.map(|result| {
                        let command = format!("hyphactl join {}", result.token);
                        let qr = qr_canvas(&result.token);
                        let preview = result
                            .token
                            .as_bytes()
                            .chunks(48)
                            .map(String::from_utf8_lossy)
                            .collect::<Vec<_>>()
                            .join("\n");
                        let token = result.token;
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .border_t_1()
                            .border_color(p.border)
                            .pt_2()
                            .child(
                                div().flex().gap_3().items_center().children(qr).child(
                                    div()
                                        .min_w_0()
                                        .flex_1()
                                        .child(muted(
                                            format!(
                                                "分配 IP {} · {} 到期",
                                                result.ip,
                                                desktop::display_time(result.expires_at)
                                            ),
                                            p,
                                        ))
                                        .child(
                                            div()
                                                .id("invite-token-text")
                                                .max_h(px(62.))
                                                .overflow_y_scroll()
                                                .rounded(px(8.))
                                                .bg(p.subtle)
                                                .p_2()
                                                .child(mono(preview)),
                                        ),
                                ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap_2()
                                    .justify_end()
                                    .child(button(
                                        "copy-invite-command",
                                        "复制 CLI 命令",
                                        p,
                                        false,
                                        true,
                                        cx.listener(move |view, _, _, cx| {
                                            view.app.update(cx, |app, cx| {
                                                app.copy_with_message(
                                                    command.clone(),
                                                    false,
                                                    "已复制 CLI 命令",
                                                    cx,
                                                )
                                            })
                                        }),
                                    ))
                                    .child(button(
                                        "copy-invite-token",
                                        "复制邀请码",
                                        p,
                                        true,
                                        true,
                                        cx.listener(move |view, _, _, cx| {
                                            view.app.update(cx, |app, cx| {
                                                app.copy_with_message(
                                                    token.clone(),
                                                    false,
                                                    "已复制邀请码",
                                                    cx,
                                                )
                                            })
                                        }),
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
                let scale = bounds.size.width / (width as f32 + 8.);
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
        .size(px(84.))
        .flex_shrink_0(),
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
