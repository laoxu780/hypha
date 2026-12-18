use std::net::Ipv4Addr;

use anyhow::{anyhow, bail, ensure, Result};
use gpui::{div, prelude::*, px, Context, Div, Entity, Window};
use gpui_component::input::{Input, InputState, Textarea, TextareaState};
use hypha_config::{now_unix_secs, NodeConfig};
use hypha_protocol::{
    evaluate_policy_offline, AclAction, AclMode, AclPolicy, AclPolicyFile, AclRule, ControlRequest,
    ControlResponse, NodeId, RevocationList, SignedAclPolicy, IPPROTO_ICMP, IPPROTO_TCP,
    IPPROTO_UDP,
};

use super::{main_window::MainWindow, widgets::*};
use crate::{
    desktop::{self, State},
    theme::Palette,
};

#[derive(Clone)]
pub(super) struct Device {
    id: NodeId,
    name: String,
    ip: Ipv4Addr,
}

pub(super) struct SecurityEditor {
    pub revoke: Option<Device>,
    identity: Option<NodeId>,
    tab_crl: bool,
    source: bool,
    loaded: bool,
    seq: Option<u64>,
    applied: AclPolicyFile,
    draft: AclPolicyFile,
    source_pending: bool,
    toml: Entity<TextareaState>,
    group: Entity<InputState>,
    rule_src: Entity<InputState>,
    rule_dst: Entity<InputState>,
    edit_rule: Option<usize>,
    rule_action: AclAction,
    sim_from: Entity<InputState>,
    sim_to: Entity<InputState>,
    proto: u8,
}

fn policy_file(mode: Option<AclMode>, policy: Option<AclPolicy>) -> AclPolicyFile {
    let policy = policy.unwrap_or_else(|| AclPolicy {
        default_action: AclAction::Deny,
        ..AclPolicy::default()
    });
    AclPolicyFile {
        mode: mode.unwrap_or(AclMode::Audit),
        default_action: policy.default_action,
        groups: policy.groups,
        rules: policy.rules,
    }
}

impl SecurityEditor {
    pub fn new(window: &mut Window, cx: &mut Context<MainWindow>) -> Self {
        let toml = cx.new(|cx| TextareaState::new(window, cx));
        let group = entry(window, cx, "新分组名称", "");
        let rule_src = entry(window, cx, "源设备、group:admin 或 *", "");
        let rule_dst = entry(window, cx, "目标，如 routeros:443", "");
        let sim_from = entry(window, cx, "源设备（默认本机）", "");
        let sim_to = entry(window, cx, "目标，如 routeros:443", "");
        watch(&toml, cx);
        for field in [&group, &rule_src, &rule_dst, &sim_from, &sim_to] {
            watch(field, cx);
        }
        Self {
            revoke: None,
            identity: None,
            tab_crl: false,
            source: false,
            loaded: false,
            seq: None,
            applied: policy_file(None, None),
            draft: policy_file(None, None),
            source_pending: false,
            toml,
            group,
            rule_src,
            rule_dst,
            edit_rule: None,
            rule_action: AclAction::Allow,
            sim_from,
            sim_to,
            proto: IPPROTO_TCP,
        }
    }
    fn set_source(&mut self, source: bool) {
        if source != self.source {
            self.edit_rule = None;
            self.source_pending = source;
            self.source = source;
        }
    }

    fn toggle_temporary_rule(&mut self, rule: &AclRule) {
        self.edit_rule = None;
        if let Some(index) = self.draft.rules.iter().position(|current| current == rule) {
            self.draft.rules.remove(index);
        } else {
            self.draft.rules.insert(0, rule.clone());
        }
        self.source_pending = true;
    }

    fn save_rule(&mut self, rule: AclRule) -> bool {
        match self.edit_rule.take() {
            Some(index) => {
                let Some(slot) = self.draft.rules.get_mut(index) else {
                    return false;
                };
                *slot = rule;
            }
            None => self.draft.rules.push(rule),
        }
        true
    }
}

fn devices(state: &State) -> Vec<Device> {
    if let Some(mesh) = &state.mesh {
        return mesh
            .nodes
            .iter()
            .map(|node| Device {
                id: node.id,
                name: node.name.clone(),
                ip: node.virtual_ip,
            })
            .collect();
    }
    let Some(status) = &state.status else {
        return Vec::new();
    };
    std::iter::once(Device {
        id: status.self_id,
        name: status.self_name.clone(),
        ip: status.self_ip,
    })
    .chain(status.peers.iter().map(|peer| Device {
        id: peer.node_id,
        name: peer.name.clone(),
        ip: peer.virtual_ip,
    }))
    .collect()
}

fn core_lockout(state: &State, draft: &AclPolicyFile) -> Vec<String> {
    if draft.mode != AclMode::Enforce {
        return Vec::new();
    }
    let Some(status) = &state.status else {
        return Vec::new();
    };
    let (_, policy) = draft.clone().into_policy();
    let cores = devices(state);
    let denied = |name: &str, ip, port, exit: Option<&str>| {
        evaluate_policy_offline(
            &policy,
            &status.self_name,
            status.self_ip,
            name,
            ip,
            IPPROTO_TCP,
            port,
            exit.is_some(),
            exit,
        )
        .0 == AclAction::Deny
    };
    cores
        .into_iter()
        .filter(|device| device.id != status.self_id)
        .filter_map(|device| {
            let relay = state.mesh.as_ref().is_some_and(|mesh| {
                mesh.nodes
                    .iter()
                    .any(|node| node.id == device.id && node.is_relay)
            }) || status
                .peers
                .iter()
                .any(|peer| peer.node_id == device.id && peer.is_relay);
            let gateway = status
                .subnet_routes
                .iter()
                .any(|route| route.gateway_name == device.name)
                || state.mesh.as_ref().is_some_and(|mesh| {
                    mesh.nodes.iter().any(|node| {
                        node.id == device.id
                            && node
                                .advertised_routes
                                .iter()
                                .any(|route| route != "0.0.0.0/0")
                    })
                });
            let exit = [status.requested_exit(), status.active_exit_node.as_deref()]
                .into_iter()
                .flatten()
                .any(|target| desktop::matches_exit_target(target, &device.name, device.ip));
            let blocked_management =
                (relay || gateway) && denied(&device.name, device.ip, 8081, None);
            let blocked_exit =
                exit && denied("", Ipv4Addr::new(1, 1, 1, 1), 443, Some(&device.name));
            (blocked_management || blocked_exit).then_some(device.name)
        })
        .collect()
}

fn simulate(
    nodes: &[Device],
    local_id: NodeId,
    draft: &AclPolicyFile,
    source: &str,
    target: &str,
    proto: u8,
) -> Result<(AclAction, Option<usize>)> {
    let lookup = |label: &str| {
        nodes
            .iter()
            .find(|node| node.name.eq_ignore_ascii_case(label) || node.ip.to_string() == label)
    };
    let source = if source.is_empty() {
        nodes.iter().find(|node| node.id == local_id)
    } else {
        lookup(source)
    }
    .ok_or_else(|| anyhow!("请选择已知的源设备"))?;
    let parse_port = |port: &str| {
        port.parse::<u16>()
            .map_err(|_| anyhow!("端口应为 0 至 65535"))
    };
    let (destination, port, exit) = if let Some(target) = target.strip_prefix("exit:") {
        let (node, port) = match target.rsplit_once(':') {
            Some((node, port)) => (node, parse_port(port)?),
            None => (target, if proto == IPPROTO_ICMP { 0 } else { 443 }),
        };
        let node = lookup(node).ok_or_else(|| anyhow!("未知出口设备"))?;
        ("", port, Some(node.name.as_str()))
    } else if let Some((destination, port)) = target.rsplit_once(':') {
        (destination, parse_port(port)?, None)
    } else {
        ensure!(proto == IPPROTO_ICMP, "请输入目标设备与端口");
        (target, 0, None)
    };
    let (name, ip) = if exit.is_some() {
        ("", Ipv4Addr::new(1, 1, 1, 1))
    } else if let Some(node) = lookup(destination) {
        (node.name.as_str(), node.ip)
    } else {
        (
            "",
            destination
                .parse()
                .map_err(|_| anyhow!("目标须为已知设备或 IPv4 地址"))?,
        )
    };
    let (_, policy) = draft.clone().into_policy();
    Ok(evaluate_policy_offline(
        &policy,
        &source.name,
        source.ip,
        name,
        ip,
        proto,
        port,
        exit.is_some(),
        exit,
    ))
}

fn temporary_rule(name: &str) -> AclRule {
    AclRule {
        action: AclAction::Deny,
        src: vec![name.to_owned()],
        dst: vec!["*:*".into()],
    }
}

fn cumulative_crl(seq: u64, ids: &[String], id: NodeId) -> Result<RevocationList> {
    let mut revoked_ids = ids
        .iter()
        .map(|id| u32::from_str_radix(id, 16))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    revoked_ids.push(id);
    revoked_ids.sort_unstable();
    revoked_ids.dedup();
    Ok(RevocationList {
        seq: seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("吊销列表序列号已达上限"))?,
        revoked_ids,
        updated_at: now_unix_secs(),
        ca_signature: Vec::new(),
    })
}

fn signing_key(path: &std::path::Path, identity: NodeId) -> Result<[u8; 32]> {
    let config = NodeConfig::load(path)?;
    ensure!(
        config.cert()?.node_id == identity,
        "当前网络身份已经切换，请重新打开安全策略"
    );
    desktop::verified_ca_secret(&config)?.ok_or_else(|| anyhow!("当前配置没有可用的 CA 私钥"))
}

impl MainWindow {
    fn clear_rule_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.security
            .rule_src
            .update(cx, |field, cx| field.set_value("", window, cx));
        self.security
            .rule_dst
            .update(cx, |field, cx| field.set_value("", window, cx));
    }

    pub(super) fn refresh_imported_acl(&mut self, cx: &mut Context<Self>) {
        self.app.update(cx, |app, cx| app.refresh(cx));
        if self.app.read(cx).state.has_ca_key {
            self.security.loaded = false;
            self.load_acl(cx);
        }
    }

    pub(super) fn load_acl(&mut self, cx: &mut Context<Self>) {
        let state = &self.app.read(cx).state;
        let Some(identity) = state
            .status
            .as_ref()
            .map(|status| status.self_id)
            .filter(|_| state.has_ca_key)
        else {
            return;
        };
        if self.security.identity != Some(identity) {
            self.security.identity = Some(identity);
            self.security.loaded = false;
            self.security.seq = None;
            self.security.revoke = None;
            self.security.edit_rule = None;
            self.crl = None;
        }
        let preserve = self.security.loaded;
        self.perform(
            "正在读取访问控制策略…",
            ControlRequest::AclDetail,
            move |view, response, cx| {
                if view.security.identity != Some(identity) {
                    return;
                }
                let ControlResponse::AclDetail {
                    seq, mode, policy, ..
                } = response
                else {
                    view.toast("后台未返回访问控制策略详情", true, cx);
                    return;
                };
                if !preserve
                    || (view.security.draft == view.security.applied && !view.security.source)
                {
                    view.security.applied = policy_file(mode, policy);
                    view.security.draft = view.security.applied.clone();
                    view.security.edit_rule = None;
                    view.security.seq = seq;
                    view.security.source_pending = true;
                }
                view.security.loaded = true;
                if view.security.tab_crl {
                    view.load_crl(cx);
                }
            },
            cx,
        );
    }

    fn publish_acl(&mut self, draft: AclPolicyFile, cx: &mut Context<Self>) {
        let app = self.app.read(cx);
        let Some(status) = app
            .state
            .status
            .as_ref()
            .filter(|_| app.state.has_ca_key && !app.busy && self.working.is_none())
        else {
            return;
        };
        if !core_lockout(&app.state, &draft).is_empty() {
            return;
        }
        let identity = status.self_id;
        let socket = app
            .state
            .socket
            .clone()
            .unwrap_or_else(|| app.paths.socket());
        let config = app.paths.config.clone();
        let baseline = self.security.seq;
        let (mode, policy) = draft.clone().into_policy();
        let job = app.spawn_background(async move {
            let ControlResponse::AclDetail { seq, .. } =
                desktop::request(&socket, ControlRequest::AclDetail).await?
            else {
                bail!("后台未返回访问控制策略详情");
            };
            ensure!(
                baseline == seq,
                "全网策略已更新，请还原并读取最新策略后再发布"
            );
            let seq = seq
                .unwrap_or(0)
                .checked_add(1)
                .ok_or_else(|| anyhow!("策略序列号已达上限"))?;
            let mut signed = SignedAclPolicy {
                seq,
                issued_at: now_unix_secs(),
                mode,
                policy,
                ca_signature: Vec::new(),
            };
            hypha_crypto::sign_acl_policy(&signing_key(&config, identity)?, &mut signed);
            desktop::request(
                &socket,
                ControlRequest::ApplyAcl {
                    policy_b64: signed.encode_b64()?,
                },
            )
            .await?;
            let ControlResponse::AclDetail {
                seq: active,
                mode: active_mode,
                policy: active_policy,
                ..
            } = desktop::request(&socket, ControlRequest::AclDetail).await?
            else {
                bail!("后台未返回发布结果");
            };
            ensure!(
                active == Some(seq)
                    && active_mode == Some(mode)
                    && active_policy.as_ref() == Some(&signed.policy),
                "策略已被其他发布覆盖，请读取最新策略"
            );
            Ok(seq)
        });
        self.working = Some("正在签名并发布访问控制策略…");
        cx.spawn(async move |view, cx| {
            let result = job
                .await
                .map_err(anyhow::Error::from)
                .and_then(|result| result);
            let _ = view.update(cx, |view, cx| {
                view.working = None;
                if view.security.identity == Some(identity) {
                    match result {
                        Ok(seq) => {
                            view.security.applied = draft;
                            view.security.seq = Some(seq);
                            view.app.update(cx, |app, cx| app.refresh(cx));
                            view.toast(format!("已签名并发布 ACL · seq #{seq}"), false, cx);
                        }
                        Err(error) => view.toast(format!("无法发布 ACL · {error:#}"), true, cx),
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn publish_revoke(&mut self, device: Device, cx: &mut Context<Self>) {
        let app = self.app.read(cx);
        let Some(status) = app.state.status.as_ref().filter(|status| {
            app.state.has_ca_key
                && !app.busy
                && status.self_id != device.id
                && self.working.is_none()
        }) else {
            return;
        };
        if self.security.identity != Some(status.self_id) {
            return;
        }
        let identity = status.self_id;
        let socket = app
            .state
            .socket
            .clone()
            .unwrap_or_else(|| app.paths.socket());
        let config = app.paths.config.clone();
        let job = app.spawn_background(async move {
            let ControlResponse::CrlStatus { seq, revoked_ids } =
                desktop::request(&socket, ControlRequest::CrlStatus).await?
            else {
                bail!("后台未返回设备吊销列表");
            };
            let mut crl = cumulative_crl(seq, &revoked_ids, device.id)?;
            hypha_crypto::sign_crl(&signing_key(&config, identity)?, &mut crl);
            desktop::request(
                &socket,
                ControlRequest::ApplyCrl {
                    crl_b64: crl.encode_b64()?,
                },
            )
            .await?;
            Ok((
                crl.seq,
                crl.revoked_ids
                    .into_iter()
                    .map(|id| format!("{id:08x}"))
                    .collect(),
                device.name,
            ))
        });
        self.working = Some("正在签名并发布设备吊销列表…");
        cx.spawn(async move |view, cx| {
            let result = job
                .await
                .map_err(anyhow::Error::from)
                .and_then(|result| result);
            let _ = view.update(cx, |view, cx| {
                view.working = None;
                if view.security.identity == Some(identity) {
                    match result {
                        Ok((seq, ids, name)) => {
                            view.crl = Some((seq, ids));
                            view.app.update(cx, |app, cx| app.refresh(cx));
                            view.toast(format!("已永久吊销 {name} · CRL seq #{seq}"), false, cx);
                        }
                        Err(error) => view.toast(format!("无法吊销设备 · {error:#}"), true, cx),
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn security(
        &mut self,
        state: &State,
        p: Palette,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let status = state.status.as_ref().unwrap();
        let base = div()
            .flex()
            .flex_col()
            .gap(px(14.))
            .child(heading("安全策略"));
        if self.security.identity != Some(status.self_id) || !self.security.loaded {
            return base.child(
                card(p)
                    .child(muted("读取当前生效策略后即可编辑或签发。", p))
                    .child(button(
                        "acl-load",
                        "读取策略",
                        p,
                        false,
                        self.working.is_none(),
                        cx.listener(|view, _, _, cx| view.load_acl(cx)),
                    )),
            );
        }
        if self.security.source && self.security.source_pending {
            if let Ok(text) = toml::to_string_pretty(&self.security.draft) {
                self.security
                    .toml
                    .update(cx, |field, cx| field.set_value(text, window, cx));
            }
            self.security.source_pending = false;
        }
        let parsed = if self.security.source {
            toml::from_str::<AclPolicyFile>(&self.security.toml.read(cx).value())
                .map_err(|error| error.to_string())
        } else {
            Ok(self.security.draft.clone())
        };
        if let Ok(draft) = &parsed {
            self.security.draft = draft.clone();
        }
        let valid = parsed.is_ok();
        let draft = self.security.draft.clone();
        let nodes = devices(state);
        let tabs = div().flex().gap_2().children(
            [(false, "访问控制（ACL）"), (true, "临时禁用与吊销（CRL）")]
                .into_iter()
                .map(|(crl, label)| {
                    action(
                        ("security-tab", crl as usize),
                        label,
                        p,
                        selection(self.security.tab_crl == crl),
                        true,
                        cx.listener(move |view, _, _, cx| {
                            view.security.tab_crl = crl;
                            if crl {
                                view.load_crl(cx);
                            }
                            cx.notify();
                        }),
                    )
                }),
        );
        let base = base
            .child(muted(
                format!(
                    "{} · {} 条已生效规则",
                    self.security
                        .seq
                        .map_or("尚未发布 ACL".into(), |seq| format!("ACL seq #{seq}")),
                    self.security.applied.rules.len()
                ),
                p,
            ))
            .child(tabs);
        if self.security.tab_crl {
            return base.child(self.crl_panel(status.self_id, &nodes, valid, p, cx));
        }
        let locked = core_lockout(state, &draft);
        let dirty = draft != self.security.applied || self.security.seq.is_none();
        let editable = valid && self.working.is_none() && !self.app.read(cx).busy;
        let sim = simulate(
            &nodes,
            status.self_id,
            &draft,
            self.security.sim_from.read(cx).value().trim(),
            self.security.sim_to.read(cx).value().trim(),
            self.security.proto,
        );
        let selected_rule = sim.as_ref().ok().and_then(|(_, index)| *index);
        let source = self.security.source;
        let mode = setting_row(
            "生效模式",
            segment(p).children(
                [(AclMode::Audit, "观察模式"), (AclMode::Enforce, "强制生效")]
                    .into_iter()
                    .enumerate()
                    .map(|(index, (mode, label))| {
                        segment_item(
                            ("acl-mode", index),
                            label,
                            p,
                            draft.mode == mode,
                            editable,
                            cx.listener(move |view, _, _, cx| {
                                view.security.draft.mode = mode;
                                view.security.source_pending = true;
                                cx.notify();
                            }),
                        )
                    }),
            ),
        );
        let mode = div().child(mode).children(
            (draft.mode == AclMode::Audit)
                .then(|| muted("观察模式只记录按规则应被拒绝的流量，实际仍放行。", p).pb_2()),
        );
        let defaults = setting_row(
            "默认动作",
            segment(p).children(
                [
                    (AclAction::Deny, "默认拒绝"),
                    (AclAction::Allow, "默认允许"),
                ]
                .into_iter()
                .enumerate()
                .map(|(index, (action_value, label))| {
                    segment_item(
                        ("acl-default", index),
                        label,
                        p,
                        draft.default_action == action_value,
                        editable,
                        cx.listener(move |view, _, _, cx| {
                            view.security.draft.default_action = action_value;
                            view.security.source_pending = true;
                            cx.notify();
                        }),
                    )
                }),
            ),
        )
        .border_t_1()
        .border_color(p.border);
        let edit_mode = setting_row(
            "编辑方式",
            segment(p).children(
                [(false, "可视化编辑"), (true, "TOML 源码")]
                    .into_iter()
                    .map(|(source, label)| {
                        segment_item(
                            ("acl-view", source as usize),
                            label,
                            p,
                            self.security.source == source,
                            valid || source,
                            cx.listener(move |view, _, window, cx| {
                                if source != view.security.source {
                                    view.security.set_source(source);
                                    view.clear_rule_inputs(window, cx);
                                }
                                cx.notify();
                            }),
                        )
                    }),
            ),
        )
        .border_t_1()
        .border_color(p.border);
        let editor = if source {
            card(p)
                .child(title("TOML 源码"))
                .child(Textarea::new(&self.security.toml).h(px(240.)))
                .children(
                    parsed
                        .err()
                        .map(|error| callout(error, p.danger, p.danger_soft)),
                )
        } else {
            self.visual_acl(&draft, &nodes, selected_rule, p, cx)
        };
        let rehearsal = card(p)
            .child(title("规则演练"))
            .child(
                div()
                    .flex()
                    .gap_2()
                    .flex_wrap()
                    .child(
                        div()
                            .min_w(px(130.))
                            .flex_1()
                            .child(Input::new(&self.security.sim_from)),
                    )
                    .child(
                        div()
                            .min_w(px(160.))
                            .flex_1()
                            .child(Input::new(&self.security.sim_to)),
                    )
                    .children(
                        [
                            (IPPROTO_TCP, "TCP"),
                            (IPPROTO_UDP, "UDP"),
                            (IPPROTO_ICMP, "ICMP"),
                        ]
                        .into_iter()
                        .map(|(proto, label)| {
                            action(
                                ("sim-proto", proto as usize),
                                label,
                                p,
                                selection(proto == self.security.proto),
                                true,
                                cx.listener(move |view, _, _, cx| {
                                    view.security.proto = proto;
                                    cx.notify();
                                }),
                            )
                        }),
                    ),
            )
            .child(match sim {
                Ok((decision, rule)) if valid => {
                    let allow = decision == AclAction::Allow;
                    callout(
                        format!(
                            "{} · {}",
                            if allow { "✓ 允许" } else { "✕ 拒绝" },
                            rule.map_or("命中默认策略".into(), |i| format!(
                                "命中规则 #{}",
                                i + 1
                            ))
                        ),
                        if allow { p.success_text } else { p.danger },
                        if allow { p.success_soft } else { p.danger_soft },
                    )
                }
                Ok(_) => muted("请修复 TOML 后继续演练。", p),
                Err(error) => muted(error.to_string(), p),
            });
        let next = self.security.seq.unwrap_or(0).checked_add(1);
        base.child(card(p).gap_0().child(mode).child(defaults).child(edit_mode))
            .child(editor)
            .child(rehearsal)
            .children((!locked.is_empty()).then(|| {
                callout(
                    format!(
                        "强制生效将阻断本机访问核心设备：{}。请调整规则或改为观察模式。",
                        locked.join("、")
                    ),
                    p.danger,
                    p.danger_soft,
                )
            }))
            .child(
                card(p)
                    .child(muted(
                        if dirty {
                            "有未发布的策略草稿"
                        } else {
                            "策略与当前生效版本一致"
                        },
                        p,
                    ))
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .flex_wrap()
                            .child(action(
                                "acl-reset",
                                "还原已生效策略",
                                p,
                                ButtonStyle::Ghost,
                                self.working.is_none(),
                                cx.listener(|view, _, _, cx| {
                                    view.security.source = false;
                                    view.security.loaded = false;
                                    view.security.edit_rule = None;
                                    view.load_acl(cx);
                                    cx.notify();
                                }),
                            ))
                            .child(button(
                                "acl-import",
                                "导入已签名 ACL",
                                p,
                                false,
                                self.working.is_none(),
                                cx.listener(|view, _, _, cx| view.import_policy(false, cx)),
                            ))
                            .child(button(
                                "acl-publish",
                                next.map_or("签名并全网发布".into(), |seq| {
                                    format!("签名并全网发布 (seq #{seq})")
                                }),
                                p,
                                true,
                                dirty && editable && locked.is_empty() && next.is_some(),
                                cx.listener(move |view, _, _, cx| {
                                    view.publish_acl(draft.clone(), cx)
                                }),
                            )),
                    ),
            )
    }

    fn visual_acl(
        &self,
        draft: &AclPolicyFile,
        nodes: &[Device],
        matched: Option<usize>,
        p: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let editable = self.working.is_none();
        let group_name = self.security.group.read(cx).value().trim().to_lowercase();
        let group_error = if group_name.is_empty() {
            None
        } else if desktop::validate_name(&group_name).is_err() {
            Some("分组名可用 1–63 个英文字母、数字或连字符，首尾不能是连字符。")
        } else if draft.groups.contains_key(&group_name) {
            Some("该分组已存在。")
        } else {
            None
        };
        let groups = card(p)
            .child(title("设备分组"))
            .child(
                div()
                    .flex()
                    .gap_2()
                    .flex_wrap()
                    .children(
                        draft
                            .groups
                            .iter()
                            .enumerate()
                            .map(|(i, (group, members))| {
                                let key = group.clone();
                                let member_buttons = nodes
                                    .iter()
                                    .enumerate()
                                    .map(|(j, node)| {
                                        let name = node.name.clone();
                                        let key = key.clone();
                                        let included = members
                                            .iter()
                                            .any(|member| member.eq_ignore_ascii_case(&name));
                                        action(
                                            ("group-member", i * nodes.len() + j),
                                            format!("{} {name}", if included { "✓" } else { "+" }),
                                            p,
                                            selection(included),
                                            editable,
                                            cx.listener(move |view, _, _, cx| {
                                                if let Some(members) =
                                                    view.security.draft.groups.get_mut(&key)
                                                {
                                                    if included {
                                                        members.retain(|member| {
                                                            !member.eq_ignore_ascii_case(&name)
                                                        });
                                                    } else {
                                                        members.push(name.clone());
                                                    }
                                                }
                                                cx.notify();
                                            }),
                                        )
                                    })
                                    .collect::<Vec<_>>();
                                div()
                                    .w(px(280.))
                                    .flex_grow(1.)
                                    .rounded(px(9.))
                                    .border_1()
                                    .border_color(p.border)
                                    .bg(p.subtle)
                                    .p_2()
                                    .child(
                                        div()
                                            .flex()
                                            .justify_between()
                                            .items_center()
                                            .child(
                                                mono(format!("group:{group}"))
                                                    .text_color(p.accent_text),
                                            )
                                            .child(action(
                                                ("group-remove", i),
                                                "×",
                                                p,
                                                ButtonStyle::Ghost,
                                                editable,
                                                cx.listener(move |view, _, _, cx| {
                                                    view.security.draft.groups.remove(&key);
                                                    cx.notify();
                                                }),
                                            )),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_wrap()
                                            .gap_1()
                                            .children(member_buttons)
                                            .children(
                                                members
                                                    .iter()
                                                    .filter(|member| {
                                                        !nodes.iter().any(|node| {
                                                            node.name.eq_ignore_ascii_case(member)
                                                        })
                                                    })
                                                    .enumerate()
                                                    .map(|(index, member)| {
                                                        let key = group.clone();
                                                        let member = member.clone();
                                                        action(
                                                            gpui::SharedString::from(format!(
                                                                "group-unknown-{i}-{index}"
                                                            )),
                                                            format!("{member} ×"),
                                                            p,
                                                            ButtonStyle::Active,
                                                            editable,
                                                            cx.listener(move |view, _, _, cx| {
                                                                if let Some(members) = view
                                                                    .security
                                                                    .draft
                                                                    .groups
                                                                    .get_mut(&key)
                                                                {
                                                                    members.retain(|value| {
                                                                        value != &member
                                                                    });
                                                                }
                                                                cx.notify();
                                                            }),
                                                        )
                                                    }),
                                            ),
                                    )
                            }),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .flex_wrap()
                    .child(
                        div()
                            .debug_selector(|| "group-name".into())
                            .min_w(px(160.))
                            .max_w(px(225.))
                            .flex_1()
                            .child(Input::new(&self.security.group).disabled(!editable)),
                    )
                    .child(button(
                        "group-add",
                        "＋ 新建分组",
                        p,
                        false,
                        editable && !group_name.is_empty() && group_error.is_none(),
                        cx.listener(move |view, _, window, cx| {
                            view.security
                                .draft
                                .groups
                                .entry(group_name.clone())
                                .or_default();
                            view.security
                                .group
                                .update(cx, |field, cx| field.set_value("", window, cx));
                            cx.notify();
                        }),
                    )),
            )
            .children(group_error.map(|error| muted(error, p).text_color(p.danger)));
        let token = |text: &String| {
            badge(
                text.clone(),
                if text.starts_with("group:") {
                    p.accent
                } else if text.starts_with("exit:") {
                    p.purple
                } else {
                    p.muted
                },
                p,
            )
        };
        let rules = card(p)
            .child(title("访问规则"))
            .child(muted("从上到下匹配，首条命中规则生效。", p))
            .children(draft.rules.iter().enumerate().map(|(i, rule)| {
                let allow = rule.action == AclAction::Allow;
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .p_1()
                    .rounded(px(8.))
                    .border_1()
                    .border_color(if matched == Some(i) {
                        if allow {
                            p.success
                        } else {
                            p.danger
                        }
                    } else {
                        p.border
                    })
                    .bg(if matched == Some(i) {
                        if allow {
                            p.success_soft
                        } else {
                            p.danger_soft
                        }
                    } else {
                        p.subtle
                    })
                    .child(mono(format!("#{}", i + 1)).w(px(25.)).flex_shrink_0())
                    .child(action(
                        ("rule-action", i),
                        if allow { "✓ 允许" } else { "✕ 拒绝" },
                        p,
                        if allow {
                            ButtonStyle::Active
                        } else {
                            ButtonStyle::Danger
                        },
                        editable,
                        cx.listener(move |view, _, _, cx| {
                            if let Some(rule) = view.security.draft.rules.get_mut(i) {
                                rule.action = if allow {
                                    AclAction::Deny
                                } else {
                                    AclAction::Allow
                                };
                            }
                            cx.notify();
                        }),
                    ))
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .flex()
                            .flex_wrap()
                            .gap_1()
                            .children(rule.src.iter().map(token)),
                    )
                    .child(muted("→", p))
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .flex()
                            .flex_wrap()
                            .gap_1()
                            .children(rule.dst.iter().map(token)),
                    )
                    .child(
                        action(
                            ("rule-edit", i),
                            "编辑",
                            p,
                            ButtonStyle::Ghost,
                            editable,
                            cx.listener(move |view, _, window, cx| {
                                let Some(rule) = view.security.draft.rules.get(i) else {
                                    return;
                                };
                                let src = rule.src.join("; ");
                                let dst = rule.dst.join("; ");
                                view.security.rule_action = rule.action;
                                view.security.edit_rule = Some(i);
                                view.security
                                    .rule_src
                                    .update(cx, |field, cx| field.set_value(src, window, cx));
                                view.security
                                    .rule_dst
                                    .update(cx, |field, cx| field.set_value(dst, window, cx));
                                cx.notify();
                            }),
                        )
                        .px(px(4.)),
                    )
                    .children(
                        [(false, "↑"), (true, "↓")]
                            .into_iter()
                            .map(|(down, label)| {
                                let other = if down {
                                    i.checked_add(1).filter(|next| *next < draft.rules.len())
                                } else {
                                    i.checked_sub(1)
                                };
                                action(
                                    (if down { "rule-down" } else { "rule-up" }, i),
                                    label,
                                    p,
                                    ButtonStyle::Ghost,
                                    editable && other.is_some(),
                                    cx.listener(move |view, _, _, cx| {
                                        if let Some(other) = other {
                                            view.security.draft.rules.swap(i, other);
                                            view.security.edit_rule = None;
                                        }
                                        cx.notify();
                                    }),
                                )
                                .px(px(4.))
                            }),
                    )
                    .child(
                        action(
                            ("rule-delete", i),
                            "×",
                            p,
                            ButtonStyle::Ghost,
                            editable,
                            cx.listener(move |view, _, _, cx| {
                                view.security.draft.rules.remove(i);
                                view.security.edit_rule = None;
                                cx.notify();
                            }),
                        )
                        .px(px(4.)),
                    )
            }));
        let selectors = |field: &Entity<InputState>| {
            field
                .read(cx)
                .value()
                .split(';')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let new = AclRule {
            action: self.security.rule_action,
            src: selectors(&self.security.rule_src),
            dst: selectors(&self.security.rule_dst),
        };
        let (color, label) = if new.action == AclAction::Allow {
            (ButtonStyle::Active, "✓ 允许")
        } else {
            (ButtonStyle::Danger, "✕ 拒绝")
        };
        let rules = rules
            .child(
                div()
                    .flex()
                    .gap_2()
                    .items_center()
                    .flex_wrap()
                    .child(action(
                        "new-rule-action",
                        label,
                        p,
                        color,
                        editable,
                        cx.listener(|view, _, _, cx| {
                            view.security.rule_action =
                                if view.security.rule_action == AclAction::Allow {
                                    AclAction::Deny
                                } else {
                                    AclAction::Allow
                                };
                            cx.notify();
                        }),
                    ))
                    .child(
                        div()
                            .min_w(px(140.))
                            .flex_1()
                            .child(Input::new(&self.security.rule_src)),
                    )
                    .child(
                        div()
                            .min_w(px(140.))
                            .flex_1()
                            .child(Input::new(&self.security.rule_dst)),
                    )
                    .child(button(
                        "save-rule",
                        if self.security.edit_rule.is_some() {
                            "保存规则"
                        } else {
                            "＋ 新增规则"
                        },
                        p,
                        false,
                        editable && !new.src.is_empty() && !new.dst.is_empty(),
                        cx.listener(move |view, _, window, cx| {
                            if !view.security.save_rule(new.clone()) {
                                view.toast("规则已变更，请重新选择要编辑的规则", true, cx);
                            }
                            view.clear_rule_inputs(window, cx);
                            cx.notify();
                        }),
                    )),
            )
            .child(muted("多个选择器用分号分隔，端口列表用逗号分隔。", p));
        div()
            .flex()
            .flex_col()
            .gap(px(14.))
            .child(groups)
            .child(rules)
    }

    fn crl_panel(
        &self,
        local_id: NodeId,
        nodes: &[Device],
        valid: bool,
        p: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let editable = valid && self.working.is_none();
        let (seq, revoked) = self.crl.clone().unwrap_or_default();
        let mut active = card(p).child(title("网络设备"));
        for device in nodes.iter().filter(|device| device.id != local_id) {
            let id = format!("{:08x}", device.id);
            if revoked.contains(&id) {
                continue;
            }
            let rule = temporary_rule(&device.name);
            let blocked = self.security.draft.rules.contains(&rule);
            let applied = self.security.applied.rules.contains(&rule);
            let applied_in_enforce = applied && self.security.applied.mode == AclMode::Enforce;
            let device = device.clone();
            let revoke = device.clone();
            active = active.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .flex_wrap()
                    .py(px(8.))
                    .border_t_1()
                    .border_color(p.border)
                    .child(
                        div()
                            .flex_1()
                            .child(title(device.name.clone()))
                            .child(mono(format!("{} · {id}", device.ip))),
                    )
                    .children((blocked || applied).then(|| {
                        badge(
                            if blocked != applied
                                || blocked && self.security.draft.mode != self.security.applied.mode
                            {
                                "待发布"
                            } else if applied_in_enforce {
                                "已临时禁用"
                            } else {
                                "观察中"
                            },
                            p.warning,
                            p,
                        )
                    }))
                    .child(action(
                        ("device-block", device.id as usize),
                        if blocked {
                            "恢复访问"
                        } else {
                            "临时禁用"
                        },
                        p,
                        selection(blocked),
                        editable,
                        cx.listener(move |view, _, window, cx| {
                            view.security.toggle_temporary_rule(&rule);
                            view.clear_rule_inputs(window, cx);
                            view.toast(
                                "已更新草稿，请在访问控制页发布。观察模式仅记录命中。",
                                false,
                                cx,
                            );
                            cx.notify();
                        }),
                    ))
                    .child(action(
                        ("device-revoke", revoke.id as usize),
                        "永久吊销",
                        p,
                        ButtonStyle::Danger,
                        self.working.is_none() && self.crl.is_some(),
                        cx.listener(move |view, _, _, cx| {
                            view.security.revoke = Some(revoke.clone());
                            cx.notify();
                        }),
                    )),
            );
        }
        let blacklist = card(p)
            .child(
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .child(title("永久吊销黑名单（CRL）"))
                    .child(badge(
                        format!("seq #{seq} · {} 台", revoked.len()),
                        p.danger,
                        p,
                    )),
            )
            .children(self.crl.is_none().then(|| {
                button(
                    "refresh-crl",
                    "读取吊销列表",
                    p,
                    false,
                    self.working.is_none(),
                    cx.listener(|view, _, _, cx| view.load_crl(cx)),
                )
            }))
            .children((!revoked.is_empty()).then(|| {
                div()
                    .flex()
                    .flex_col()
                    .gap_0()
                    .children(revoked.into_iter().enumerate().map(|(i, id)| {
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .border_t_1()
                            .border_color(p.border)
                            .py(px(8.))
                            .child(copy_chip(
                                ("revoked-id", i),
                                id,
                                self.app.clone(),
                                p,
                                false,
                                cx,
                            ))
                            .child(badge("已永久吊销", p.danger, p))
                    }))
            }))
            .child(div().child(button(
                "import-crl",
                "导入签名 CRL",
                p,
                false,
                self.working.is_none(),
                cx.listener(|view, _, _, cx| view.import_policy(true, cx)),
            )));
        div()
            .flex()
            .flex_col()
            .gap(px(14.))
            .child(callout(
                "临时禁用可通过访问控制策略恢复，强制生效后才会拦截。永久吊销由 CA 签名，原设备身份无法恢复。",
                p.accent_text,
                p.selected,
            ))
            .child(active)
            .child(blacklist)
    }

    pub(super) fn revoke_confirmation(&self, p: Palette, cx: &mut Context<Self>) -> Option<Div> {
        let device = self.security.revoke.clone()?;
        let app = self.app.read(cx);
        if !app.state.has_ca_key
            || app.state.status.as_ref().map(|status| status.self_id) != self.security.identity
        {
            return None;
        }
        Some(div().absolute().inset_0().occlude().bg(gpui::black().opacity(0.36)).flex().items_center().justify_center().child(card(p).w(px(430.))
            .child(heading("永久吊销设备"))
            .child(callout("此操作不可逆。若找回设备，需要重新签发邀请码，生成新密钥与新的节点 ID。", p.danger, p.danger_soft))
            .child(title(device.name.clone())).child(mono(format!("虚拟 IP {} · 节点 ID {:08x}", device.ip, device.id)))
            .child(div().flex().justify_end().gap_2()
                .child(action("cancel-revoke", "取消", p, ButtonStyle::Ghost, true, cx.listener(|view, _, _, cx| { view.security.revoke = None; cx.notify(); })))
                .child(action("confirm-revoke", "确认永久吊销", p, ButtonStyle::Danger, self.working.is_none(), cx.listener(move |view, _, _, cx| { view.security.revoke = None; view.publish_revoke(device.clone(), cx); cx.notify(); }))))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crl_keeps_all_history_and_deduplicates_ids() {
        let crl = cumulative_crl(9, &["0000000a".into(), "00000001".into()], 3).unwrap();
        assert_eq!(crl.seq, 10);
        assert_eq!(crl.revoked_ids, [1, 3, 10]);
        assert_eq!(
            cumulative_crl(10, &["00000003".into()], 3)
                .unwrap()
                .revoked_ids,
            [3]
        );
        assert!(cumulative_crl(u64::MAX, &[], 1).is_err());
    }

    #[test]
    fn simulation_obeys_first_match_and_exit_selectors() {
        let nodes = [
            Device {
                id: 1,
                name: "admin".into(),
                ip: Ipv4Addr::new(100, 64, 0, 1),
            },
            Device {
                id: 2,
                name: "relay".into(),
                ip: Ipv4Addr::new(100, 64, 0, 2),
            },
        ];
        let mut draft = policy_file(None, None);
        draft.rules.push(AclRule {
            action: AclAction::Allow,
            src: vec!["admin".into()],
            dst: vec!["exit:relay".into()],
        });
        assert_eq!(
            simulate(&nodes, 1, &draft, "", "exit:relay", IPPROTO_TCP).unwrap(),
            (AclAction::Allow, Some(0))
        );
        draft.rules.insert(0, temporary_rule("admin"));
        assert_eq!(
            simulate(&nodes, 1, &draft, "", "exit:relay", IPPROTO_TCP).unwrap(),
            (AclAction::Deny, Some(0))
        );
    }

    #[test]
    fn enforce_blocks_lockout_of_relays_but_audit_allows_a_dry_run() {
        let response: hypha_protocol::ControlResponse = serde_json::from_value(serde_json::json!({"Status": {
            "network_name": "test", "self_id": 1, "self_name": "admin", "self_ip": "100.64.0.1",
            "listen_addr": "127.0.0.1:51820", "external_addr": null, "is_relay": false, "dns_domain": "hypha",
            "peers": [{"node_id": 2, "name": "relay", "virtual_ip": "100.64.0.2", "is_relay": true,
                "direct_addr": "127.0.0.1:51821", "next_hop": null, "path": [], "rtt_ms": 1, "session_established": true, "last_seen_secs_ago": 0}]
        }})).unwrap();
        let state = State {
            status: Some(crate::desktop::Status::try_from(response).unwrap()),
            ..State::default()
        };
        let mut draft = policy_file(None, None);
        assert!(core_lockout(&state, &draft).is_empty());
        draft.mode = AclMode::Enforce;
        assert_eq!(core_lockout(&state, &draft), ["relay"]);
        draft.rules.push(AclRule {
            action: AclAction::Allow,
            src: vec!["admin".into()],
            dst: vec!["relay:8081".into()],
        });
        assert!(core_lockout(&state, &draft).is_empty());
    }

    #[test]
    fn enforce_checks_only_active_or_requested_exit_nodes() {
        let response: ControlResponse = serde_json::from_value(serde_json::json!({"Status": {
            "network_name": "test", "self_id": 1, "self_name": "admin", "self_ip": "100.64.0.1",
            "listen_addr": "127.0.0.1:51820", "external_addr": null, "is_relay": false, "dns_domain": "hypha", "exit_nodes": ["gateway"],
            "peers": [{"node_id": 2, "name": "gateway", "virtual_ip": "100.64.0.2", "is_relay": false, "is_exit_node": true,
                "direct_addr": null, "next_hop": null, "path": [], "rtt_ms": null, "session_established": false, "last_seen_secs_ago": 0}]
        }})).unwrap();
        let mut state = State {
            status: Some(desktop::Status::try_from(response).unwrap()),
            ..State::default()
        };
        let mut draft = policy_file(None, None);
        draft.mode = AclMode::Enforce;
        assert!(core_lockout(&state, &draft).is_empty());
        state.status.as_mut().unwrap().requested_exit_node = Some("100.64.0.2".into());
        assert_eq!(core_lockout(&state, &draft), ["gateway"]);
        let status = state.status.as_mut().unwrap();
        status.requested_exit_node = None;
        status.active_exit_node = Some("GATEWAY".into());
        assert_eq!(core_lockout(&state, &draft), ["gateway"]);
    }

    #[gpui::test]
    fn rule_edit_selection_is_invalidated_by_source_and_temporary_blocks(
        cx: &mut gpui::TestAppContext,
    ) {
        let directory = tempfile::tempdir().unwrap();
        let paths = desktop::Paths {
            config: directory.path().join("node.toml"),
            explicit_socket: None,
        };
        cx.update(gpui_component::init);
        let app = cx.new(|_| crate::app_state::AppState::for_tests(paths));
        let (_, visual) = cx.add_window_view(move |window, cx| {
            let view = cx.new(|cx| {
                let mut view = MainWindow::new(app, window, cx);
                let editor = &mut view.security;
                let first = temporary_rule("first");
                let second = temporary_rule("second");
                let block = temporary_rule("blocked");
                editor.draft.rules = vec![first.clone(), second.clone()];
                editor.edit_rule = Some(1);
                editor.set_source(true);
                assert_eq!(editor.edit_rule, None);
                editor.draft.rules.pop();
                editor.set_source(false);
                assert_eq!(editor.edit_rule, None);
                editor.edit_rule = Some(1);
                assert!(!editor.save_rule(second));
                assert_eq!(editor.draft.rules, [first.clone()]);
                editor.edit_rule = Some(0);
                editor.toggle_temporary_rule(&block);
                assert_eq!(editor.edit_rule, None);
                assert_eq!(editor.draft.rules, [block.clone(), first.clone()]);
                editor.edit_rule = Some(1);
                editor.toggle_temporary_rule(&block);
                assert_eq!(editor.edit_rule, None);
                assert_eq!(editor.draft.rules, [first]);
                view
            });
            gpui_component::Root::new(view, window, cx)
        });
        visual.run_until_parked();
    }

    #[gpui::test]
    fn acl_toml_edits_update_visual_rules_and_invalid_source_blocks_switching(
        cx: &mut gpui::TestAppContext,
    ) {
        use gpui::AppContext as _;
        let directory = tempfile::tempdir().unwrap();
        let paths = desktop::Paths {
            config: directory.path().join("node.toml"),
            explicit_socket: None,
        };
        cx.update(gpui_component::init);
        let response: ControlResponse = serde_json::from_value(serde_json::json!({"Status": {
            "network_name": "test", "self_id": 1, "self_name": "admin", "self_ip": "100.64.0.1",
            "listen_addr": "127.0.0.1:51820", "external_addr": null, "is_relay": false, "dns_domain": "hypha", "peers": []
        }})).unwrap();
        let app = cx.new(|_| {
            let mut app = crate::app_state::AppState::for_tests(paths);
            app.state.status = Some(desktop::Status::try_from(response).unwrap());
            app.state.has_ca_key = true;
            app.page = super::super::Page::Security;
            app
        });
        let view_slot = std::rc::Rc::new(std::cell::RefCell::new(None));
        let (_, visual) = cx.add_window_view({
            let view_slot = view_slot.clone();
            move |window, cx| {
                let view = cx.new(|cx| {
                    let mut view = MainWindow::new(app, window, cx);
                    view.security.identity = Some(1);
                    view.security.loaded = true;
                    view.security.source = true;
                    view.security.source_pending = true;
                    view
                });
                *view_slot.borrow_mut() = Some(view.clone());
                gpui_component::Root::new(view, window, cx)
            }
        });
        let view = view_slot.borrow_mut().take().unwrap();
        let read_draft = |visual: &mut gpui::VisualTestContext| {
            visual.update(|_, cx| view.read(cx).security.draft.clone())
        };
        let update_source = |visual: &mut gpui::VisualTestContext, text: &str| {
            visual.update(|window, cx| {
                let field = view.read(cx).security.toml.clone();
                field.update(cx, |field, cx| field.set_value(text, window, cx));
            });
            visual.run_until_parked();
        };
        assert_eq!(read_draft(visual).mode, AclMode::Audit);
        update_source(
            visual,
            "mode = 'enforce'\ndefault_action = 'deny'\n[[rules]]\nsrc = ['admin']\ndst = ['*:*']",
        );
        assert_eq!(read_draft(visual).mode, AclMode::Enforce);
        assert_eq!(read_draft(visual).rules.len(), 1);
        update_source(visual, "mode = [");
        let bounds = visual.debug_bounds("acl-view-0").unwrap();
        visual.simulate_click(bounds.center(), gpui::Modifiers::default());
        assert!(visual.update(|_, cx| view.read(cx).security.source));
        assert_eq!(read_draft(visual).rules.len(), 1);
        update_source(visual, "mode = 'audit'\ndefault_action = 'allow'");
        let bounds = visual.debug_bounds("acl-view-0").unwrap();
        visual.simulate_click(bounds.center(), gpui::Modifiers::default());
        assert!(!visual.update(|_, cx| view.read(cx).security.source));
        assert!(read_draft(visual).rules.is_empty());

        let name = visual.debug_bounds("group-name").unwrap();
        assert!(
            name.size.width >= px(130.),
            "group input width: {:?}",
            name.size.width
        );
        visual.simulate_click(name.center(), gpui::Modifiers::default());
        visual.simulate_input("guest");
        visual.run_until_parked();
        let add = visual.debug_bounds("group-add").unwrap();
        visual.simulate_click(add.center(), gpui::Modifiers::default());
        assert!(read_draft(visual).groups.contains_key("guest"));
    }
}
