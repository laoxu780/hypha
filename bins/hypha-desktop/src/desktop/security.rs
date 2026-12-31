use std::net::Ipv4Addr;
use std::path::Path;

use anyhow::{anyhow, bail, ensure, Result};
use hypha_config::{now_unix_secs, NodeConfig};
use hypha_protocol::{
    evaluate_policy_offline, AclAction, AclMode, AclPolicy, AclPolicyFile, AclRule, ControlRequest,
    ControlResponse, NodeId, RevocationList, SignedAclPolicy, IPPROTO_ICMP, IPPROTO_TCP,
};

use super::State;

pub fn verified_ca_secret(config: &NodeConfig) -> Result<Option<[u8; 32]>> {
    let Some(key) = config.ca_secret()? else {
        return Ok(None);
    };
    anyhow::ensure!(
        hypha_crypto::ed25519_public_key(&key) == config.ca_pub()?,
        "本地 CA 私钥与当前网络公钥不匹配"
    );
    Ok(Some(key))
}

#[derive(Clone)]
pub(crate) struct Device {
    pub(crate) id: NodeId,
    pub(crate) name: String,
    pub(crate) ip: Ipv4Addr,
}

pub(crate) fn policy_file(mode: Option<AclMode>, policy: Option<AclPolicy>) -> AclPolicyFile {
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

pub(crate) fn devices(state: &State) -> Vec<Device> {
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

pub(crate) fn core_lockout(state: &State, draft: &AclPolicyFile) -> Vec<String> {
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
                .any(|target| super::matches_exit_target(target, &device.name, device.ip));
            let blocked_management =
                (relay || gateway) && denied(&device.name, device.ip, 8081, None);
            let blocked_exit =
                exit && denied("", Ipv4Addr::new(1, 1, 1, 1), 443, Some(&device.name));
            (blocked_management || blocked_exit).then_some(device.name)
        })
        .collect()
}

pub(crate) fn simulate(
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

pub(crate) fn temporary_rule(name: &str) -> AclRule {
    AclRule {
        action: AclAction::Deny,
        src: vec![name.to_owned()],
        dst: vec!["*:*".into()],
    }
}

pub(crate) fn cumulative_crl(seq: u64, ids: &[String], id: NodeId) -> Result<RevocationList> {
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
    verified_ca_secret(&config)?.ok_or_else(|| anyhow!("当前配置没有可用的 CA 私钥"))
}

pub(crate) async fn publish_acl(
    socket: &Path,
    profile: Option<&str>,
    config: &Path,
    identity: NodeId,
    baseline: Option<u64>,
    mode: AclMode,
    policy: AclPolicy,
) -> Result<u64> {
    let ControlResponse::AclDetail { seq, .. } =
        super::request(socket, ControlRequest::AclDetail.for_profile(profile)).await?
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
    hypha_crypto::sign_acl_policy(&signing_key(config, identity)?, &mut signed);
    super::request(
        socket,
        ControlRequest::ApplyAcl {
            policy_b64: signed.encode_b64()?,
        }
        .for_profile(profile),
    )
    .await?;
    let ControlResponse::AclDetail {
        seq: active,
        mode: active_mode,
        policy: active_policy,
        ..
    } = super::request(socket, ControlRequest::AclDetail.for_profile(profile)).await?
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
}

pub(crate) async fn publish_revoke(
    socket: &Path,
    profile: Option<&str>,
    config: &Path,
    identity: NodeId,
    device: Device,
) -> Result<(u64, Vec<String>, String)> {
    let ControlResponse::CrlStatus { seq, revoked_ids } =
        super::request(socket, ControlRequest::CrlStatus.for_profile(profile)).await?
    else {
        bail!("后台未返回设备吊销列表");
    };
    let mut crl = cumulative_crl(seq, &revoked_ids, device.id)?;
    hypha_crypto::sign_crl(&signing_key(config, identity)?, &mut crl);
    super::request(
        socket,
        ControlRequest::ApplyCrl {
            crl_b64: crl.encode_b64()?,
        }
        .for_profile(profile),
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
}
pub(crate) fn policy_request(crl: bool, payload: &str) -> ControlRequest {
    if crl {
        ControlRequest::ApplyCrl {
            crl_b64: payload.trim().into(),
        }
    } else {
        ControlRequest::ApplyAcl {
            policy_b64: payload.trim().into(),
        }
    }
}
