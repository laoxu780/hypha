use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use bincode::Options;
use hypha_crypto::{sign_node_info, verify_node_cert, verify_node_info};
use hypha_protocol::{MsgType, NodeId, NodeInfoReport, Packet, PacketHeader};
use hypha_transport::Transport;

use crate::{config::now_unix_secs, state::SharedNode};

const REPORT_LIFETIME: u64 = 30 * 60;
const REPORT_RENEWAL: u64 = 10 * 60;

pub(crate) struct NodeInfoState {
    local: NodeInfoReport,
    peers: HashMap<NodeId, NodeInfoReport>,
}

impl NodeInfoState {
    pub(crate) fn new(node_id: NodeId) -> Self {
        let platform_hint = std::env::var("HYPHA_PLATFORM_HINT")
            .ok()
            .filter(|hint| NodeInfoReport::valid_platform_field(hint))
            .or_else(|| {
                (cfg!(target_os = "linux") && std::path::Path::new("/etc/unraid-version").exists())
                    .then(|| "unraid".into())
            });
        Self {
            local: NodeInfoReport {
                node_id,
                timestamp: 0,
                version: env!("CARGO_PKG_VERSION").into(),
                os: std::env::consts::OS.into(),
                arch: std::env::consts::ARCH.into(),
                platform_hint,
                signature: Vec::new(),
            },
            peers: HashMap::new(),
        }
    }

    pub(crate) fn retain(&mut self, keep: impl Fn(NodeId) -> bool) {
        let now = now_unix_secs();
        self.peers
            .retain(|&id, report| keep(id) && is_current(report, now));
    }

    pub(crate) fn metadata(&self, id: NodeId) -> (Option<String>, Option<String>) {
        let report = if id == self.local.node_id {
            Some(&self.local)
        } else {
            self.peers
                .get(&id)
                .filter(|report| is_current(report, now_unix_secs()))
        };
        match report {
            Some(report) => (Some(report.version.clone()), Some(platform(report))),
            None => (None, None),
        }
    }
}

fn platform(report: &NodeInfoReport) -> String {
    let os = match report.os.as_str() {
        "macos" => "macOS",
        "linux" => "Linux",
        "windows" => "Windows",
        "android" => "Android",
        other => other,
    };
    let arch = match report.arch.as_str() {
        "aarch64" => "arm64",
        "x86_64" if report.platform_hint.as_deref() == Some("routeros") => "amd64",
        other => other,
    };
    match report.platform_hint.as_deref() {
        Some("routeros") => format!("RouterOS · {arch}"),
        Some("unraid") => format!("{os} · {arch} (Unraid)"),
        Some(hint) => format!("{os} · {arch} ({hint})"),
        None => format!("{os} · {arch}"),
    }
}

fn is_current(report: &NodeInfoReport, now: u64) -> bool {
    report.timestamp <= now.saturating_add(30)
        && now.saturating_sub(report.timestamp) <= REPORT_LIFETIME
}

pub(crate) async fn publish_node_info(shared: &SharedNode, transport: &Arc<dyn Transport>) {
    let report = {
        let mut ctrl = shared.control.write().await;
        let now = now_unix_secs();
        if ctrl.router.direct_links().is_empty()
            || (!ctrl.node_info.local.signature.is_empty()
                && is_current(&ctrl.node_info.local, now)
                && now.saturating_sub(ctrl.node_info.local.timestamp) < REPORT_RENEWAL)
        {
            return;
        }
        let mut report = ctrl.node_info.local.clone();
        report.timestamp = now;
        sign_node_info(ctrl.router.local_ed25519_secret(), &mut report);
        ctrl.node_info.local = report.clone();
        report
    };
    flood(shared, transport, &report, None).await;
}

pub(crate) async fn send_cached_node_info(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    target: (NodeId, SocketAddr),
    wanted: Option<&[NodeId]>,
) {
    let (local, reports) = {
        let ctrl = shared.control.read().await;
        let now = now_unix_secs();
        let reports: Vec<_> = ctrl
            .node_info
            .peers
            .values()
            .chain(std::iter::once(&ctrl.node_info.local))
            .filter(|report| {
                report.node_id != target.0
                    && !ctrl.router.is_revoked(report.node_id)
                    && wanted.is_none_or(|ids| ids.contains(&report.node_id))
                    && is_current(report, now)
            })
            .cloned()
            .collect();
        (ctrl.router.local_id(), reports)
    };
    for report in reports {
        if let Ok(payload) = bincode::serialize(&report) {
            let packet = Packet::new(
                PacketHeader::new(MsgType::NodeInfo, local, target.0, 0),
                payload,
            );
            let _ = transport.send_to(&packet.encode(), target.1).await;
        }
    }
}

pub(crate) async fn handle_node_info(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    packet: Packet,
    from: SocketAddr,
) {
    if packet.payload.len() > NodeInfoReport::MAX_WIRE_BYTES {
        return;
    }
    let Ok(report) = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(NodeInfoReport::MAX_WIRE_BYTES as u64)
        .deserialize::<NodeInfoReport>(&packet.payload)
    else {
        return;
    };
    let sender = packet.header.src_id;
    {
        let mut ctrl = shared.control.write().await;
        let now = now_unix_secs();
        let id = report.node_id;
        if id == ctrl.router.local_id()
            || !is_current(&report, now)
            || ctrl.router.is_revoked(id)
            || ctrl.router.is_revoked(sender)
            || !ctrl
                .router
                .direct_link(sender)
                .is_some_and(|link| link.addr == from)
            || ctrl
                .node_info
                .peers
                .get(&id)
                .is_some_and(|known| known.timestamp >= report.timestamp)
        {
            return;
        }
        let Some(cert) = ctrl.router.lookup_peer_cert(id) else {
            return;
        };
        if verify_node_cert(&ctrl.ca_pub, cert, now).is_err()
            || verify_node_info(&cert.ed25519_pub, &report).is_err()
        {
            return;
        }
        ctrl.node_info.peers.insert(id, report.clone());
    }
    flood(shared, transport, &report, Some(sender)).await;
}

async fn flood(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    report: &NodeInfoReport,
    sender: Option<NodeId>,
) {
    let Ok(payload) = bincode::serialize(report) else {
        return;
    };
    let (local, targets) = {
        let ctrl = shared.control.read().await;
        let targets: Vec<_> = ctrl
            .router
            .direct_links()
            .iter()
            .filter(|&(&id, _)| {
                id != report.node_id && Some(id) != sender && !ctrl.router.is_revoked(id)
            })
            .map(|(&id, link)| (id, link.addr))
            .collect();
        (ctrl.router.local_id(), targets)
    };
    for (id, addr) in targets {
        let packet = Packet::new(
            PacketHeader::new(MsgType::NodeInfo, local, id, 0),
            payload.clone(),
        );
        let _ = transport.send_to(&packet.encode(), addr).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::NodeConfig,
        engine::{HyphaNode, NodeOptions},
    };
    use hypha_crypto::{ed25519_public_key, sign_crl, sign_nat_report, sign_node_cert};
    use hypha_protocol::{NatReport, NatType, RevocationList};
    use hypha_transport::{NatBehavior, SimNetwork};
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn accepts_and_floods_only_valid_fresh_unrevoked_reports() {
        let network = SimNetwork::new();
        let local = "203.0.113.1:51820".parse().unwrap();
        let config = NodeConfig::init_network(
            "mesh".into(),
            "relay".into(),
            "10.66.0.0/24".into(),
            local,
            vec![],
            false,
            None,
        )
        .unwrap();
        let ca = config.ca_secret().unwrap().unwrap();
        let sender = "203.0.113.2:51820".parse().unwrap();
        let receiver = "203.0.113.3:51820".parse().unwrap();
        let transport: Arc<dyn Transport> = network.add_node(local, NatBehavior::Public);
        let incoming = network.add_node(sender, NatBehavior::Public);
        let outgoing = network.add_node(receiver, NatBehavior::Public);
        let seed_cert = config.cert().unwrap();
        let node = HyphaNode::new(
            config,
            transport.clone(),
            None,
            NodeOptions::fast_for_tests(),
        )
        .unwrap();
        let shared = &node.shared;
        let now = now_unix_secs();
        let sender_key = [77; 32];
        {
            let mut ctrl = shared.control.write().await;
            for (id, name, addr, key) in [
                (2, "sender", sender, sender_key),
                (3, "receiver", receiver, [88; 32]),
            ] {
                let mut cert = seed_cert.clone();
                cert.node_id = id;
                cert.name = name.into();
                cert.virtual_ip = Ipv4Addr::new(10, 66, 0, id as u8);
                cert.ed25519_pub = ed25519_public_key(&key);
                sign_node_cert(&ca, &mut cert);
                assert!(ctrl.router.upsert_peer_cert(cert, vec![addr], now));
                ctrl.router.record_direct_link(id, addr, 10, false);
            }
        }
        let mut report = NodeInfoState::new(2).local;
        report.timestamp = now;
        report.version = "0.2.3".into();
        sign_node_info(&sender_key, &mut report);
        let packet = |report: &NodeInfoReport| {
            Packet::new(
                PacketHeader::new(MsgType::NodeInfo, 2, seed_cert.node_id, 0),
                bincode::serialize(report).unwrap(),
            )
        };
        handle_node_info(shared, &transport, packet(&report), receiver).await;
        assert_eq!(
            shared.control.read().await.node_info.metadata(2),
            (None, None)
        );
        handle_node_info(shared, &transport, packet(&report), sender).await;
        let mut buf = [0; 512];
        let (len, from) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            outgoing.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(from, local);
        let flooded = Packet::decode(&buf[..len]).unwrap();
        assert_eq!(flooded.header.msg_type, MsgType::NodeInfo);
        assert_eq!(
            bincode::deserialize::<NodeInfoReport>(&flooded.payload).unwrap(),
            report
        );
        assert_eq!(
            shared.control.read().await.node_info.metadata(3),
            (None, None)
        );
        let mut nat = NatReport {
            node_id: 2,
            timestamp: now,
            nat_type: NatType::Translated,
            signature: Vec::new(),
        };
        sign_nat_report(&sender_key, &mut nat);
        crate::nat_status::handle_nat_report(
            shared,
            &transport,
            Packet::new(
                PacketHeader::new(MsgType::NatReport, 2, seed_cert.node_id, 0),
                bincode::serialize(&nat).unwrap(),
            ),
            sender,
        )
        .await;
        {
            let ctrl = shared.control.read().await;
            assert_eq!(ctrl.nat.peer_type(2), NatType::Translated);
            assert_eq!(ctrl.node_info.metadata(2).0.as_deref(), Some("0.2.3"));
        }
        report.version = "9.0.0".into();
        for timestamp in [now, now - REPORT_LIFETIME - 1, now + 31] {
            report.timestamp = timestamp;
            sign_node_info(&sender_key, &mut report);
            handle_node_info(shared, &transport, packet(&report), sender).await;
        }
        report.timestamp = now + 1;
        sign_node_info(&[99; 32], &mut report);
        handle_node_info(shared, &transport, packet(&report), sender).await;
        assert_eq!(
            shared
                .control
                .read()
                .await
                .node_info
                .metadata(2)
                .0
                .as_deref(),
            Some("0.2.3")
        );
        assert!(tokio::time::timeout(
            std::time::Duration::from_millis(50),
            incoming.recv_from(&mut buf)
        )
        .await
        .is_err());
        let mut crl = RevocationList {
            seq: 1,
            updated_at: now,
            revoked_ids: vec![2],
            ca_signature: Vec::new(),
        };
        sign_crl(&ca, &mut crl);
        {
            let mut ctrl = shared.control.write().await;
            assert!(ctrl.router.ingest_crl(crl));
            ctrl.prune_node_info();
        }
        sign_node_info(&sender_key, &mut report);
        handle_node_info(shared, &transport, packet(&report), sender).await;
        assert_eq!(
            shared.control.read().await.node_info.metadata(2),
            (None, None)
        );
    }
}
