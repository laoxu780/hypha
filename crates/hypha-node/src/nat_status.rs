use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hypha_crypto::{sign_nat_report, verify_nat_report, verify_node_cert};
use hypha_nat::{is_cgnat_v4, is_fake_ip_v4};
use hypha_protocol::{MsgType, NatReport, NatType, NodeId, Packet, PacketHeader};
use hypha_transport::Transport;

use crate::{config::now_unix_secs, state::SharedNode};

const REPORT_LIFETIME: u64 = 90;
const REPORT_RENEWAL: Duration = Duration::from_secs(45);
const SAMPLE_LIFETIME: Duration = Duration::from_secs(45);
pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [first, second, third, _] = ip.octets();
    (1..224).contains(&first)
        && !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !is_cgnat_v4(ip)
        && !is_fake_ip_v4(ip)
        && (first, second, third) != (192, 0, 0)
}

#[derive(Default)]
pub(crate) struct NatStatus {
    local_v4: Vec<SocketAddr>,
    samples: HashMap<Ipv4Addr, (SocketAddr, Instant)>,
    pings: HashMap<u64, (NodeId, SocketAddr, Instant)>,
    pub(crate) stun_requests: HashMap<[u8; 12], (SocketAddr, Instant)>,
    reports: HashMap<NodeId, NatReport>,
    local_report: Option<(NatReport, Instant)>,
}

impl NatStatus {
    pub(crate) fn reset_local(&mut self) {
        self.local_v4.clear();
        self.samples.clear();
        self.pings.clear();
        self.stun_requests.clear();
    }

    pub(crate) fn set_local_endpoints(&mut self, bound: SocketAddr, discovered: &[SocketAddr]) {
        let mut local = if bound.ip().is_unspecified() {
            discovered
                .iter()
                .copied()
                .filter(SocketAddr::is_ipv4)
                .collect()
        } else if bound.is_ipv4() {
            vec![bound]
        } else {
            Vec::new()
        };
        local.sort_unstable();
        if local != self.local_v4 {
            self.local_v4 = local;
            self.samples.clear();
            self.pings.clear();
            self.stun_requests.clear();
        }
    }

    pub(crate) fn expire(&mut self) {
        self.pings
            .retain(|_, (_, _, t)| t.elapsed() <= PROBE_TIMEOUT);
        self.stun_requests
            .retain(|_, (_, t)| t.elapsed() <= PROBE_TIMEOUT);
        self.samples
            .retain(|_, (_, t)| t.elapsed() <= SAMPLE_LIFETIME);
        let now = now_unix_secs();
        self.reports
            .retain(|_, report| report_is_current(report, now));
    }

    pub(crate) fn track_ping(&mut self, seq: u64, peer: NodeId, target: SocketAddr) {
        self.pings.insert(seq, (peer, target, Instant::now()));
    }

    pub(crate) fn observe_pong(
        &mut self,
        seq: u64,
        peer: NodeId,
        from: SocketAddr,
        mapped: SocketAddr,
    ) -> bool {
        if self
            .pings
            .get(&seq)
            .is_some_and(|&(target_peer, target, sent)| {
                peer == target_peer && from == target && sent.elapsed() <= PROBE_TIMEOUT
            })
        {
            self.pings.remove(&seq);
            self.observe_mapping(from, mapped);
            return true;
        }
        false
    }

    pub(crate) fn observe_mapping(&mut self, observer: SocketAddr, mapped: SocketAddr) {
        let (SocketAddr::V4(observer), SocketAddr::V4(mapped)) = (observer, mapped) else {
            return;
        };
        if mapped.port() != 0 && is_public_v4(*observer.ip()) && is_public_v4(*mapped.ip()) {
            self.samples
                .insert(*observer.ip(), (mapped.into(), Instant::now()));
        }
    }

    pub(crate) fn local_type(&self) -> NatType {
        if self.local_v4.is_empty() {
            return NatType::Unknown;
        }
        let mut samples = self
            .samples
            .values()
            .filter(|(_, t)| t.elapsed() <= SAMPLE_LIFETIME);
        let Some(&(first, _)) = samples.next() else {
            return NatType::Unknown;
        };
        let mut multiple = false;
        for &(mapped, _) in samples {
            if mapped != first {
                return NatType::EndpointDependent;
            }
            multiple = true;
        }
        if self.local_v4.contains(&first) {
            NatType::Untranslated
        } else if multiple {
            NatType::EndpointIndependent
        } else {
            NatType::Translated
        }
    }

    pub(crate) fn peer_type(&self, peer: NodeId) -> NatType {
        self.reports
            .get(&peer)
            .filter(|report| report_is_current(report, now_unix_secs()))
            .map_or(NatType::Unknown, |report| report.nat_type)
    }
}

pub(crate) async fn send_cached_nat_reports(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    target: (NodeId, SocketAddr),
    wanted: Option<&[NodeId]>,
) {
    let (local, reports) = {
        let ctrl = shared.control.read().await;
        let now = now_unix_secs();
        let reports: Vec<_> = ctrl
            .nat
            .reports
            .values()
            .chain(ctrl.nat.local_report.iter().map(|(report, _)| report))
            .filter(|report| {
                report.node_id != target.0
                    && !ctrl.router.is_revoked(report.node_id)
                    && wanted.is_none_or(|ids| ids.contains(&report.node_id))
                    && report_is_current(report, now)
            })
            .cloned()
            .collect();
        (ctrl.router.local_id(), reports)
    };
    for report in reports {
        send_report(transport, &report, local, target).await;
    }
}

async fn send_report(
    transport: &Arc<dyn Transport>,
    report: &NatReport,
    local: NodeId,
    (id, addr): (NodeId, SocketAddr),
) {
    if let Ok(payload) = bincode::serialize(report) {
        let packet = Packet::new(PacketHeader::new(MsgType::NatReport, local, id, 0), payload);
        let _ = transport.send_to(&packet.encode(), addr).await;
    }
}

fn report_is_current(report: &NatReport, now: u64) -> bool {
    report.timestamp <= now.saturating_add(30)
        && now.saturating_sub(report.timestamp) <= REPORT_LIFETIME
}

pub(crate) async fn publish_nat_report(shared: &SharedNode, transport: &Arc<dyn Transport>) {
    let report = {
        let mut ctrl = shared.control.write().await;
        if ctrl.router.direct_links().is_empty() {
            return;
        }
        let now = now_unix_secs();
        let nat_type = ctrl.nat.local_type();
        if ctrl.nat.local_report.as_ref().is_some_and(|(last, sent)| {
            last.timestamp == now
                || (report_is_current(last, now)
                    && last.nat_type == nat_type
                    && sent.elapsed() < REPORT_RENEWAL)
        }) {
            return;
        }
        let mut report = NatReport {
            node_id: ctrl.router.local_id(),
            timestamp: now,
            nat_type,
            signature: Vec::new(),
        };
        sign_nat_report(ctrl.router.local_ed25519_secret(), &mut report);
        ctrl.nat.local_report = Some((report.clone(), Instant::now()));
        report
    };
    flood_nat_report(shared, transport, &report, None).await;
}

pub(crate) async fn handle_nat_report(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    packet: Packet,
    from: SocketAddr,
) {
    let Ok(report) = bincode::deserialize::<NatReport>(&packet.payload) else {
        return;
    };
    let sender = packet.header.src_id;
    {
        let mut ctrl = shared.control.write().await;
        let now = now_unix_secs();
        if report.node_id == ctrl.router.local_id()
            || !report_is_current(&report, now)
            || !ctrl
                .router
                .direct_link(sender)
                .is_some_and(|link| link.addr == from)
            || ctrl
                .nat
                .reports
                .get(&report.node_id)
                .is_some_and(|known| known.timestamp >= report.timestamp)
        {
            return;
        }
        let Some(cert) = ctrl.router.lookup_peer_cert(report.node_id) else {
            return;
        };
        if ctrl.router.is_revoked(report.node_id)
            || verify_node_cert(&ctrl.ca_pub, cert, now).is_err()
            || verify_nat_report(&cert.ed25519_pub, &report).is_err()
        {
            return;
        }
        ctrl.nat.reports.insert(report.node_id, report.clone());
    }
    flood_nat_report(shared, transport, &report, Some(sender)).await;
}

async fn flood_nat_report(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    report: &NatReport,
    exclude: Option<NodeId>,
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
            .filter(|&(&id, _)| Some(id) != exclude && id != report.node_id)
            .map(|(&id, link)| (id, link.addr))
            .collect();
        (ctrl.router.local_id(), targets)
    };
    for (id, address) in targets {
        let packet = Packet::new(
            PacketHeader::new(MsgType::NatReport, local, id, 0),
            payload.clone(),
        );
        let _ = transport.send_to(&packet.encode(), address).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_only_recent_ipv4_observations_from_distinct_public_ips() {
        let lan = "192.168.1.2:51820".parse().unwrap();
        let observer = "1.1.1.1:3478".parse().unwrap();
        let other_observer = "8.8.8.8:3478".parse().unwrap();
        let mapped = "9.9.9.9:41820".parse().unwrap();
        let mut nat = NatStatus::default();
        nat.set_local_endpoints(lan, &[]);
        nat.track_ping(11, 42, observer);
        nat.observe_pong(11, 7, observer, mapped);
        nat.observe_pong(12, 42, observer, mapped);
        nat.observe_mapping("192.168.1.1:3478".parse().unwrap(), mapped);
        assert_eq!(nat.local_type(), NatType::Unknown);

        nat.observe_pong(11, 42, observer, mapped);
        nat.observe_mapping("1.1.1.1:19302".parse().unwrap(), mapped);
        assert_eq!(nat.local_type(), NatType::Translated);
        nat.observe_mapping(other_observer, mapped);
        assert_eq!(nat.local_type(), NatType::EndpointIndependent);
        nat.observe_mapping(other_observer, "9.9.9.9:41821".parse().unwrap());
        assert_eq!(nat.local_type(), NatType::EndpointDependent);
        nat.samples.get_mut(&"8.8.8.8".parse().unwrap()).unwrap().1 =
            Instant::now() - SAMPLE_LIFETIME - Duration::from_secs(1);
        assert_eq!(nat.local_type(), NatType::Translated);

        nat.set_local_endpoints(mapped, &[]);
        assert_eq!(nat.local_type(), NatType::Unknown);
        nat.observe_mapping(observer, mapped);
        assert_eq!(nat.local_type(), NatType::Untranslated);
    }
}
