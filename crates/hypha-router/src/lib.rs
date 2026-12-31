use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use hypha_crypto::verify_node_cert;
use hypha_protocol::{
    now_unix_ms, NodeCert, NodeId, PeerAdvertisement, RevocationList, SubnetAdvertisement,
};

mod crl;
mod dijkstra;
mod gossip;
mod subnet;
mod topology;

pub use crl::CrlRejection;
pub use subnet::{parse_ipv4_cidr, SubnetRouteEntry};
pub use topology::{MeshTopology, PerspectiveRoute};

#[derive(Debug, Clone)]
pub struct DirectLink {
    pub addr: SocketAddr,
    pub rtt_ms: u32,
    route_rtt_ms: u32,
    pub last_seen: Instant,
    pub punched: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextHop {
    Direct {
        peer_id: NodeId,
        addr: SocketAddr,
    },
    Relay {
        via_peer_id: NodeId,
        via_addr: SocketAddr,
    },
}

impl NextHop {
    pub fn next_peer_id(&self) -> NodeId {
        match self {
            NextHop::Direct { peer_id, .. } => *peer_id,
            NextHop::Relay { via_peer_id, .. } => *via_peer_id,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        match self {
            NextHop::Direct { addr, .. } => *addr,
            NextHop::Relay { via_addr, .. } => *via_addr,
        }
    }

    pub fn is_direct(&self) -> bool {
        matches!(self, NextHop::Direct { .. })
    }
}

#[derive(Debug, Clone)]
pub struct ComputedRoute {
    pub dst_id: NodeId,
    pub next_hop: NextHop,
    pub cost_ms: u32,
    pub path: Vec<NodeId>,
}

fn rtt_changed_significantly(previous: u32, current: u32) -> bool {
    let delta = previous.abs_diff(current);
    delta >= 10 && u64::from(delta) * 5 > u64::from(previous)
}

/// Decentralized link-state mesh router (tinc-style Gossip + Dijkstra shortest-path routing).
pub struct MeshRouter {
    local_cert: NodeCert,
    ca_pub: [u8; 32],
    local_ed25519_secret: [u8; 32],
    local_seq: u64,
    local_advertisement: Option<PeerAdvertisement>,
    local_endpoints: Vec<SocketAddr>,

    peers: HashMap<NodeId, PeerAdvertisement>,
    peer_last_heard: HashMap<NodeId, Instant>,
    ip_to_node: HashMap<Ipv4Addr, NodeId>,
    name_to_node: HashMap<String, NodeId>,

    direct_links: HashMap<NodeId, DirectLink>,
    routes: HashMap<NodeId, ComputedRoute>,
    route_switch_streaks: HashMap<NodeId, (NodeId, u8)>,

    crl: Option<RevocationList>,
    revoked_ids: HashSet<NodeId>,

    local_advertised_routes: Vec<String>,
    local_subnet_seq: u64,
    local_subnet_published: bool,
    peer_subnets: HashMap<NodeId, SubnetAdvertisement>,
    active_subnet_routes: Vec<SubnetRouteEntry>,
}

impl MeshRouter {
    pub fn new(
        local_cert: NodeCert,
        ca_pub: [u8; 32],
        local_ed25519_secret: [u8; 32],
        local_endpoints: Vec<SocketAddr>,
    ) -> Self {
        let init_seq = now_unix_ms();
        let mut router = Self {
            local_cert,
            ca_pub,
            local_ed25519_secret,
            local_seq: init_seq,
            local_advertisement: None,
            local_endpoints,
            peers: HashMap::new(),
            peer_last_heard: HashMap::new(),
            ip_to_node: HashMap::new(),
            name_to_node: HashMap::new(),
            direct_links: HashMap::new(),
            routes: HashMap::new(),
            route_switch_streaks: HashMap::new(),
            crl: None,
            revoked_ids: HashSet::new(),
            local_advertised_routes: Vec::new(),
            local_subnet_seq: init_seq,
            local_subnet_published: false,
            peer_subnets: HashMap::new(),
            active_subnet_routes: Vec::new(),
        };
        router
            .ip_to_node
            .insert(router.local_cert.virtual_ip, router.local_cert.node_id);
        router.name_to_node.insert(
            router.local_cert.name.to_lowercase(),
            router.local_cert.node_id,
        );
        router
    }

    pub fn local_id(&self) -> NodeId {
        self.local_cert.node_id
    }

    pub fn local_cert(&self) -> &NodeCert {
        &self.local_cert
    }

    pub fn local_ed25519_secret(&self) -> &[u8; 32] {
        &self.local_ed25519_secret
    }

    pub fn set_local_endpoints(&mut self, endpoints: Vec<SocketAddr>) {
        let mut dedup = Vec::new();
        for ep in endpoints {
            if !ep.ip().is_unspecified() && ep.port() != 0 && !dedup.contains(&ep) {
                dedup.push(ep);
            }
        }
        if self.local_endpoints != dedup {
            self.local_endpoints = dedup;
            self.local_advertisement = None;
        }
    }

    pub fn add_local_endpoint(&mut self, ep: SocketAddr) {
        if !ep.ip().is_unspecified() && ep.port() != 0 && !self.local_endpoints.contains(&ep) {
            self.local_endpoints.push(ep);
            self.local_advertisement = None;
        }
    }

    pub fn local_endpoints(&self) -> &[SocketAddr] {
        &self.local_endpoints
    }

    fn reconcile_virtual_ip(&mut self, incoming: &NodeCert) -> bool {
        if incoming.virtual_ip == self.local_cert.virtual_ip {
            if self.local_cert.issued_at >= incoming.issued_at {
                return false;
            }
        }
        let mut stale_ids = Vec::new();
        for (&other_id, adv) in &self.peers {
            if other_id != incoming.node_id && adv.cert.virtual_ip == incoming.virtual_ip {
                if adv.cert.issued_at > incoming.issued_at {
                    return false;
                }
                stale_ids.push(other_id);
            }
        }
        for old_id in stale_ids {
            tracing::info!(
                old_id,
                new_id = incoming.node_id,
                ip = %incoming.virtual_ip,
                "evicting superseded peer identity for re-joined virtual IP"
            );
            if let Some(old_adv) = self.peers.remove(&old_id) {
                if self.ip_to_node.get(&old_adv.cert.virtual_ip) == Some(&old_id) {
                    self.ip_to_node.remove(&old_adv.cert.virtual_ip);
                }
                let lower = old_adv.cert.name.to_lowercase();
                if self.name_to_node.get(&lower) == Some(&old_id) {
                    self.name_to_node.remove(&lower);
                }
            }
            self.direct_links.remove(&old_id);
            self.peer_subnets.remove(&old_id);
            self.peer_last_heard.remove(&old_id);
        }
        true
    }

    /// Registers a known bootstrap/peer certificate and optional endpoint before Gossip converges.
    pub fn upsert_peer_cert(
        &mut self,
        cert: NodeCert,
        endpoints: Vec<SocketAddr>,
        now_secs: u64,
    ) -> bool {
        if cert.node_id == self.local_cert.node_id || self.revoked_ids.contains(&cert.node_id) {
            return false;
        }
        if verify_node_cert(&self.ca_pub, &cert, now_secs).is_err() {
            return false;
        }
        if !self.reconcile_virtual_ip(&cert) {
            return false;
        }
        let id = cert.node_id;
        self.ip_to_node.insert(cert.virtual_ip, id);
        self.name_to_node.insert(cert.name.to_lowercase(), id);
        self.peer_last_heard.insert(id, Instant::now());

        if let Some(existing) = self.peers.get_mut(&id) {
            for ep in endpoints {
                if !existing.endpoints.contains(&ep) {
                    existing.endpoints.push(ep);
                }
            }
        } else {
            self.peers.insert(
                id,
                PeerAdvertisement {
                    cert,
                    seq: 0,
                    endpoints,
                    neighbors: Vec::new(),
                    timestamp: now_secs,
                    signature: Vec::new(),
                },
            );
        }
        true
    }

    /// Records a verified direct UDP link to a peer (from Ping/Pong or data reception)
    /// and immediately updates the Dijkstra routing table.
    pub fn record_direct_link(
        &mut self,
        peer_id: NodeId,
        addr: SocketAddr,
        rtt_ms: u32,
        punched: bool,
    ) -> bool {
        if peer_id == self.local_cert.node_id {
            return false;
        }
        let rtt_clamped = rtt_ms.max(1);
        let changed = match self.direct_links.get_mut(&peer_id) {
            Some(link) => {
                let addr_changed = link.addr != addr;
                // Smooth RTT with simple EWMA to prevent route flapping
                link.rtt_ms =
                    ((u64::from(link.rtt_ms) * 3 + u64::from(rtt_clamped)) / 4).max(1) as u32;
                link.addr = addr;
                link.last_seen = Instant::now();
                if punched {
                    link.punched = true;
                }
                let changed =
                    addr_changed || rtt_changed_significantly(link.route_rtt_ms, link.rtt_ms);
                if changed {
                    link.route_rtt_ms = link.rtt_ms;
                }
                changed
            }
            None => {
                self.direct_links.insert(
                    peer_id,
                    DirectLink {
                        addr,
                        rtt_ms: rtt_clamped,
                        route_rtt_ms: rtt_clamped,
                        last_seen: Instant::now(),
                        punched,
                    },
                );
                true
            }
        };
        self.peer_last_heard.insert(peer_id, Instant::now());
        if changed {
            self.recompute_routes();
        }
        changed
    }

    /// Updates a peer's direct endpoint in-place when authenticated traffic arrives from a new
    /// source IP/port (seamless Wi-Fi / 5G / NAT port roaming without tearing down the session).
    pub fn roam_direct_link(&mut self, peer_id: NodeId, new_addr: SocketAddr) -> bool {
        if let Some(link) = self.direct_links.get_mut(&peer_id) {
            let changed = link.addr != new_addr;
            link.addr = new_addr;
            link.last_seen = Instant::now();
            self.peer_last_heard.insert(peer_id, Instant::now());
            if changed {
                tracing::info!(peer_id, %new_addr, "peer roamed direct endpoint seamlessly");
                self.recompute_routes();
            }
            return changed;
        }
        false
    }

    /// Removes direct links that have not responded within `max_age` and recomputes routes
    /// so traffic automatically fails over to alternative multi-hop mesh paths.
    pub fn prune_stale_links(&mut self, max_age: Duration) -> Vec<NodeId> {
        let mut removed = Vec::new();
        self.direct_links.retain(|&peer_id, link| {
            if link.last_seen.elapsed() > max_age {
                removed.push(peer_id);
                false
            } else {
                true
            }
        });
        if !removed.is_empty() {
            tracing::info!(
                ?removed,
                "pruned stale direct links; recomputing mesh routes"
            );
            self.recompute_routes();
        }
        removed
    }

    /// Clears all active direct links and recomputes routes (used when pausing the local node).
    pub fn clear_direct_links(&mut self) {
        self.direct_links.clear();
        self.recompute_routes();
    }

    pub fn lookup_route(&self, dst_id: NodeId) -> Option<&ComputedRoute> {
        self.routes.get(&dst_id)
    }

    pub fn lookup_node_by_ip(&self, ip: Ipv4Addr) -> Option<NodeId> {
        self.ip_to_node.get(&ip).copied()
    }

    pub fn lookup_route_by_ip(&self, ip: Ipv4Addr) -> Option<&ComputedRoute> {
        let dst_id = *self.ip_to_node.get(&ip)?;
        self.routes.get(&dst_id)
    }

    pub fn lookup_peer_by_ip(&self, ip: Ipv4Addr) -> Option<NodeId> {
        self.ip_to_node.get(&ip).copied()
    }

    pub fn lookup_peer_cert(&self, id: NodeId) -> Option<&NodeCert> {
        if id == self.local_cert.node_id {
            return Some(&self.local_cert);
        }
        self.peers.get(&id).map(|p| &p.cert)
    }

    pub fn peer_name(&self, id: NodeId) -> String {
        self.lookup_peer_cert(id)
            .map(|c| c.name.clone())
            .unwrap_or_else(|| format!("node-{id:08x}"))
    }

    pub fn resolve_name(&self, name: &str) -> Option<Ipv4Addr> {
        let lower = name.trim_end_matches('.').to_lowercase();
        let node_id = *self.name_to_node.get(&lower)?;
        self.lookup_peer_cert(node_id).map(|c| c.virtual_ip)
    }

    pub fn resolve_target(&self, target: &str) -> Option<NodeId> {
        if let Ok(ip) = target.parse::<Ipv4Addr>() {
            return self.ip_to_node.get(&ip).copied();
        }
        let lower = target.trim().to_lowercase();
        let stripped = lower.strip_suffix(".hypha").unwrap_or(&lower);
        self.name_to_node.get(stripped).copied()
    }

    pub fn direct_link(&self, peer_id: NodeId) -> Option<&DirectLink> {
        self.direct_links.get(&peer_id)
    }

    pub fn direct_links(&self) -> &HashMap<NodeId, DirectLink> {
        &self.direct_links
    }

    pub fn peers(&self) -> &HashMap<NodeId, PeerAdvertisement> {
        &self.peers
    }

    pub fn routes(&self) -> &HashMap<NodeId, ComputedRoute> {
        &self.routes
    }

    pub fn peer_last_heard(&self, peer_id: NodeId) -> Option<Instant> {
        self.peer_last_heard.get(&peer_id).copied()
    }

    /// Returns all known candidate UDP endpoints for peers so we can probe/bootstrap.
    pub fn peer_endpoints(&self, peer_id: NodeId) -> Vec<SocketAddr> {
        let mut eps = Vec::new();
        if let Some(link) = self.direct_links.get(&peer_id) {
            eps.push(link.addr);
        }
        if let Some(adv) = self.peers.get(&peer_id) {
            for &ep in &adv.endpoints {
                if !eps.contains(&ep) {
                    eps.push(ep);
                }
            }
        }
        eps
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypha_crypto::{
        derive_node_id, generate_ed25519_keypair, generate_x25519_keypair, sign_node_cert,
    };

    fn make_node(
        ca_sec: &[u8; 32],
        name: &str,
        ip: Ipv4Addr,
        is_relay: bool,
    ) -> (NodeCert, [u8; 32]) {
        let (e_sec, e_pub) = generate_ed25519_keypair();
        let (_, x_pub) = generate_x25519_keypair();
        let mut cert = NodeCert {
            node_id: derive_node_id(&x_pub),
            name: name.into(),
            virtual_ip: ip,
            cidr_prefix: 10,
            x25519_pub: x_pub,
            ed25519_pub: e_pub,
            is_relay,
            issued_at: 0,
            expires_at: 9999999999,
            ca_signature: vec![],
        };
        sign_node_cert(ca_sec, &mut cert);
        (cert, e_sec)
    }

    #[test]
    fn dijkstra_multihop_and_failover() {
        let (ca_sec, ca_pub) = generate_ed25519_keypair();
        let (cert_a, sec_a) = make_node(&ca_sec, "a", Ipv4Addr::new(100, 64, 0, 1), false);
        let (cert_b, sec_b) = make_node(&ca_sec, "b", Ipv4Addr::new(100, 64, 0, 2), true);
        let (cert_c, sec_c) = make_node(&ca_sec, "c", Ipv4Addr::new(100, 64, 0, 3), false);

        let mut ra = MeshRouter::new(cert_a.clone(), ca_pub, sec_a, vec![]);
        let mut rb = MeshRouter::new(cert_b.clone(), ca_pub, sec_b, vec![]);
        let mut rc = MeshRouter::new(cert_c.clone(), ca_pub, sec_c, vec![]);

        let addr_b: SocketAddr = "1.1.1.1:51820".parse().unwrap();
        let addr_c: SocketAddr = "2.2.2.2:51820".parse().unwrap();

        // Topology: A <-> B <-> C (A cannot reach C directly yet)
        ra.record_direct_link(cert_b.node_id, addr_b, 10, false);
        rb.record_direct_link(cert_a.node_id, "10.0.0.1:51820".parse().unwrap(), 10, false);
        rb.record_direct_link(cert_c.node_id, addr_c, 12, false);
        rc.record_direct_link(cert_b.node_id, addr_b, 12, false);

        // Gossip B and C advertisements to A
        let gossip_c = rc.build_gossip_message(100);
        rb.ingest_gossip(gossip_c, 100);
        let gossip_b = rb.build_gossip_message(100);
        ra.ingest_gossip(gossip_b, 100);

        // A should now route to C via Relay B
        let route_to_c = ra.lookup_route(cert_c.node_id).expect("route to C");
        assert!(!route_to_c.next_hop.is_direct());
        assert_eq!(route_to_c.next_hop.next_peer_id(), cert_b.node_id);
        assert_eq!(
            route_to_c.path,
            vec![cert_a.node_id, cert_b.node_id, cert_c.node_id]
        );

        // Now A punches a direct UDP link to C -> should immediately upgrade to Direct!
        ra.record_direct_link(cert_c.node_id, addr_c, 18, true);
        let upgraded = ra.lookup_route(cert_c.node_id).unwrap();
        assert!(upgraded.next_hop.is_direct());
        assert_eq!(upgraded.next_hop.addr(), addr_c);

        // Verify perspective view from C on B's router (C -> B direct 12ms, C -> A via B 22ms)
        let gossip_a = ra.build_gossip_message(101);
        rb.ingest_gossip(gossip_a, 101);
        let c_view = rb.compute_routes_from(cert_c.node_id);
        let c_to_b = c_view.get(&cert_b.node_id).expect("C -> B");
        assert!(c_to_b.direct);
        assert_eq!(c_to_b.estimated_rtt_ms, 12);
        let c_to_a = c_view.get(&cert_a.node_id).expect("C -> A");
        assert!(!c_to_a.direct);
        assert_eq!(c_to_a.next_hop_id, cert_b.node_id);
        assert_eq!(c_to_a.estimated_rtt_ms, 22);
    }

    #[test]
    fn route_hysteresis_prevents_flapping_and_fails_over_immediately() {
        let (ca_sec, ca_pub) = generate_ed25519_keypair();
        let (cert_a, sec_a) = make_node(&ca_sec, "a", Ipv4Addr::new(100, 64, 0, 1), false);
        let (cert_r1, sec_r1) = make_node(&ca_sec, "r1", Ipv4Addr::new(100, 64, 0, 2), true);
        let (cert_r2, sec_r2) = make_node(&ca_sec, "r2", Ipv4Addr::new(100, 64, 0, 3), true);
        let (cert_d, sec_d) = make_node(&ca_sec, "d", Ipv4Addr::new(100, 64, 0, 4), false);

        let mut ra = MeshRouter::new(cert_a.clone(), ca_pub, sec_a, vec![]);
        let mut rr1 = MeshRouter::new(cert_r1.clone(), ca_pub, sec_r1, vec![]);
        let mut rr2 = MeshRouter::new(cert_r2.clone(), ca_pub, sec_r2, vec![]);
        let mut rd = MeshRouter::new(cert_d.clone(), ca_pub, sec_d, vec![]);

        let addr_r1: SocketAddr = "1.1.1.1:51820".parse().unwrap();
        let addr_r2: SocketAddr = "2.2.2.2:51820".parse().unwrap();
        let addr_d: SocketAddr = "3.3.3.3:51820".parse().unwrap();

        // Both relays connect to D with 20ms
        rr1.record_direct_link(cert_d.node_id, addr_d, 20, false);
        rr2.record_direct_link(cert_d.node_id, addr_d, 20, false);
        ra.record_direct_link(cert_r1.node_id, addr_r1, 20, false);
        ra.record_direct_link(cert_r2.node_id, addr_r2, 25, false);

        ra.ingest_gossip(rd.build_gossip_message(100), 100);
        ra.ingest_gossip(rr1.build_gossip_message(100), 100);
        ra.ingest_gossip(rr2.build_gossip_message(100), 100);

        // Initially picks R1 (20 + 20 + 15 = 55ms vs R2's 60ms)
        assert_eq!(
            ra.lookup_route(cert_d.node_id)
                .unwrap()
                .next_hop
                .next_peer_id(),
            cert_r1.node_id
        );

        // Minor jitter: R2 becomes slightly faster (22ms -> 57ms vs R1 25ms -> 60ms, < 20% better)
        // Hysteresis must NOT flap to R2!
        ra.record_direct_link(cert_r1.node_id, addr_r1, 25, false);
        ra.record_direct_link(cert_r2.node_id, addr_r2, 22, false);
        ra.record_direct_link(cert_r2.node_id, addr_r2, 22, false);
        ra.record_direct_link(cert_r2.node_id, addr_r2, 22, false);
        assert_eq!(
            ra.lookup_route(cert_d.node_id)
                .unwrap()
                .next_hop
                .next_peer_id(),
            cert_r1.node_id
        );

        // Sustained >20% improvement on R2 (5ms -> 40ms vs R1's ~56ms): switches on 3rd cycle!
        ra.direct_links.get_mut(&cert_r2.node_id).unwrap().rtt_ms = 5;
        ra.recompute_routes(); // streak 1
        assert_eq!(
            ra.lookup_route(cert_d.node_id)
                .unwrap()
                .next_hop
                .next_peer_id(),
            cert_r1.node_id
        );
        ra.recompute_routes(); // streak 2
        assert_eq!(
            ra.lookup_route(cert_d.node_id)
                .unwrap()
                .next_hop
                .next_peer_id(),
            cert_r1.node_id
        );
        ra.recompute_routes(); // streak 3 -> switch!
        assert_eq!(
            ra.lookup_route(cert_d.node_id)
                .unwrap()
                .next_hop
                .next_peer_id(),
            cert_r2.node_id
        );

        // If R2 dies (pruned), failover back to R1 must be IMMEDIATE (0 streak delay)
        ra.direct_links.remove(&cert_r2.node_id);
        ra.recompute_routes();
        assert_eq!(
            ra.lookup_route(cert_d.node_id)
                .unwrap()
                .next_hop
                .next_peer_id(),
            cert_r1.node_id
        );
    }

    #[test]
    fn steady_advertisement_is_reused_and_rtt_changes_are_thresholded() {
        let (ca, ca_pub) = generate_ed25519_keypair();
        let (local, secret) = make_node(&ca, "local", Ipv4Addr::new(100, 64, 0, 1), false);
        let mut router = MeshRouter::new(local, ca_pub, secret, vec![]);
        let endpoint = "192.0.2.1:51820".parse().unwrap();
        let peer = router.local_id().wrapping_add(1);
        router.record_direct_link(peer, endpoint, 50, false);
        let original = router.build_local_advertisement(100);
        router.record_direct_link(peer, endpoint, 70, false);
        assert_eq!(router.build_local_advertisement(115), original);
        assert_eq!(router.build_gossip_digest(0).peer_seqs[0].1, original.seq);
        router.record_direct_link(peer, endpoint, 120, false);
        let faster_link = router.build_local_advertisement(130);
        assert_eq!(faster_link.seq, original.seq + 1);
        router.set_local_advertised_routes(vec!["192.168.1.0/24".into()]);
        let with_subnet = router.build_local_advertisement(140);
        assert_eq!(with_subnet.seq, faster_link.seq + 1);
        router.set_local_advertised_routes(vec!["192.168.1.15/24".into()]);
        assert_eq!(router.build_local_advertisement(150), with_subnet);
        router.add_local_endpoint(endpoint);
        assert_eq!(
            router.build_local_advertisement(160).seq,
            with_subnet.seq + 1
        );
        router.clear_direct_links();
        assert!(router.build_local_advertisement(170).neighbors.is_empty());
    }

    #[test]
    fn gossip_digest_and_selective_fetch_delta_sync() {
        let (ca_sec, ca_pub) = generate_ed25519_keypair();
        let (cert_a, sec_a) = make_node(&ca_sec, "a", Ipv4Addr::new(100, 64, 0, 1), true);
        let (cert_b, sec_b) = make_node(&ca_sec, "b", Ipv4Addr::new(100, 64, 0, 2), false);

        let mut ra = MeshRouter::new(cert_a.clone(), ca_pub, sec_a, vec![]);
        let mut rb = MeshRouter::new(cert_b.clone(), ca_pub, sec_b, vec![]);

        ra.set_local_advertised_routes(vec!["192.168.16.0/24".into()]);

        // A sends compact digest to B (with acl_seq = 5)
        let digest_a = ra.build_gossip_digest(5);
        let fetch = rb.diff_gossip_digest(&digest_a, 0);
        assert_eq!(fetch.want_peers, vec![cert_a.node_id]);
        assert_eq!(fetch.want_subnets, vec![cert_a.node_id]);
        assert!(fetch.want_acl);

        // A answers with selective MTU-safe chunks
        let chunks = ra.build_gossip_chunks_for_fetch(&fetch, 100, 1050);
        assert!(!chunks.is_empty());
        for c in chunks {
            rb.ingest_gossip(c, 100);
        }
        assert!(rb.lookup_peer_cert(cert_a.node_id).is_some());

        // Subsequent digest from A with same seq produces EMPTY fetch (steady-state silence!)
        let digest_a2 = ra.build_gossip_digest(5);
        let fetch2 = rb.diff_gossip_digest(&digest_a2, 5);
        assert!(fetch2.is_empty());
    }
}
