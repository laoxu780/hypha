use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

use hypha_crypto::{
    sign_peer_adv, sign_subnet_adv, verify_crl, verify_node_cert, verify_peer_adv,
    verify_subnet_adv,
};
use hypha_protocol::{
    GossipDigestPayload, GossipFetchPayload, GossipMessage, LinkMetric, NodeCert, NodeId,
    PeerAdvertisement, RevocationList, SubnetAdvertisement,
};

/// Penalty added per relay hop so direct P2P paths are strongly preferred over multi-hop.
const RELAY_HOP_PENALTY_MS: u32 = 15;
/// Higher penalty when forwarding through a non-dedicated relay node (still allowed as fallback).
const NON_RELAY_HOP_PENALTY_MS: u32 = 60;
/// Route hysteresis: require a new alternative next-hop to be at least 20% faster (and >= 5ms faster)
/// across 3 consecutive route recomputations before switching, preventing SSH/TCP path flapping.
const HYSTERESIS_IMPROVEMENT_PCT: u64 = 80;
const HYSTERESIS_MIN_DIFF_MS: u32 = 5;
const HYSTERESIS_REQUIRED_STREAK: u8 = 3;

#[derive(Debug, Clone)]
pub struct DirectLink {
    pub addr: SocketAddr,
    pub rtt_ms: u32,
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

/// Shortest-path route computed from an arbitrary source node's perspective using Gossip link states.
#[derive(Debug, Clone)]
pub struct PerspectiveRoute {
    pub dst_id: NodeId,
    pub next_hop_id: NodeId,
    pub direct: bool,
    pub cost_ms: u32,
    pub estimated_rtt_ms: u32,
    pub path: Vec<NodeId>,
}

/// Active remote CIDR subnet reachable through a mesh gateway node (Subnet Router).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubnetRouteEntry {
    pub cidr: String,
    pub network: Ipv4Addr,
    pub prefix: u8,
    pub mask: u32,
    pub gateway_id: NodeId,
    pub gateway_cost_ms: u32,
}

/// Parses an IPv4 CIDR string like `"192.168.16.0/24"` or `"0.0.0.0/0"` (Exit Node)
/// into `(canonical_network, prefix, mask)`.
pub use hypha_protocol::parse_ipv4_cidr;

#[derive(Eq, PartialEq)]
struct DijkstraState {
    cost: u32,
    node: NodeId,
}

impl Ord for DijkstraState {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .cost
            .cmp(&self.cost)
            .then_with(|| self.node.cmp(&other.node))
    }
}

impl PartialOrd for DijkstraState {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug)]
pub enum CrlRejection {
    Signature,
    Stale { current_seq: u64 },
}

/// Decentralized link-state mesh router (tinc-style Gossip + Dijkstra shortest-path routing).
pub struct MeshRouter {
    local_cert: NodeCert,
    ca_pub: [u8; 32],
    local_ed25519_secret: [u8; 32],
    local_seq: u64,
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
        let init_seq = current_unix_ms();
        let mut router = Self {
            local_cert,
            ca_pub,
            local_ed25519_secret,
            local_seq: init_seq,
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

    /// Returns verified `(network_u32, mask)` pairs for all subnets advertised by `peer_id`
    /// (excluding `0.0.0.0/0` exit node). Used by the ACL Anti-Spoofing check.
    pub fn peer_advertised_cidrs(&self, peer_id: NodeId) -> Vec<(u32, u32)> {
        let Some(sub) = self.peer_subnets.get(&peer_id) else {
            return Vec::new();
        };
        sub.routes
            .iter()
            .filter_map(|r| parse_ipv4_cidr(r))
            .filter(|&(_, prefix, _)| prefix > 0)
            .map(|(net, _, mask)| (u32::from(net), mask))
            .collect()
    }

    pub fn set_local_endpoints(&mut self, endpoints: Vec<SocketAddr>) {
        let mut dedup = Vec::new();
        for ep in endpoints {
            if !ep.ip().is_unspecified() && ep.port() != 0 && !dedup.contains(&ep) {
                dedup.push(ep);
            }
        }
        self.local_endpoints = dedup;
    }

    pub fn add_local_endpoint(&mut self, ep: SocketAddr) {
        if !ep.ip().is_unspecified() && ep.port() != 0 && !self.local_endpoints.contains(&ep) {
            self.local_endpoints.push(ep);
            self.local_seq += 1;
        }
    }

    pub fn local_endpoints(&self) -> &[SocketAddr] {
        &self.local_endpoints
    }

    /// Configures the local LAN CIDR subnets this node advertises to the mesh (Subnet Router).
    pub fn set_local_advertised_routes(&mut self, routes: Vec<String>) {
        let mut canonical = Vec::new();
        for r in routes {
            if let Some((net, prefix, _)) = parse_ipv4_cidr(&r) {
                let s = format!("{net}/{prefix}");
                if !canonical.contains(&s) {
                    canonical.push(s);
                }
            } else {
                tracing::warn!(cidr = %r, "ignoring invalid advertise_routes CIDR");
            }
        }
        self.local_advertised_routes = canonical;
        self.local_subnet_seq = self
            .local_subnet_seq
            .saturating_add(1)
            .max(current_unix_ms());
        self.local_subnet_published = true;
    }

    pub fn local_advertised_routes(&self) -> &[String] {
        &self.local_advertised_routes
    }

    pub fn peer_advertised_routes(&self, id: NodeId) -> Vec<String> {
        if id == self.local_cert.node_id {
            return self.local_advertised_routes.clone();
        }
        self.peer_subnets
            .get(&id)
            .map(|s| s.routes.clone())
            .unwrap_or_default()
    }

    pub fn subnet_routes(&self) -> &[SubnetRouteEntry] {
        &self.active_subnet_routes
    }

    /// Returns `true` if `id` is advertising itself as an Exit Node (`0.0.0.0/0`).
    pub fn is_exit_node(&self, id: NodeId) -> bool {
        self.peer_advertised_routes(id)
            .iter()
            .any(|r| r == "0.0.0.0/0")
    }

    /// Returns all reachable remote peers advertising Exit Node (`0.0.0.0/0`), sorted by cost.
    pub fn exit_nodes(&self) -> Vec<NodeId> {
        let mut list: Vec<(u32, NodeId)> = self
            .peer_subnets
            .iter()
            .filter_map(|(&peer_id, sub)| {
                if self.revoked_ids.contains(&peer_id) {
                    return None;
                }
                if !sub.routes.iter().any(|r| r == "0.0.0.0/0") {
                    return None;
                }
                let route = self.routes.get(&peer_id)?;
                Some((route.cost_ms, peer_id))
            })
            .collect();
        list.sort_by_key(|&(cost, id)| (cost, id));
        list.into_iter().map(|(_, id)| id).collect()
    }

    /// Enforces single-identity-per-virtual-IP: if `incoming` is older than our own cert or an
    /// already-known peer sharing the same `virtual_ip`, returns `false` (reject stale ghost).
    /// Otherwise evicts any older superseded peer(s) sharing `incoming.virtual_ip` and returns `true`.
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
                let rtt_delta = link.rtt_ms.abs_diff(rtt_clamped);
                // Smooth RTT with simple EWMA to prevent route flapping
                link.rtt_ms = ((link.rtt_ms * 3 + rtt_clamped) / 4).max(1);
                link.addr = addr;
                link.last_seen = Instant::now();
                if punched {
                    link.punched = true;
                }
                addr_changed || rtt_delta > 10
            }
            None => {
                self.direct_links.insert(
                    peer_id,
                    DirectLink {
                        addr,
                        rtt_ms: rtt_clamped,
                        last_seen: Instant::now(),
                        punched,
                    },
                );
                true
            }
        };
        self.peer_last_heard.insert(peer_id, Instant::now());
        if changed {
            self.local_seq += 1;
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
            self.local_seq += 1;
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

    /// Builds a signed PeerAdvertisement representing this node's current endpoints and direct links.
    pub fn build_local_advertisement(&mut self, now_secs: u64) -> PeerAdvertisement {
        self.local_seq += 1;
        let neighbors = self
            .direct_links
            .iter()
            .map(|(&peer_id, link)| LinkMetric {
                peer_id,
                rtt_ms: link.rtt_ms,
                direct: true,
            })
            .collect();

        let mut adv = PeerAdvertisement {
            cert: self.local_cert.clone(),
            seq: self.local_seq,
            endpoints: self.local_endpoints.clone(),
            neighbors,
            timestamp: now_secs,
            signature: Vec::new(),
        };
        sign_peer_adv(&self.local_ed25519_secret, &mut adv);
        adv
    }

    /// Builds a GossipMessage containing our own signed advertisement, all verified peer advertisements,
    /// the latest CA-signed CRL, and all signed Subnet Router advertisements.
    pub fn build_gossip_message(&mut self, now_secs: u64) -> GossipMessage {
        let mut advs = Vec::with_capacity(self.peers.len() + 1);
        advs.push(self.build_local_advertisement(now_secs));
        for adv in self.peers.values() {
            if !adv.signature.is_empty() && !self.revoked_ids.contains(&adv.cert.node_id) {
                advs.push(adv.clone());
            }
        }

        let mut subnets = Vec::new();
        if !self.local_advertised_routes.is_empty() || self.local_subnet_published {
            let mut local_sub = SubnetAdvertisement {
                node_id: self.local_cert.node_id,
                seq: self.local_subnet_seq.max(1),
                routes: self.local_advertised_routes.clone(),
                signature: Vec::new(),
            };
            sign_subnet_adv(&self.local_ed25519_secret, &mut local_sub);
            subnets.push(local_sub);
        }
        for sub in self.peer_subnets.values() {
            if !self.revoked_ids.contains(&sub.node_id) {
                subnets.push(sub.clone());
            }
        }

        GossipMessage {
            advertisements: advs,
            crl: self.crl.clone(),
            subnets,
        }
    }

    /// Splits a full Gossip snapshot into MTU-safe `GossipMessage` chunks (`<= max_payload_bytes`,
    /// e.g. 1050 bytes) so Gossip UDP datagrams NEVER fragment across PPPoE / CGNAT / IPv6 links,
    /// even in large meshes with dozens of nodes!
    pub fn build_gossip_chunks(
        &mut self,
        now_secs: u64,
        max_payload_bytes: usize,
    ) -> Vec<GossipMessage> {
        let full = self.build_gossip_message(now_secs);
        split_gossip_into_chunks(full, max_payload_bytes)
    }

    /// Builds a compact Gossip Digest containing only `(NodeId, seq)` pairs, CRL seq, and ACL seq.
    /// Allows large meshes to stay silent during steady state instead of broadcasting full snapshots.
    pub fn build_gossip_digest(&self, acl_seq: u64) -> GossipDigestPayload {
        let mut peer_seqs = Vec::with_capacity(self.peers.len() + 1);
        peer_seqs.push((self.local_cert.node_id, self.local_seq));
        for (&id, adv) in &self.peers {
            if !adv.signature.is_empty() && !self.revoked_ids.contains(&id) {
                peer_seqs.push((id, adv.seq));
            }
        }
        let mut subnet_seqs = Vec::with_capacity(self.peer_subnets.len() + 1);
        if !self.local_advertised_routes.is_empty() || self.local_subnet_published {
            subnet_seqs.push((self.local_cert.node_id, self.local_subnet_seq.max(1)));
        }
        for (&id, sub) in &self.peer_subnets {
            if !self.revoked_ids.contains(&id) {
                subnet_seqs.push((id, sub.seq));
            }
        }
        GossipDigestPayload {
            peer_seqs,
            subnet_seqs,
            crl_seq: self.crl.as_ref().map(|c| c.seq).unwrap_or(0),
            acl_seq,
        }
    }

    /// Compares a remote peer's `GossipDigestPayload` against local state and returns a
    /// `GossipFetchPayload` requesting ONLY strictly newer or missing entries.
    pub fn diff_gossip_digest(
        &self,
        remote: &GossipDigestPayload,
        local_acl_seq: u64,
    ) -> GossipFetchPayload {
        let mut want_peers = Vec::new();
        for &(id, remote_seq) in &remote.peer_seqs {
            if id == self.local_cert.node_id || self.revoked_ids.contains(&id) {
                continue;
            }
            let local_seq = self
                .peers
                .get(&id)
                .filter(|p| !p.signature.is_empty())
                .map(|p| p.seq)
                .unwrap_or(0);
            if remote_seq > local_seq {
                want_peers.push(id);
            }
        }
        let mut want_subnets = Vec::new();
        for &(id, remote_seq) in &remote.subnet_seqs {
            if id == self.local_cert.node_id || self.revoked_ids.contains(&id) {
                continue;
            }
            let local_seq = self.peer_subnets.get(&id).map(|s| s.seq).unwrap_or(0);
            if remote_seq > local_seq {
                want_subnets.push(id);
            }
        }
        let local_crl_seq = self.crl.as_ref().map(|c| c.seq).unwrap_or(0);
        GossipFetchPayload {
            want_peers,
            want_subnets,
            want_crl: remote.crl_seq > local_crl_seq,
            want_acl: remote.acl_seq > local_acl_seq,
        }
    }

    /// Builds MTU-safe `GossipMessage` chunks containing ONLY the entries requested by `GossipFetchPayload`.
    pub fn build_gossip_chunks_for_fetch(
        &mut self,
        req: &GossipFetchPayload,
        now_secs: u64,
        max_payload_bytes: usize,
    ) -> Vec<GossipMessage> {
        let mut advs = Vec::new();
        for &id in &req.want_peers {
            if id == self.local_cert.node_id {
                advs.push(self.build_local_advertisement(now_secs));
            } else if let Some(adv) = self.peers.get(&id) {
                if !adv.signature.is_empty() && !self.revoked_ids.contains(&id) {
                    advs.push(adv.clone());
                }
            }
        }
        let mut subnets = Vec::new();
        for &id in &req.want_subnets {
            if id == self.local_cert.node_id
                && (!self.local_advertised_routes.is_empty() || self.local_subnet_published)
            {
                let mut local_sub = SubnetAdvertisement {
                    node_id: self.local_cert.node_id,
                    seq: self.local_subnet_seq.max(1),
                    routes: self.local_advertised_routes.clone(),
                    signature: Vec::new(),
                };
                sign_subnet_adv(&self.local_ed25519_secret, &mut local_sub);
                subnets.push(local_sub);
            } else if let Some(sub) = self.peer_subnets.get(&id) {
                if !self.revoked_ids.contains(&id) {
                    subnets.push(sub.clone());
                }
            }
        }
        let crl = if req.want_crl { self.crl.clone() } else { None };
        if advs.is_empty() && subnets.is_empty() && crl.is_none() {
            return Vec::new();
        }
        split_gossip_into_chunks(
            GossipMessage {
                advertisements: advs,
                crl,
                subnets,
            },
            max_payload_bytes,
        )
    }

    /// Verifies and applies a CA-signed CRL, immediately evicting revoked nodes from the mesh.
    pub fn ingest_crl(&mut self, crl: RevocationList) -> bool {
        match self.ingest_crl_checked(crl) {
            Ok(()) => true,
            Err(CrlRejection::Signature) => {
                tracing::warn!("rejected unverified CRL");
                false
            }
            Err(CrlRejection::Stale { .. }) => false,
        }
    }

    pub fn ingest_crl_checked(&mut self, crl: RevocationList) -> Result<(), CrlRejection> {
        verify_crl(&self.ca_pub, &crl).map_err(|_| CrlRejection::Signature)?;
        if let Some(existing) = &self.crl {
            if crl.seq <= existing.seq {
                return Err(CrlRejection::Stale {
                    current_seq: existing.seq,
                });
            }
        }
        let mut evicted = false;
        for &id in &crl.revoked_ids {
            self.revoked_ids.insert(id);
            if let Some(adv) = self.peers.remove(&id) {
                if self.ip_to_node.get(&adv.cert.virtual_ip) == Some(&id) {
                    self.ip_to_node.remove(&adv.cert.virtual_ip);
                }
                let lower = adv.cert.name.to_lowercase();
                if self.name_to_node.get(&lower) == Some(&id) {
                    self.name_to_node.remove(&lower);
                }
                evicted = true;
            }
            if self.direct_links.remove(&id).is_some() {
                evicted = true;
            }
            if self.peer_subnets.remove(&id).is_some() {
                evicted = true;
            }
            self.peer_last_heard.remove(&id);
        }
        self.crl = Some(crl);
        if evicted {
            tracing::info!("evicted revoked peer(s) from mesh routing table");
            self.recompute_routes();
        }
        Ok(())
    }

    pub fn is_revoked(&self, id: NodeId) -> bool {
        self.revoked_ids.contains(&id)
    }

    pub fn crl(&self) -> Option<&RevocationList> {
        self.crl.as_ref()
    }

    pub fn revoked_ids(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.revoked_ids.iter().copied()
    }

    /// Verifies and merges incoming Gossip peer advertisements, CRLs, and Subnet advertisements.
    pub fn ingest_gossip(&mut self, msg: GossipMessage, now_secs: u64) -> usize {
        let mut updated = 0usize;
        if let Some(crl) = msg.crl {
            if self.ingest_crl(crl) {
                updated += 1;
            }
        }
        for adv in msg.advertisements {
            let id = adv.cert.node_id;
            if id == self.local_cert.node_id || self.revoked_ids.contains(&id) {
                continue;
            }
            if verify_peer_adv(&self.ca_pub, &adv, now_secs).is_err() {
                tracing::warn!(peer_id = id, "rejected unverified peer advertisement");
                continue;
            }
            if !self.reconcile_virtual_ip(&adv.cert) {
                continue;
            }
            let should_update = match self.peers.get(&id) {
                None => true,
                Some(existing) => adv.seq > existing.seq || existing.signature.is_empty(),
            };
            if should_update {
                self.ip_to_node.insert(adv.cert.virtual_ip, id);
                self.name_to_node.insert(adv.cert.name.to_lowercase(), id);
                self.peers.insert(id, adv);
                self.peer_last_heard.insert(id, Instant::now());
                updated += 1;
            }
        }
        for sub in msg.subnets {
            let id = sub.node_id;
            if id == self.local_cert.node_id || self.revoked_ids.contains(&id) {
                continue;
            }
            let Some(ed_pub) = self.peers.get(&id).map(|p| p.cert.ed25519_pub) else {
                continue;
            };
            if verify_subnet_adv(&ed_pub, &sub).is_err() {
                tracing::warn!(peer_id = id, "rejected unverified subnet advertisement");
                continue;
            }
            let should_update = match self.peer_subnets.get(&id) {
                None => true,
                Some(existing) => sub.seq > existing.seq,
            };
            if should_update {
                self.peer_subnets.insert(id, sub);
                updated += 1;
            }
        }
        if updated > 0 {
            self.recompute_routes();
        }
        updated
    }

    /// Runs Dijkstra's shortest-path algorithm over the live link-state graph.
    pub fn recompute_routes(&mut self) {
        let local_id = self.local_cert.node_id;

        // Build adjacency list: node -> Vec<(neighbor, weight_ms)>
        let mut adj: HashMap<NodeId, Vec<(NodeId, u32)>> = HashMap::new();

        // Direct edges from local node
        for (&peer_id, link) in &self.direct_links {
            adj.entry(local_id)
                .or_default()
                .push((peer_id, link.rtt_ms.max(1)));
        }

        // Edges advertised by remote peers (undirected symmetry helps convergence)
        for (&peer_id, adv) in &self.peers {
            let hop_penalty = if adv.cert.is_relay {
                RELAY_HOP_PENALTY_MS
            } else {
                NON_RELAY_HOP_PENALTY_MS
            };
            for link in &adv.neighbors {
                if link.peer_id == local_id {
                    continue;
                }
                let weight = link.rtt_ms.max(1).saturating_add(hop_penalty);
                adj.entry(peer_id).or_default().push((link.peer_id, weight));
            }
        }

        let mut dist: HashMap<NodeId, u32> = HashMap::new();
        let mut prev: HashMap<NodeId, NodeId> = HashMap::new();
        let mut heap = BinaryHeap::new();

        dist.insert(local_id, 0);
        heap.push(DijkstraState {
            cost: 0,
            node: local_id,
        });

        while let Some(DijkstraState { cost, node }) = heap.pop() {
            if cost > *dist.get(&node).unwrap_or(&u32::MAX) {
                continue;
            }
            if let Some(edges) = adj.get(&node) {
                for &(next, weight) in edges {
                    let next_cost = cost.saturating_add(weight);
                    if next_cost < *dist.get(&next).unwrap_or(&u32::MAX) {
                        dist.insert(next, next_cost);
                        prev.insert(next, node);
                        heap.push(DijkstraState {
                            cost: next_cost,
                            node: next,
                        });
                    }
                }
            }
        }

        let mut new_routes = HashMap::new();
        for (&dst_id, &cost_ms) in &dist {
            if dst_id == local_id || !self.peers.contains_key(&dst_id) {
                continue;
            }
            // Reconstruct path from local_id -> ... -> dst_id
            let mut path = vec![dst_id];
            let mut cur = dst_id;
            let mut guard = 0usize;
            while let Some(&p) = prev.get(&cur) {
                path.push(p);
                cur = p;
                guard += 1;
                if cur == local_id || guard > 64 {
                    break;
                }
            }
            if cur != local_id || path.len() < 2 {
                continue;
            }
            path.reverse();
            let first_hop = path[1];
            let Some(link) = self.direct_links.get(&first_hop) else {
                continue;
            };
            let next_hop = if first_hop == dst_id {
                NextHop::Direct {
                    peer_id: dst_id,
                    addr: link.addr,
                }
            } else {
                NextHop::Relay {
                    via_peer_id: first_hop,
                    via_addr: link.addr,
                }
            };
            let candidate = ComputedRoute {
                dst_id,
                next_hop,
                cost_ms,
                path,
            };

            // Route Hysteresis (anti-flap): if we already have a working route through a different
            // first_hop, keep the current route unless:
            //   1. We are upgrading Relay -> Direct (always immediate!)
            //   2. The old route's path is broken/unreachable (immediate failover!)
            //   3. The new candidate is >= 20% AND >= 5ms faster for 3 consecutive recomputations.
            let chosen = if let Some(prev_route) = self.routes.get(&dst_id) {
                let prev_first_hop = prev_route.next_hop.next_peer_id();
                if prev_first_hop == first_hop
                    || (!prev_route.next_hop.is_direct() && candidate.next_hop.is_direct())
                {
                    self.route_switch_streaks.remove(&dst_id);
                    candidate
                } else if let Some(refreshed_prev) = self.evaluate_existing_path(&adj, prev_route) {
                    let significantly_better = (candidate.cost_ms as u64) * 100
                        <= (refreshed_prev.cost_ms as u64) * HYSTERESIS_IMPROVEMENT_PCT
                        && refreshed_prev.cost_ms.saturating_sub(candidate.cost_ms)
                            >= HYSTERESIS_MIN_DIFF_MS;
                    if significantly_better {
                        let streak = match self.route_switch_streaks.get(&dst_id).copied() {
                            Some((cand_hop, count)) if cand_hop == first_hop => {
                                count.saturating_add(1)
                            }
                            _ => 1,
                        };
                        if streak >= HYSTERESIS_REQUIRED_STREAK {
                            self.route_switch_streaks.remove(&dst_id);
                            candidate
                        } else {
                            self.route_switch_streaks
                                .insert(dst_id, (first_hop, streak));
                            refreshed_prev
                        }
                    } else {
                        self.route_switch_streaks.remove(&dst_id);
                        refreshed_prev
                    }
                } else {
                    // Old path is no longer valid -> instant failover!
                    self.route_switch_streaks.remove(&dst_id);
                    candidate
                }
            } else {
                self.route_switch_streaks.remove(&dst_id);
                candidate
            };

            new_routes.insert(dst_id, chosen);
        }

        self.route_switch_streaks
            .retain(|dst_id, _| new_routes.contains_key(dst_id));
        self.routes = new_routes;
        self.recompute_subnet_routes();
    }

    /// Re-evaluates the current cost and validity of an existing route's exact path against the
    /// latest link-state adjacency graph. Returns `None` if any hop along the path disappeared.
    fn evaluate_existing_path(
        &self,
        adj: &HashMap<NodeId, Vec<(NodeId, u32)>>,
        prev: &ComputedRoute,
    ) -> Option<ComputedRoute> {
        if prev.path.len() < 2 {
            return None;
        }
        let first_hop = prev.path[1];
        let link = self.direct_links.get(&first_hop)?;
        let mut total_cost = 0u32;
        for w in prev.path.windows(2) {
            let edge_cost = adj
                .get(&w[0])?
                .iter()
                .filter(|&&(n, _)| n == w[1])
                .map(|&(_, c)| c)
                .min()?;
            total_cost = total_cost.saturating_add(edge_cost);
        }
        let next_hop = if first_hop == prev.dst_id {
            NextHop::Direct {
                peer_id: prev.dst_id,
                addr: link.addr,
            }
        } else {
            NextHop::Relay {
                via_peer_id: first_hop,
                via_addr: link.addr,
            }
        };
        Some(ComputedRoute {
            dst_id: prev.dst_id,
            next_hop,
            cost_ms: total_cost,
            path: prev.path.clone(),
        })
    }

    /// Builds the Longest-Prefix-Match (LPM) remote subnet table from reachable peers'
    /// verified `SubnetAdvertisement`s. When multiple gateways advertise the same CIDR,
    /// picks the lowest-cost reachable gateway (automatic HA subnet router failover!).
    fn recompute_subnet_routes(&mut self) {
        let mut best_by_cidr: HashMap<(Ipv4Addr, u8), SubnetRouteEntry> = HashMap::new();
        for (&peer_id, sub) in &self.peer_subnets {
            if self.revoked_ids.contains(&peer_id) {
                continue;
            }
            let Some(route) = self.routes.get(&peer_id) else {
                continue;
            };
            for cidr_str in &sub.routes {
                let Some((network, prefix, mask)) = parse_ipv4_cidr(cidr_str) else {
                    continue;
                };
                // Exit Node (`0.0.0.0/0`) is selected explicitly via `--exit-node`, never auto-installed by `--accept-routes`.
                if prefix == 0 {
                    continue;
                }
                // Skip if this node itself advertises the same subnet locally
                let canonical = format!("{network}/{prefix}");
                if self.local_advertised_routes.contains(&canonical) {
                    continue;
                }
                let entry = SubnetRouteEntry {
                    cidr: canonical,
                    network,
                    prefix,
                    mask,
                    gateway_id: peer_id,
                    gateway_cost_ms: route.cost_ms,
                };
                match best_by_cidr.get(&(network, prefix)) {
                    Some(prev) if prev.gateway_cost_ms <= entry.gateway_cost_ms => {}
                    _ => {
                        best_by_cidr.insert((network, prefix), entry);
                    }
                }
            }
        }
        let mut list: Vec<SubnetRouteEntry> = best_by_cidr.into_values().collect();
        // Sort longest prefix first for LPM, then by network address for determinism
        list.sort_by(|a, b| {
            b.prefix
                .cmp(&a.prefix)
                .then_with(|| a.network.cmp(&b.network))
        });
        self.active_subnet_routes = list;
    }

    /// Resolves any destination IPv4 (mesh virtual IP first, then LPM remote subnet) to a `ComputedRoute`.
    pub fn lookup_route_for_ip(&self, ip: Ipv4Addr) -> Option<&ComputedRoute> {
        if let Some(r) = self.lookup_route_by_ip(ip) {
            return Some(r);
        }
        let ip_u32 = u32::from(ip);
        for sub in &self.active_subnet_routes {
            if (ip_u32 & sub.mask) == u32::from(sub.network) {
                return self.routes.get(&sub.gateway_id);
            }
        }
        None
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

    /// Computes shortest-path routes from any node `source_id` in the mesh using the
    /// complete Gossip link-state graph (`local direct_links` + every peer's `neighbors`).
    /// This lets a central dashboard (e.g. on `ecs`) inspect connectivity, Direct vs Relay
    /// status, and estimated RTT from any other node's perspective (e.g. `win` or `mac`).
    pub fn compute_routes_from(&self, source_id: NodeId) -> HashMap<NodeId, PerspectiveRoute> {
        self.topology().routes_from(source_id)
    }

    pub fn topology(&self) -> MeshTopology {
        let local_id = self.local_cert.node_id;
        let mut known_nodes: HashSet<_> = self.peers.keys().copied().collect();
        known_nodes.insert(local_id);
        let mut edges: HashMap<NodeId, Vec<_>> = HashMap::new();
        let mut add = |from, to, rtt: u32, relay| {
            let penalty = if relay {
                RELAY_HOP_PENALTY_MS
            } else {
                NON_RELAY_HOP_PENALTY_MS
            };
            edges
                .entry(from)
                .or_default()
                .push((to, rtt.max(1), penalty));
        };
        for (&peer, link) in &self.direct_links {
            add(local_id, peer, link.rtt_ms, self.local_cert.is_relay);
        }
        for (&peer, adv) in &self.peers {
            for neighbor in &adv.neighbors {
                add(peer, neighbor.peer_id, neighbor.rtt_ms, adv.cert.is_relay);
            }
        }
        for neighbors in edges.values_mut() {
            neighbors.sort_unstable();
        }
        MeshTopology { known_nodes, edges }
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

    /// Allocates the next unused host IPv4 address within the network CIDR.
    pub fn allocate_next_ip(&self, network: Ipv4Addr, prefix: u8) -> Option<Ipv4Addr> {
        self.allocate_unreserved_ip(network, prefix, &HashSet::new())
    }

    pub fn allocate_unreserved_ip(
        &self,
        network: Ipv4Addr,
        prefix: u8,
        reserved: &HashSet<Ipv4Addr>,
    ) -> Option<Ipv4Addr> {
        let mask = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        let base = u32::from(network) & mask;
        let broadcast = base | !mask;
        for host in (base + 1)..broadcast {
            let candidate = Ipv4Addr::from(host);
            if !self.ip_to_node.contains_key(&candidate) && !reserved.contains(&candidate) {
                return Some(candidate);
            }
        }
        None
    }
}

/// Immutable adjacency snapshot used to evaluate multiple node perspectives.
#[derive(PartialEq, Eq)]
pub struct MeshTopology {
    known_nodes: HashSet<NodeId>,
    edges: HashMap<NodeId, Vec<(NodeId, u32, u32)>>,
}

impl MeshTopology {
    pub fn routes_from(&self, source_id: NodeId) -> HashMap<NodeId, PerspectiveRoute> {
        if !self.known_nodes.contains(&source_id) {
            return HashMap::new();
        }
        let mut dist: HashMap<NodeId, u32> = HashMap::new();
        let mut raw_rtt: HashMap<NodeId, u32> = HashMap::new();
        let mut prev: HashMap<NodeId, NodeId> = HashMap::new();
        let mut heap = BinaryHeap::new();

        dist.insert(source_id, 0);
        raw_rtt.insert(source_id, 0);
        heap.push(DijkstraState {
            cost: 0,
            node: source_id,
        });

        while let Some(DijkstraState { cost, node }) = heap.pop() {
            if cost > *dist.get(&node).unwrap_or(&u32::MAX) {
                continue;
            }
            let cur_raw = *raw_rtt.get(&node).unwrap_or(&0);
            if let Some(edges) = self.edges.get(&node) {
                for &(next, link_raw, penalty) in edges {
                    let weight = if node == source_id {
                        link_raw
                    } else {
                        link_raw.saturating_add(penalty)
                    };
                    let next_cost = cost.saturating_add(weight);
                    if next_cost < *dist.get(&next).unwrap_or(&u32::MAX) {
                        dist.insert(next, next_cost);
                        raw_rtt.insert(next, cur_raw.saturating_add(link_raw));
                        prev.insert(next, node);
                        heap.push(DijkstraState {
                            cost: next_cost,
                            node: next,
                        });
                    }
                }
            }
        }

        let mut out = HashMap::new();
        for (&dst_id, &cost_ms) in &dist {
            if dst_id == source_id || !self.known_nodes.contains(&dst_id) {
                continue;
            }
            let mut path = vec![dst_id];
            let mut cur = dst_id;
            let mut guard = 0usize;
            while let Some(&p) = prev.get(&cur) {
                path.push(p);
                cur = p;
                guard += 1;
                if cur == source_id || guard > 64 {
                    break;
                }
            }
            if cur != source_id || path.len() < 2 {
                continue;
            }
            path.reverse();
            let next_hop_id = path[1];
            out.insert(
                dst_id,
                PerspectiveRoute {
                    dst_id,
                    next_hop_id,
                    direct: next_hop_id == dst_id,
                    cost_ms,
                    estimated_rtt_ms: *raw_rtt.get(&dst_id).unwrap_or(&cost_ms),
                    path,
                },
            );
        }
        out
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

fn split_gossip_into_chunks(full: GossipMessage, max_payload_bytes: usize) -> Vec<GossipMessage> {
    if bincode::serialized_size(&full).unwrap_or(u64::MAX) as usize <= max_payload_bytes {
        return vec![full];
    }

    let mut chunks: Vec<GossipMessage> = Vec::new();
    let mut cur = GossipMessage {
        advertisements: Vec::new(),
        crl: full.crl,
        subnets: Vec::new(),
    };

    for adv in full.advertisements {
        cur.advertisements.push(adv);
        let sz = bincode::serialized_size(&cur).unwrap_or(u64::MAX) as usize;
        if sz > max_payload_bytes && cur.advertisements.len() > 1 {
            let overflow = cur.advertisements.pop().unwrap();
            chunks.push(cur);
            cur = GossipMessage {
                advertisements: vec![overflow],
                crl: None,
                subnets: Vec::new(),
            };
        }
    }

    for sub in full.subnets {
        cur.subnets.push(sub);
        let sz = bincode::serialized_size(&cur).unwrap_or(u64::MAX) as usize;
        if sz > max_payload_bytes
            && (!cur.advertisements.is_empty() || cur.crl.is_some() || cur.subnets.len() > 1)
        {
            let overflow = cur.subnets.pop().unwrap();
            chunks.push(cur);
            cur = GossipMessage {
                advertisements: Vec::new(),
                crl: None,
                subnets: vec![overflow],
            };
        }
    }

    if !cur.advertisements.is_empty() || cur.crl.is_some() || !cur.subnets.is_empty() {
        chunks.push(cur);
    }
    chunks
}
