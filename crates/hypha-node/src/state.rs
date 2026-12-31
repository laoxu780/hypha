use arc_swap::ArcSwap;
use hypha_protocol::recover_lock;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use hypha_crypto::SessionManager;
use hypha_nat::HolePuncher;
use hypha_protocol::{ExitNodeState, ExitNodeStatus, NodeId, NodeReadiness, PingResult};
use hypha_router::MeshRouter;
use tokio::sync::{oneshot, watch, Mutex, RwLock};

use crate::acl::{AclEngine, PeerAclIdentity};
use crate::config::{now_unix_secs, NodeConfig};
use crate::nat_status::NatStatus;
use crate::node_info::NodeInfoState;
use crate::onboarding::PendingInvite;
use crate::os_route::{DesiredOsRoutes, SplitDefaults, SystemExitRoutes};

pub(crate) struct PendingPingWaiter {
    pub(crate) tx: oneshot::Sender<(f64, bool)>,
    pub(crate) sent_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FastRouteEntry {
    pub(crate) dst_id: NodeId,
    pub(crate) next_addr: SocketAddr,
    pub(crate) direct: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FastSubnetRoute {
    pub(crate) network_u32: u32,
    pub(crate) mask: u32,
    pub(crate) route: FastRouteEntry,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitRouting {
    System,
    TunnelOnly,
    Unavailable(&'static str),
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PeerTrafficStats {
    pub(crate) rx_bytes: u64,
    pub(crate) tx_bytes: u64,
}

/// Lock-free per-peer atomic counters updated on every hot-path packet without taking a write lock!
#[derive(Default)]
pub(crate) struct AtomicPeerStats {
    pub(crate) rx_bytes: AtomicU64,
    pub(crate) tx_bytes: AtomicU64,
}

impl AtomicPeerStats {
    pub(crate) fn snapshot(&self) -> PeerTrafficStats {
        PeerTrafficStats {
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
        }
    }
}

/// Lock-free aggregate and per-peer data-plane traffic metrics.
pub(crate) struct AtomicTrafficCounters {
    pub(crate) total_rx_bytes: AtomicU64,
    pub(crate) total_tx_bytes: AtomicU64,
    peers: ArcSwap<HashMap<NodeId, Arc<AtomicPeerStats>>>,
    register_peer: StdMutex<()>,
}

impl AtomicTrafficCounters {
    pub(crate) fn new() -> Self {
        Self {
            total_rx_bytes: AtomicU64::new(0),
            total_tx_bytes: AtomicU64::new(0),
            peers: ArcSwap::default(),
            register_peer: StdMutex::new(()),
        }
    }

    fn register_peer(&self, peer_id: NodeId) -> Arc<AtomicPeerStats> {
        let _register = recover_lock(self.register_peer.lock());
        let current = self.peers.load();
        if let Some(stats) = current.get(&peer_id) {
            return stats.clone();
        }
        let stats = Arc::new(AtomicPeerStats::default());
        let mut next = (**current).clone();
        next.insert(peer_id, stats.clone());
        self.peers.store(Arc::new(next));
        stats
    }

    pub(crate) fn record_tx(&self, peer_id: NodeId, bytes: u64) {
        self.total_tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        if let Some(stats) = self.peers.load().get(&peer_id) {
            stats.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        } else {
            self.register_peer(peer_id)
                .tx_bytes
                .fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_rx(&self, peer_id: NodeId, bytes: u64) {
        self.total_rx_bytes.fetch_add(bytes, Ordering::Relaxed);
        if let Some(stats) = self.peers.load().get(&peer_id) {
            stats.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
        } else {
            self.register_peer(peer_id)
                .rx_bytes
                .fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub(crate) fn snapshot(&self) -> (u64, u64, HashMap<NodeId, PeerTrafficStats>) {
        let total_rx = self.total_rx_bytes.load(Ordering::Relaxed);
        let total_tx = self.total_tx_bytes.load(Ordering::Relaxed);
        let map = self.peers.load();
        let peer_snap = map.iter().map(|(&id, st)| (id, st.snapshot())).collect();
        (total_rx, total_tx, peer_snap)
    }
}

pub use hypha_protocol::TrafficSample;

/// Read-mostly routing state published atomically to packet handlers.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DataPlaneState {
    pub(crate) local_id: NodeId,
    pub(crate) local_ip: Ipv4Addr,
    pub(crate) paused: bool,
    pub(crate) tun_mtu: u16,
    pub(crate) ip_to_route: HashMap<Ipv4Addr, FastRouteEntry>,
    pub(crate) subnet_routes: Vec<FastSubnetRoute>,
    exit_route: Option<FastRouteEntry>,
    exit_scope: SplitDefaults,
    system_exit: SystemExitRoutes,
    pub(crate) installed_subnets: Vec<(Ipv4Addr, u8)>,
    pub(crate) delegated_exit: bool,
    confirmed_exit: Option<NodeId>,
    exit_peers: Vec<NodeId>,
    pub(crate) id_to_route: HashMap<NodeId, FastRouteEntry>,
    pub(crate) peer_x25519_pubs: HashMap<NodeId, [u8; 32]>,
    pub(crate) peer_ed25519_pubs: HashMap<NodeId, [u8; 32]>,
}

impl DataPlaneState {
    pub(crate) fn new(local_id: NodeId, local_ip: Ipv4Addr, tun_mtu: u16) -> Self {
        Self {
            local_id,
            local_ip,
            paused: false,
            tun_mtu,
            ip_to_route: HashMap::new(),
            subnet_routes: Vec::new(),
            exit_route: None,
            exit_scope: SplitDefaults::default(),
            system_exit: SystemExitRoutes::default(),
            installed_subnets: Vec::new(),
            delegated_exit: false,
            confirmed_exit: None,
            exit_peers: Vec::new(),
            id_to_route: HashMap::new(),
            peer_x25519_pubs: HashMap::new(),
            peer_ed25519_pubs: HashMap::new(),
        }
    }

    /// Hot-path destination lookup returning `(FastRouteEntry, is_exit_traffic)`:
    /// 1. O(1) mesh virtual IP lookup
    /// 2. Longest Prefix Match (LPM) across remote Subnet Router LAN CIDRs
    /// 3. Optional Exit Node (`0.0.0.0/0`) fallback for routable traffic
    pub(crate) fn lookup_route_for_ip(&self, dst_ip: Ipv4Addr) -> Option<(FastRouteEntry, bool)> {
        if let Some(&entry) = self.ip_to_route.get(&dst_ip) {
            return Some((entry, false));
        }
        let ip_u32 = u32::from(dst_ip);
        for sub in &self.subnet_routes {
            if (ip_u32 & sub.mask) == sub.network_u32 {
                return Some((sub.route, false));
            }
        }
        if let Some(exit) = self.exit_route {
            if self.exit_scope.contains(dst_ip)
                && !dst_ip.is_loopback()
                && !dst_ip.is_link_local()
                && !dst_ip.is_multicast()
                && !dst_ip.is_broadcast()
                && !dst_ip.is_unspecified()
            {
                return Some((exit, true));
            }
        }
        None
    }

    fn update_exit_route(&mut self, mode: ExitRouting, desired: &DesiredOsRoutes) {
        let mode = if mode == ExitRouting::System
            && desired.manual
            && !self.system_exit.cleaning
            && self.system_exit.splits == SplitDefaults::default()
        {
            ExitRouting::TunnelOnly
        } else {
            mode
        };
        match mode {
            ExitRouting::System => {
                self.exit_scope = self.system_exit.splits;
                // The selected physical bypass was verified for this endpoint. A mesh update
                // can revoke the peer, withdraw its advertisement, or change its next hop.
                self.exit_route = self.system_exit.fallback.filter(|entry| {
                    self.id_to_route.get(&entry.dst_id) == Some(entry)
                        && self.exit_peers.contains(&entry.dst_id)
                        && self.exit_scope != SplitDefaults::default()
                });
            }
            ExitRouting::TunnelOnly => {
                self.exit_scope = SplitDefaults::ALL;
                self.exit_route = desired.tunnel_exit;
            }
            ExitRouting::Unavailable(_) => self.exit_route = None,
        }
    }

    pub(crate) fn exit_status(
        &self,
        mode: ExitRouting,
        requested: bool,
    ) -> (Option<NodeId>, ExitNodeStatus) {
        use ExitNodeState::*;
        let forwarding = self.exit_route.map(|route| route.dst_id);
        let active = if mode == ExitRouting::System && !self.system_exit.ready {
            // An endpoint which passed bypass verification can drain a partially installed
            // split. Only the completed takeover is reported as active.
            forwarding.filter(|id| self.confirmed_exit == Some(*id))
        } else {
            forwarding
        };
        let (state, error) = match mode {
            ExitRouting::System if self.system_exit.ready && active.is_some() => (Active, None),
            ExitRouting::System
                if self.system_exit.cleaning || (!requested && self.system_exit.installing) =>
            {
                (Cleaning, self.system_exit.error.clone())
            }
            ExitRouting::System if requested && self.system_exit.error.is_some() => {
                (Failed, self.system_exit.error.clone())
            }
            ExitRouting::TunnelOnly if active.is_some() => (TunnelOnly, None),
            ExitRouting::Unavailable(reason) if requested => (Failed, Some(reason.into())),
            _ if requested => (Waiting, None),
            _ => (Off, None),
        };
        (
            active,
            ExitNodeStatus {
                state,
                remaining_split_routes: self.system_exit.splits.cidrs(),
                error,
            },
        )
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows", test))]
    pub(crate) fn apply_system_exit(
        &mut self,
        desired: &DesiredOsRoutes,
        applied: &DesiredOsRoutes,
        mut routes: SystemExitRoutes,
    ) {
        if !desired.same_exit(applied) {
            routes.ready = false;
            routes.cleaning |= routes.installing || routes.splits != SplitDefaults::default();
            routes.error = None;
        }
        if routes.splits == SplitDefaults::default() {
            self.confirmed_exit = None;
        } else if routes.ready {
            self.confirmed_exit = routes.fallback.map(|route| route.dst_id);
        }
        self.system_exit = routes;
        self.update_exit_route(ExitRouting::System, desired);
    }

    #[cfg(test)]
    pub(crate) fn set_exit_peers(&mut self, routes: &[FastRouteEntry]) {
        self.exit_peers = routes.iter().map(|route| route.dst_id).collect();
        self.id_to_route = routes.iter().map(|route| (route.dst_id, *route)).collect();
    }
}

/// Cold-path control plane state: owns the MeshRouter, Gossip state, NAT hole-puncher,
/// pending onboarding invites, ping waiters, traffic history, and CA credentials (if present).
pub(crate) struct ControlPlaneState {
    pub(crate) config: NodeConfig,
    pub(crate) config_path: Option<PathBuf>,
    pub(crate) ca_secret: Option<[u8; 32]>,
    pub(crate) ca_pub: [u8; 32],
    pub(crate) router: MeshRouter,
    pub(crate) puncher: HolePuncher,
    pub(crate) pending_invites: HashMap<u64, PendingInvite>,
    pub(crate) ping_seq: u64,
    pub(crate) pending_pings: HashMap<u64, PendingPingWaiter>,
    pub(crate) remote_ping_seq: u64,
    pub(crate) pending_remote_pings:
        HashMap<u64, oneshot::Sender<std::result::Result<Vec<PingResult>, String>>>,
    pub(crate) nat: NatStatus,
    pub(crate) node_info: NodeInfoState,
    pub(crate) paused: bool,
    pub(crate) accept_routes: bool,
    pub(crate) exit_node: Option<String>,
    pub(crate) api_bound_addr: Option<SocketAddr>,
    pub(crate) tunnel_ready: bool,
    pub(crate) tun_name: Option<String>,
    pub(crate) dns_bound_addr: Option<SocketAddr>,
    pub(crate) dns_error: Option<String>,
    pub(crate) traffic_history: VecDeque<TrafficSample>,
    pub(crate) last_traffic_sample_at: Instant,
    pub(crate) prev_total_rx: u64,
    pub(crate) prev_total_tx: u64,
    pub(crate) prev_peer_stats: HashMap<NodeId, PeerTrafficStats>,
    pub(crate) peer_rates_bps: HashMap<NodeId, (u64, u64)>,
    pub(crate) started_at: Instant,
    /// Tracks consecutive missed UDP pings per relay endpoint for automatic UDP -> TCP fallback.
    pub(crate) udp_missed_probes: HashMap<SocketAddr, u32>,
    /// Endpoints temporarily using TCP after missed UDP probes.
    pub(crate) automatic_tcp_fallback: HashSet<SocketAddr>,
    /// Direct endpoints that have spoken the digest protocol.
    pub(crate) digest_peers: HashMap<NodeId, SocketAddr>,
    /// Last full gossip sent to each legacy endpoint.
    pub(crate) legacy_gossip: HashMap<NodeId, (SocketAddr, Instant)>,
    /// Latest UPnP / NAT-PMP mapped external endpoint (if discovered).
    pub(crate) upnp_external_addr: Option<SocketAddr>,
}

impl ControlPlaneState {
    pub(crate) fn prune_node_info(&mut self) {
        let router = &self.router;
        self.node_info
            .retain(|id| router.lookup_peer_cert(id).is_some() && !router.is_revoked(id));
    }

    pub(crate) fn persist_settings(
        &self,
        update: impl FnOnce(&mut hypha_config::NodeRuntimeState, &NodeConfig) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        if let Some(path) = &self.config_path {
            hypha_config::NodeRuntimeState::update(path, &self.config.cert_b64, update)?;
        }
        Ok(())
    }

    pub(crate) fn subnet_enabled(&self, network: Ipv4Addr, prefix: u8) -> bool {
        !self.config.disabled_subnet_routes.iter().any(|cidr| {
            hypha_router::parse_ipv4_cidr(cidr)
                .is_some_and(|(candidate, len, _)| candidate == network && len == prefix)
        })
    }

    pub(crate) fn readiness(&self) -> NodeReadiness {
        NodeReadiness {
            tunnel_ready: self.tunnel_ready && !self.paused,
            dns_addr: self.dns_bound_addr,
            dns_error: self.dns_error.clone(),
            config_path: self.config_path.clone(),
        }
    }

    pub(crate) fn resolve_target(&self, target: &str) -> Option<NodeId> {
        let target = target.trim().trim_end_matches('.').to_lowercase();
        let domain = self.config.dns_domain.trim_matches('.').to_lowercase();
        let host = target
            .strip_suffix(&format!(".{domain}"))
            .unwrap_or(&target);
        self.router.resolve_target(host)
    }
}

/// Decoupled shared state handle separating:
/// - `data` (read-mostly route snapshot, atomically loaded)
/// - `sessions` (per-peer sharded Noise IK session manager, zero cross-peer contention)
/// - `acl` (decentralized CA-signed ACL & Stateful Conntrack engine)
/// - `traffic` (lock-free atomic byte/packet counters)
/// - `control` (cold-path Gossip, Dijkstra, CRL, NAT, RPC, API)
///
/// Invariant: never hold `control` and `data` write locks simultaneously.
#[derive(Clone)]
pub(crate) struct SharedNode {
    pub(crate) data: Arc<ArcSwap<DataPlaneState>>,
    pub(crate) data_writer: Arc<StdMutex<()>>,
    pub(crate) roam: tokio::sync::mpsc::Sender<(NodeId, SocketAddr, SocketAddr)>,
    pub(crate) sessions: Arc<SessionManager>,
    pub(crate) acl: Arc<AclEngine>,
    pub(crate) traffic: Arc<AtomicTrafficCounters>,
    pub(crate) last_rehandshake: Arc<StdMutex<HashMap<NodeId, Instant>>>,
    pub(crate) control: Arc<RwLock<ControlPlaneState>>,
    pub(crate) route_publish: Arc<Mutex<()>>,
    pub(crate) os_routes: watch::Sender<DesiredOsRoutes>,
    pub(crate) exit_routing: ExitRouting,
    pub(crate) profile_routes: Option<crate::profile_routes::ProfileRoutes>,
    pub(crate) virtual_dns: Option<Arc<crate::virtual_dns::VirtualDns>>,
}

impl SharedNode {
    /// Serialize publishers, including acknowledgements from the OS route worker.
    pub(crate) fn update_data(&self, update: impl FnOnce(&mut DataPlaneState)) {
        let _writer = recover_lock(self.data_writer.lock());
        self.update_data_locked(update);
    }

    fn update_data_locked(&self, update: impl FnOnce(&mut DataPlaneState)) {
        let current = self.data.load();
        let mut next = (**current).clone();
        update(&mut next);
        if next != **current {
            self.data.store(Arc::new(next));
        }
    }

    pub(crate) fn acl_persist_path(
        config_path: Option<&PathBuf>,
        ca_pub: &[u8; 32],
    ) -> Option<PathBuf> {
        config_path.and_then(|p| {
            p.parent()
                .map(|dir| dir.join(format!("acl.{}.bin", hex::encode(ca_pub))))
        })
    }

    /// Atomically pushes the latest Dijkstra routing table, LPM remote subnets, Exit Node route,
    /// verified peer keys, and ACL peer identities from ControlPlaneState into DataPlaneState,
    /// evicting revoked sessions and syncing OS routes.
    pub(crate) async fn sync_fast_routes(&self) {
        let _publish = self.route_publish.lock().await;
        self.control.write().await.prune_node_info();
        let (
            ip_to_route,
            subnet_routes,
            id_to_route,
            peer_x_pubs,
            peer_ed_pubs,
            acl_peers,
            revoked_ids,
            exit_peers,
            desired,
            manage_system_routes,
        ) = {
            let ctrl = self.control.read().await;
            let mut ip_map = HashMap::new();
            let mut id_map = HashMap::new();
            let mut x_pub_map = HashMap::new();
            let mut ed_pub_map = HashMap::new();
            let mut acl_identities = Vec::new();

            for (&peer_id, adv) in ctrl.router.peers() {
                x_pub_map.insert(peer_id, adv.cert.x25519_pub);
                ed_pub_map.insert(peer_id, adv.cert.ed25519_pub);
                acl_identities.push(PeerAclIdentity {
                    node_id: peer_id,
                    name: adv.cert.name.clone(),
                    virtual_ip: adv.cert.virtual_ip,
                    advertised_cidrs: ctrl.router.peer_advertised_cidrs(peer_id),
                    is_exit_node: ctrl.router.is_exit_node(peer_id),
                });
            }
            let mut exit_peers = Vec::new();
            for (&dst_id, route) in ctrl.router.routes() {
                let entry = FastRouteEntry {
                    dst_id,
                    next_addr: route.next_hop.addr(),
                    direct: route.next_hop.is_direct(),
                };
                id_map.insert(dst_id, entry);
                if let Some(cert) = ctrl.router.lookup_peer_cert(dst_id) {
                    ip_map.insert(cert.virtual_ip, entry);
                }
                if dst_id != ctrl.router.local_id()
                    && ctrl.router.is_exit_node(dst_id)
                    && !ctrl.router.is_revoked(dst_id)
                {
                    exit_peers.push(dst_id);
                }
            }

            exit_peers.sort_unstable();
            let is_paused = ctrl.paused;
            let mut fast_subnets = Vec::new();
            let mut os_desired = Vec::new();
            let candidates = ctrl.router.subnet_routes().iter().filter(|sub| {
                ctrl.accept_routes
                    && !is_paused
                    && ctrl.subnet_enabled(sub.network, sub.prefix)
                    && id_map.contains_key(&sub.gateway_id)
            });
            let allowed = self.profile_routes.as_ref().map(|registry| {
                registry.publish_remote(
                    candidates
                        .clone()
                        .map(|sub| (sub.network, sub.prefix, sub.mask)),
                    self.exit_routing == ExitRouting::System && ctrl.config.manage_system_routes,
                )
            });
            for sub in candidates {
                if allowed
                    .as_ref()
                    .is_some_and(|routes| !routes.contains(&(sub.network, sub.prefix)))
                {
                    continue;
                }
                fast_subnets.push(FastSubnetRoute {
                    network_u32: u32::from(sub.network),
                    mask: sub.mask,
                    route: id_map[&sub.gateway_id],
                });
                if ctrl.config.manage_system_routes {
                    os_desired.push((sub.network, sub.prefix));
                }
            }

            let resolved_exit = ctrl
                .exit_node
                .as_deref()
                .filter(|_| !is_paused)
                .and_then(|target| ctrl.resolve_target(target))
                .filter(|exit_id| exit_peers.contains(exit_id))
                .and_then(|exit_id| id_map.get(&exit_id).copied());

            let system_exit = resolved_exit.filter(|_| ctrl.config.manage_system_routes);
            let mut bypass_ips = BTreeSet::new();
            if self.profile_routes.is_some() || system_exit.is_some() {
                let addresses = ctrl
                    .router
                    .direct_links()
                    .values()
                    .map(|link| link.addr)
                    .chain(
                        ctrl.config
                            .bootstrap_peers
                            .iter()
                            .flat_map(|peer| peer.endpoints.iter().copied()),
                    )
                    .chain(ctrl.config.tcp_fallback.iter().copied())
                    .chain(system_exit.map(|exit| exit.next_addr));
                bypass_ips.extend(addresses.filter_map(|addr| match addr.ip() {
                    IpAddr::V4(ip) => Some(ip),
                    IpAddr::V6(_) => None,
                }));
            }
            let bypass_ips = match &self.profile_routes {
                Some(registry) => registry.publish_underlay(bypass_ips, system_exit.is_some()),
                None => bypass_ips.into_iter().collect(),
            };

            if is_paused {
                ip_map.clear();
                id_map.clear();
                fast_subnets.clear();
            }

            let revoked: Vec<NodeId> = ctrl
                .router
                .crl()
                .map(|c| c.revoked_ids.clone())
                .unwrap_or_default();
            (
                ip_map,
                fast_subnets,
                id_map,
                x_pub_map,
                ed_pub_map,
                acl_identities,
                revoked,
                exit_peers,
                DesiredOsRoutes::new(os_desired, resolved_exit, bypass_ips),
                ctrl.config.manage_system_routes,
            )
        };

        let desired = if manage_system_routes {
            desired
        } else {
            DesiredOsRoutes::manual(desired.tunnel_exit)
        };
        if self.exit_routing != ExitRouting::System {
            if let Some(registry) = &self.profile_routes {
                registry.exit_cleaned();
            }
        }
        self.acl.update_peers(acl_peers);
        for &id in &revoked_ids {
            self.sessions.reset_session(id);
        }

        let _writer = recover_lock(self.data_writer.lock());
        let current = self.data.load();
        let desired_changed = *self.os_routes.borrow() != desired;
        if !desired_changed
            && current.ip_to_route == ip_to_route
            && current.subnet_routes == subnet_routes
            && current.id_to_route == id_to_route
            && current.exit_peers == exit_peers
            && current.peer_x25519_pubs == peer_x_pubs
            && current.peer_ed25519_pubs == peer_ed_pubs
        {
            return;
        }
        let mut next = DataPlaneState {
            ip_to_route,
            subnet_routes,
            id_to_route,
            exit_peers,
            peer_x25519_pubs: peer_x_pubs,
            peer_ed25519_pubs: peer_ed_pubs,
            installed_subnets: current.installed_subnets.clone(),
            system_exit: current.system_exit.clone(),
            ..**current
        };
        if !self.os_routes.borrow().same_exit(&desired) {
            next.system_exit.ready = false;
            next.system_exit.cleaning |=
                next.system_exit.installing || next.system_exit.splits != SplitDefaults::default();
            next.system_exit.error = None;
        }
        next.update_exit_route(self.exit_routing, &desired);
        if next != **current {
            self.data.store(Arc::new(next));
        }
        self.os_routes.send_if_modified(|current| {
            if *current == desired {
                return false;
            }
            *current = desired;
            true
        });
    }

    /// Called by the blocking installer after each /1 change. Even an obsolete attempt
    /// changes which traffic reaches the TUN, but only the current request may be ready.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn publish_system_exit(&self, applied: &DesiredOsRoutes, routes: SystemExitRoutes) {
        self.update_data(|dp| {
            let desired = self.os_routes.borrow();
            dp.apply_system_exit(&desired, applied, routes);
        });
    }

    pub(crate) async fn exit_status(
        &self,
        ctrl: &ControlPlaneState,
    ) -> (Option<String>, ExitNodeStatus) {
        let dp = self.data.load();
        let mode = if self.exit_routing == ExitRouting::System
            && !ctrl.config.manage_system_routes
            && !dp.system_exit.cleaning
            && dp.system_exit.splits == SplitDefaults::default()
        {
            ExitRouting::TunnelOnly
        } else {
            self.exit_routing
        };
        let (mut active, mut status) = dp.exit_status(mode, ctrl.exit_node.is_some());
        if active.is_some_and(|id| {
            ctrl.paused
                || ctrl.router.is_revoked(id)
                || !ctrl.router.is_exit_node(id)
                || ctrl.router.lookup_route(id).is_none()
        }) {
            active = None;
        }
        let requested = ctrl
            .exit_node
            .as_deref()
            .and_then(|name| ctrl.resolve_target(name));
        if active.is_none() || active != requested {
            status.state = match status.state {
                ExitNodeState::Active => ExitNodeState::Cleaning,
                ExitNodeState::TunnelOnly if ctrl.exit_node.is_some() => ExitNodeState::Waiting,
                ExitNodeState::TunnelOnly => ExitNodeState::Off,
                state => state,
            };
            if mode == ExitRouting::TunnelOnly {
                active = None;
            }
        }
        if self.virtual_dns.is_some()
            && ctrl.config.manage_system_routes
            && status.state == ExitNodeState::TunnelOnly
        {
            status.state = if dp.delegated_exit {
                ExitNodeState::Active
            } else {
                ExitNodeState::Waiting
            };
            if !dp.delegated_exit {
                active = None;
            }
        }
        (active.map(|id| ctrl.router.peer_name(id)), status)
    }

    /// Samples lock-free atomic data-plane counters into throughput rates (bytes/sec)
    /// and appends to the 60-point ring buffer for the live Web Console bandwidth chart.
    pub(crate) async fn sample_traffic_metrics(&self) {
        let (total_rx, total_tx, peer_snap) = self.traffic.snapshot();

        let mut ctrl = self.control.write().await;
        let elapsed_secs = ctrl.last_traffic_sample_at.elapsed().as_secs_f64().max(0.2);
        ctrl.last_traffic_sample_at = Instant::now();

        let rx_bps = ((total_rx.saturating_sub(ctrl.prev_total_rx)) as f64 / elapsed_secs) as u64;
        let tx_bps = ((total_tx.saturating_sub(ctrl.prev_total_tx)) as f64 / elapsed_secs) as u64;
        ctrl.prev_total_rx = total_rx;
        ctrl.prev_total_tx = total_tx;

        let mut new_rates = HashMap::new();
        for (&peer_id, stats) in &peer_snap {
            let prev = ctrl
                .prev_peer_stats
                .get(&peer_id)
                .copied()
                .unwrap_or_default();
            let p_rx_bps =
                ((stats.rx_bytes.saturating_sub(prev.rx_bytes)) as f64 / elapsed_secs) as u64;
            let p_tx_bps =
                ((stats.tx_bytes.saturating_sub(prev.tx_bytes)) as f64 / elapsed_secs) as u64;
            new_rates.insert(peer_id, (p_rx_bps, p_tx_bps));
        }
        ctrl.prev_peer_stats = peer_snap;
        ctrl.peer_rates_bps = new_rates;

        if ctrl.traffic_history.len() >= 60 {
            ctrl.traffic_history.pop_front();
        }
        ctrl.traffic_history.push_back(TrafficSample {
            timestamp_secs: now_unix_secs(),
            rx_bps,
            tx_bps,
        });
    }
}
