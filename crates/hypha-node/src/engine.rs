use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use hypha_crypto::SessionManager;
use hypha_nat::{discover_local_endpoints, is_stun_packet, HolePuncher};
use hypha_protocol::{
    ControlRequest, ControlResponse, GossipMessage, InviteToken, MsgType, NodeId, NodeReadiness,
    Packet, PacketHeader, PeerStatusInfo, PingResult, PunchCoordPayload, RemotePingReqPayload,
    RevocationList, RouteInfo, SignedAclPolicy, SubnetRouteStatusInfo,
};
use hypha_router::{parse_ipv4_cidr, MeshRouter};
use hypha_transport::Transport;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{oneshot, watch, Mutex, RwLock};
use tokio::task::JoinSet;

use crate::acl::{AclEngine, AclStatusSnapshot};
use crate::api::ApiServer;
use crate::config::{decode_cert_b64, now_unix_secs, parse_cidr, NodeConfig};
use crate::controlplane::{
    broadcast_acl_policy, handle_acl_sync, handle_gossip, handle_gossip_digest,
    handle_gossip_fetch, handle_ping, handle_pong, handle_punch_coord, handle_stun_response,
    maintenance_gossip_and_punch, maintenance_ping_and_prune, refresh_local_interfaces,
    send_stun_probes,
};
use crate::crl;
use crate::dataplane::{
    forward_multihop_packet, handle_data_packet, handle_handshake_init, handle_handshake_resp,
    handle_outbound_tun_packet, handle_session_reset,
};
use crate::dns::MiniDnsServer;
use crate::ipc::{ControlListener, ControlStream};
use crate::matrix::MatrixCache;
use crate::nat_status::{handle_nat_report, NatStatus};
use crate::node_info::{handle_node_info, NodeInfoState};
use crate::onboarding::build_invite_token;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use crate::os_route::OsRouteInstaller;
use crate::os_route::{supports_system_routes, DesiredOsRoutes};
use crate::rpc::{
    execute_ping_by_id, handle_join_request, handle_remote_ping_req, handle_remote_ping_resp,
};
use crate::state::{
    AtomicTrafficCounters, ControlPlaneState, DataPlaneState, ExitRouting, SharedNode,
};
use crate::tun_dev::TunDevice;

#[derive(Debug, Clone)]
pub struct NodeOptions {
    pub gossip_interval: Duration,
    pub ping_interval: Duration,
    pub stale_link_timeout: Duration,
    pub punch_cooldown: Duration,
    pub enable_stun: bool,
    pub discover_local_interfaces: bool,
    pub dns_listen: Option<SocketAddr>,
    pub api_listen: Option<SocketAddr>,
    pub config_path: Option<PathBuf>,
    pub virtual_dns: Option<Vec<IpAddr>>,
}

impl Default for NodeOptions {
    fn default() -> Self {
        Self {
            gossip_interval: Duration::from_secs(3),
            ping_interval: Duration::from_secs(2),
            stale_link_timeout: Duration::from_secs(12),
            punch_cooldown: Duration::from_secs(5),
            enable_stun: true,
            discover_local_interfaces: true,
            dns_listen: None,
            api_listen: None,
            config_path: None,
            virtual_dns: None,
        }
    }
}

impl NodeOptions {
    /// Fast tick intervals tailored for deterministic in-memory multi-node tests.
    pub fn fast_for_tests() -> Self {
        Self {
            gossip_interval: Duration::from_millis(150),
            ping_interval: Duration::from_millis(100),
            stale_link_timeout: Duration::from_secs(2),
            punch_cooldown: Duration::from_millis(250),
            enable_stun: false,
            discover_local_interfaces: false,
            dns_listen: None,
            api_listen: None,
            config_path: None,
            virtual_dns: None,
        }
    }
}

/// Decoupled Hypha Mesh VPN node coordinator wiring:
/// - Hot-path `DataPlaneState` (`dataplane.rs`): TUN <-> Noise IK <-> Multi-hop forwarding
/// - Cold-path `ControlPlaneState` (`controlplane.rs` + `rpc.rs`): Gossip, Dijkstra, CRL, NAT, RemotePing
/// - Local IPC (`ipc.rs`), MagicDNS (`dns.rs`), and an optional legacy HTTP API (`api.rs`)
pub struct HyphaNode {
    pub(crate) shared: SharedNode,
    transport: Arc<dyn Transport>,
    tun: Option<Arc<dyn TunDevice>>,
    options: NodeOptions,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    os_routes: Option<OsRouteInstaller>,
}

#[derive(Clone)]
pub struct HyphaNodeHandle {
    pub(crate) shared: SharedNode,
    pub(crate) transport: Arc<dyn Transport>,
    shutdown_tx: watch::Sender<bool>,
    stopped: watch::Sender<Option<bool>>,
    pub(crate) matrix: Arc<Mutex<Option<Arc<MatrixCache>>>>,
    stale_link_timeout: Duration,
    tun: watch::Sender<Option<Arc<dyn TunDevice>>>,
    network_change: Arc<Mutex<()>>,
}

impl HyphaNode {
    pub fn new(
        config: NodeConfig,
        transport: Arc<dyn Transport>,
        tun: Option<Arc<dyn TunDevice>>,
        options: NodeOptions,
    ) -> Result<Self> {
        let cert = config.cert()?;
        let ca_pub = config.ca_pub()?;
        let ca_secret = config.ca_secret()?;
        let x25519_secret = config.x25519_secret()?;
        let ed25519_secret = config.ed25519_secret()?;

        let mut initial_endpoints = config.public_endpoints.clone();
        let bound_addr = transport.local_addr();
        let mut nat = NatStatus::default();
        nat.set_local_endpoints(bound_addr, &[]);
        if !bound_addr.ip().is_unspecified() && !initial_endpoints.contains(&bound_addr) {
            initial_endpoints.push(bound_addr);
        }
        if options.discover_local_interfaces {
            let v6_port = transport.local_v6_addr().map(|a| a.port());
            let discovered =
                discover_local_endpoints(bound_addr.port(), v6_port, Some(cert.virtual_ip));
            if !discovered.is_empty() {
                tracing::info!(?discovered, "discovered local LAN / global IPv6 endpoints");
            }
            nat.set_local_endpoints(bound_addr, &discovered);
            for ep in discovered {
                if !initial_endpoints.contains(&ep) {
                    initial_endpoints.push(ep);
                }
            }
        }

        let mut router = MeshRouter::new(cert.clone(), ca_pub, ed25519_secret, initial_endpoints);
        if let Some(path) = crl::store_path(options.config_path.as_ref(), &ca_pub) {
            crl::load(&path, &mut router);
        }
        let mut config = config;
        let had_default = config
            .advertise_routes
            .iter()
            .any(|route| route.trim() == "0.0.0.0/0");
        config.advertise_exit_node |= had_default;
        config
            .advertise_routes
            .retain(|route| route.trim() != "0.0.0.0/0");
        let mut initial_adv = config.advertise_routes.clone();
        if config.advertise_exit_node {
            initial_adv.push("0.0.0.0/0".into());
        }
        if !initial_adv.is_empty() {
            router.set_local_advertised_routes(initial_adv);
            tracing::info!(
                routes = ?router.local_advertised_routes(),
                exit_node = config.advertise_exit_node,
                "advertising local LAN subnets / exit node to mesh"
            );
        }
        let now = now_unix_secs();
        for bp in &config.bootstrap_peers {
            if let Ok(bp_cert) = decode_cert_b64(&bp.cert_b64) {
                router.upsert_peer_cert(bp_cert, bp.endpoints.clone(), now);
            }
        }

        let sessions = Arc::new(SessionManager::new(cert.node_id, x25519_secret));
        let acl = Arc::new(AclEngine::new(
            cert.node_id,
            cert.name.clone(),
            cert.virtual_ip,
        ));
        if let Some(acl_path) = SharedNode::acl_persist_path(options.config_path.as_ref(), &ca_pub)
        {
            acl.load_persisted(&acl_path, &ca_pub);
        }
        let puncher = HolePuncher::new(options.punch_cooldown);

        let mut dp = DataPlaneState::new(cert.node_id, cert.virtual_ip, ed25519_secret, config.mtu);
        for (&peer_id, adv) in router.peers() {
            dp.peer_x25519_pubs.insert(peer_id, adv.cert.x25519_pub);
            dp.peer_ed25519_pubs.insert(peer_id, adv.cert.ed25519_pub);
        }

        let accept_routes = config.accept_routes;
        let exit_node = config.exit_node.clone();
        let tun_if_name = tun.as_ref().and_then(|t| t.if_name());
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let tun_if_index = tun.as_ref().and_then(|t| t.if_index());
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let os_routes = tun.as_ref().filter(|tun| tun.is_system()).and_then(|_| {
            OsRouteInstaller::new(tun_if_name.clone()?, tun_if_index, cert.virtual_ip)
        });
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let system_ready = os_routes.is_some();
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        let system_ready = false;
        let exit_routing = match tun.as_deref() {
            None => ExitRouting::Unavailable("no TUN device"),
            Some(tun) if !tun.is_system() => ExitRouting::TunnelOnly,
            Some(_) if !supports_system_routes() => {
                if accept_routes {
                    tracing::warn!(
                        "automatic subnet route installation is unavailable on this platform"
                    );
                }
                ExitRouting::TunnelOnly
            }
            Some(_) if !system_ready => {
                ExitRouting::Unavailable("could not identify the system TUN")
            }
            Some(_) => ExitRouting::System,
        };

        let node_info = NodeInfoState::new(router.local_id());
        let ctrl = ControlPlaneState {
            config,
            config_path: options.config_path.clone(),
            ca_secret,
            ca_pub,
            router,
            puncher,
            pending_invites: HashMap::new(),
            ping_seq: 0,
            pending_pings: HashMap::new(),
            remote_ping_seq: 0,
            pending_remote_pings: HashMap::new(),
            nat,
            node_info,
            paused: false,
            accept_routes,
            exit_node,
            api_bound_addr: None,
            tunnel_ready: tun.is_some(),
            tun_name: tun_if_name,
            dns_bound_addr: None,
            dns_error: None,
            traffic_history: VecDeque::with_capacity(64),
            last_traffic_sample_at: Instant::now(),
            prev_total_rx: 0,
            prev_total_tx: 0,
            prev_peer_stats: HashMap::new(),
            peer_rates_bps: HashMap::new(),
            started_at: Instant::now(),
            udp_missed_probes: HashMap::new(),
            automatic_tcp_fallback: HashSet::new(),
            gossip_tick_counter: 0,
            upnp_external_addr: None,
        };

        let shared = SharedNode {
            data: Arc::new(RwLock::new(dp)),
            sessions,
            acl,
            traffic: Arc::new(AtomicTrafficCounters::new()),
            last_rehandshake: Arc::new(StdMutex::new(HashMap::new())),
            control: Arc::new(RwLock::new(ctrl)),
            route_publish: Arc::new(Mutex::new(())),
            os_routes: watch::channel(DesiredOsRoutes::default()).0,
            exit_routing,
            virtual_dns: options
                .virtual_dns
                .clone()
                .map(crate::virtual_dns::VirtualDns::new)
                .map(Arc::new),
        };

        Ok(Self {
            shared,
            transport,
            tun,
            options,
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            os_routes,
        })
    }

    pub async fn spawn(self) -> Result<HyphaNodeHandle> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = HyphaNodeHandle {
            shared: self.shared.clone(),
            transport: self.transport.clone(),
            shutdown_tx: shutdown_tx.clone(),
            stopped: watch::channel(None).0,
            matrix: Arc::new(Mutex::new(None)),
            stale_link_timeout: self.options.stale_link_timeout,
            tun: watch::channel(self.tun.clone()).0,
            network_change: Arc::new(Mutex::new(())),
        };

        // Bind listeners before spawning tasks so a failed startup leaves no background work.
        let api = if let Some(addr) = self.options.api_listen {
            Some(
                ApiServer::bind(addr, handle.clone())
                    .await
                    .with_context(|| format!("failed to bind Mesh API at {addr}"))?,
            )
        } else {
            None
        };
        let dns = if let Some(addr) = self.options.dns_listen {
            let domain = self.shared.control.read().await.config.dns_domain.clone();
            match MiniDnsServer::bind(addr, domain, self.shared.control.clone()).await {
                Ok(dns) => Some(dns),
                Err(error) => {
                    let message = format!("failed to bind MagicDNS at {addr}: {error}");
                    tracing::warn!(%message);
                    self.shared.control.write().await.dns_error = Some(message);
                    None
                }
            }
        } else {
            None
        };
        let control_socket = self
            .shared
            .control
            .read()
            .await
            .config
            .control_socket
            .clone();
        let ipc = match control_socket {
            Some(path) => {
                Some(ControlListener::bind(&path, self.options.config_path.as_deref()).await?)
            }
            None => None,
        };
        let mut tasks = JoinSet::new();
        if let Some(api) = api {
            let bound = api.local_addr()?;
            self.shared.control.write().await.api_bound_addr = Some(bound);
            tracing::info!(addr = %bound, "Optional HTTP management API listening");
            tasks.spawn(api.run(shutdown_rx.clone()));
        }
        if let Some(dns) = dns {
            let bound = dns.local_addr()?;
            self.shared.control.write().await.dns_bound_addr = Some(bound);
            tracing::info!(addr = %bound, "MagicDNS listening");
            tasks.spawn(dns.run(shutdown_rx.clone()));
        }
        if let Some(mut listener) = ipc {
            let h = handle.clone();
            let mut rx = shutdown_rx.clone();
            tasks.spawn(async move {
                let mut clients = JoinSet::new();
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        _ = clients.join_next(), if !clients.is_empty() => {},
                        result = listener.accept() => {
                            match result {
                                Ok(stream) => {
                                    let h = h.clone();
                                    clients.spawn(async move { let _ = serve_ipc_client(stream, h).await; });
                                }
                                Err(error) => {
                                    tracing::warn!(%error, "failed to accept local IPC client");
                                    tokio::time::sleep(Duration::from_millis(100)).await;
                                }
                            }
                        }
                    }
                }
                clients.shutdown().await;
            });
        }

        self.shared.sync_fast_routes().await;
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let route_worker = self.os_routes.map(|installer| {
            tokio::spawn(installer.run(
                self.shared.os_routes.subscribe(),
                shutdown_rx.clone(),
                self.shared.clone(),
            ))
        });

        // 1. Transport ingress loop (dispatches hot-path Data/Forwarding vs cold-path Control/RPC)
        {
            let shared = self.shared.clone();
            let transport = self.transport.clone();
            let tun = handle.tun.subscribe();
            let mut rx = shutdown_rx.clone();
            tasks.spawn(async move {
                let mut buf = vec![0u8; 65535];
                loop {
                    tokio::select! {
                        _ = rx.changed() => {
                            if *rx.borrow() {
                                break;
                            }
                        }
                        res = transport.recv_with_path(&mut buf) => {
                            let (n, from, via_tcp) = match res {
                                Ok(packet) => packet,
                                Err(hypha_transport::TransportError::Closed) => break,
                                Err(error) => {
                                    tracing::debug!(%error, "transport receive failed");
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                    continue;
                                }
                            };
                            let tun = tun.borrow().clone();
                            dispatch_incoming_datagram(&shared, &transport, &tun, &buf[..n], from, via_tcp).await;
                        }
                    }
                }
            });
        }

        // 2. TUN egress hot-path loop
        if self.tun.is_some() {
            let mut tun_rx = handle.tun.subscribe();
            let shared = self.shared.clone();
            let transport = self.transport.clone();
            let mut rx = shutdown_rx.clone();
            tasks.spawn(async move {
                let mut buf = vec![0u8; 65535];
                loop {
                    let tun = tun_rx.borrow_and_update().clone();
                    tokio::select! {
                        biased;
                        _ = rx.changed() => break,
                        _ = tun_rx.changed() => continue,
                        res = async {
                            match &tun {
                                Some(tun) => tun.recv(&mut buf).await,
                                None => std::future::pending().await,
                            }
                        } => {
                            let Some(tun) = tun else { continue; };
                            match res {
                                Ok(n) => {
                                    if let Some(dns) = &shared.virtual_dns {
                                        if dns.intercept(&shared, &tun, &buf[..n]) { continue; }
                                    }
                                    handle_outbound_tun_packet(&shared, &transport, tun.as_ref(), &buf[..n]).await;
                                }
                                Err(error) if !tun.is_system() => {
                                    tracing::debug!(%error, "waiting for application TUN replacement");
                                    tokio::select! { _ = rx.changed() => break, _ = tun_rx.changed() => continue }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
            });
        }

        // 3. Control-plane maintenance loop (Ping/prune, Gossip/punch, interface refresh, opt-in STUN)
        {
            let shared = self.shared.clone();
            let transport = self.transport.clone();
            let opts = self.options.clone();
            let mut rx = shutdown_rx.clone();
            tasks.spawn(async move {
                let mut ping_tick = tokio::time::interval(opts.ping_interval);
                let mut gossip_tick = tokio::time::interval(opts.gossip_interval);
                let mut iface_tick = tokio::time::interval(Duration::from_secs(30));

                loop {
                    tokio::select! {
                        _ = rx.changed() => {
                            if *rx.borrow() {
                                break;
                            }
                        }
                        _ = ping_tick.tick() => {
                            shared.sample_traffic_metrics().await;
                            if !shared.data.read().await.paused {
                                maintenance_ping_and_prune(&shared, &transport, opts.stale_link_timeout).await;
                            }
                        }
                        _ = gossip_tick.tick() => {
                            if !shared.data.read().await.paused {
                                maintenance_gossip_and_punch(&shared, &transport).await;
                            }
                        }
                        _ = iface_tick.tick() => {
                            if !shared.data.read().await.paused {
                                if opts.discover_local_interfaces {
                                    refresh_local_interfaces(&shared, &transport).await;
                                }
                                if opts.enable_stun {
                                    send_stun_probes(&shared, &transport).await;
                                }
                            }
                        }
                    }
                }
            });
        }

        // Keep the TUN alive until system routes have been removed.
        let tun = self.tun.filter(|tun| tun.is_system());
        let tun_sender = handle.tun.clone();
        let transport = self.transport;
        let mut supervisor_shutdown = shutdown_rx.clone();
        let completion = handle.stopped.clone();
        let shutdown = shutdown_tx.clone();
        tokio::spawn(async move {
            let failed = tokio::select! {
                biased;
                _ = supervisor_shutdown.changed() => false,
                finished = tasks.join_next() => {
                    tracing::error!(?finished, "a node task stopped unexpectedly");
                    true
                }
            };
            shutdown.send_replace(true);
            tasks.shutdown().await;
            tun_sender.send_replace(None);
            transport.request_shutdown();
            transport.wait_shutdown().await;
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            if let Some(worker) = route_worker {
                match worker.await {
                    Ok(Ok(())) => {}
                    result => {
                        tracing::error!(?result, "system route worker stopped unexpectedly");
                        drop(tun);
                        completion.send_replace(Some(true));
                        return;
                    }
                }
            }
            drop(tun);
            completion.send_replace(Some(failed));
        });

        Ok(handle)
    }
}

async fn dispatch_incoming_datagram(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    tun: &Option<Arc<dyn TunDevice>>,
    data: &[u8],
    from: SocketAddr,
    via_tcp: bool,
) {
    if is_stun_packet(data) {
        handle_stun_response(shared, data, from).await;
        return;
    }

    let Ok(packet) = Packet::decode(data) else {
        return;
    };

    if packet.header.msg_type == MsgType::JoinRequest {
        handle_join_request(shared, transport, &packet, from).await;
        return;
    }

    let (local_id, paused) = {
        let dp = shared.data.read().await;
        (dp.local_id, dp.paused)
    };
    if paused {
        return;
    }

    // Hot-path multi-hop forwarding (zero control-plane lock contention!)
    if packet.header.dst_id != 0 && packet.header.dst_id != local_id {
        forward_multihop_packet(shared, transport, packet).await;
        return;
    }

    match packet.header.msg_type {
        MsgType::Data => handle_data_packet(shared, transport, tun, packet, from).await,
        MsgType::HandshakeInit => handle_handshake_init(shared, transport, packet, from).await,
        MsgType::HandshakeResp => handle_handshake_resp(shared, transport, packet, from).await,
        MsgType::Gossip => handle_gossip(shared, packet).await,
        MsgType::Ping => handle_ping(shared, transport, packet, from, via_tcp).await,
        MsgType::Pong => handle_pong(shared, transport, packet, from, via_tcp).await,
        MsgType::PunchCoord => {
            if let Ok(coord) = bincode::deserialize::<PunchCoordPayload>(&packet.payload) {
                handle_punch_coord(shared, transport, packet.header.src_id, coord).await;
            }
        }
        MsgType::RemotePingReq => handle_remote_ping_req(shared, transport, packet, from).await,
        MsgType::RemotePingResp => handle_remote_ping_resp(shared, packet).await,
        MsgType::GossipDigest => handle_gossip_digest(shared, transport, packet, from).await,
        MsgType::GossipFetch => handle_gossip_fetch(shared, transport, packet, from).await,
        MsgType::AclSync => handle_acl_sync(shared, transport, packet).await,
        MsgType::SessionReset => handle_session_reset(shared, transport, packet, from).await,
        MsgType::NatReport => handle_nat_report(shared, transport, packet, from).await,
        MsgType::NodeInfo => handle_node_info(shared, transport, packet, from).await,
        MsgType::JoinRequest | MsgType::JoinResponse => {}
    }
}

impl HyphaNodeHandle {
    pub fn shutdown(&self) {
        self.shutdown_tx.send_replace(true);
    }

    /// Waits for node tasks, IPC and system routes to be cleaned up.
    pub async fn wait_stopped(&self) -> Result<()> {
        let mut stopped = self.stopped.subscribe();
        let failed = stopped.wait_for(Option::is_some).await?;
        if *failed == Some(true) {
            return Err(anyhow!("a node task stopped unexpectedly; see daemon logs"));
        }
        Ok(())
    }

    pub async fn local_id(&self) -> NodeId {
        self.shared.data.read().await.local_id
    }

    pub async fn local_ip(&self) -> Ipv4Addr {
        self.shared
            .control
            .read()
            .await
            .router
            .local_cert()
            .virtual_ip
    }

    pub async fn apply_crl(&self, crl: RevocationList) -> bool {
        self.apply_crl_checked(crl).await.is_ok()
    }

    async fn apply_crl_checked(&self, crl: RevocationList) -> Result<()> {
        let (local_id, links) = {
            let mut ctrl = self.shared.control.write().await;
            let ca_pub = ctrl.ca_pub;
            let path = crl::store_path(ctrl.config_path.as_ref(), &ca_pub);
            crl::apply(&mut ctrl.router, &ca_pub, path.as_deref(), crl.clone())?;
            let links = ctrl
                .router
                .direct_links()
                .iter()
                .map(|(&id, link)| (id, link.addr))
                .collect::<Vec<_>>();
            (ctrl.router.local_id(), links)
        };
        self.shared.sync_fast_routes().await;
        let message = GossipMessage {
            advertisements: Vec::new(),
            crl: Some(crl),
            subnets: Vec::new(),
        };
        if let Ok(payload) = bincode::serialize(&message) {
            for (peer, addr) in links {
                let packet = Packet::new(
                    PacketHeader::new(MsgType::Gossip, local_id, peer, 0),
                    payload.clone(),
                );
                let _ = self.transport.send_to(&packet.encode(), addr).await;
            }
        }
        Ok(())
    }

    pub async fn crl_status(&self) -> ControlResponse {
        let ctrl = self.shared.control.read().await;
        let seq = ctrl.router.crl().map_or(0, |crl| crl.seq);
        let mut revoked_ids: Vec<_> = ctrl
            .router
            .revoked_ids()
            .map(|id| format!("{id:08x}"))
            .collect();
        revoked_ids.sort_unstable();
        ControlResponse::CrlStatus { seq, revoked_ids }
    }

    pub async fn apply_acl_policy(&self, signed: SignedAclPolicy) -> Result<bool> {
        let (ca_pub, persist_path) = {
            let ctrl = self.shared.control.read().await;
            (
                ctrl.ca_pub,
                SharedNode::acl_persist_path(ctrl.config_path.as_ref(), &ctrl.ca_pub),
            )
        };
        let applied = self.shared.acl.ingest_signed_policy(
            signed.clone(),
            &ca_pub,
            persist_path.as_deref(),
        )?;
        if applied {
            broadcast_acl_policy(&self.shared, &self.transport, &signed, None).await;
        }
        Ok(applied)
    }

    pub async fn apply_acl_policy_b64(&self, b64: &str) -> Result<bool> {
        let signed = SignedAclPolicy::decode_b64(b64)
            .map_err(|e| anyhow!("invalid base64 SignedAclPolicy: {e}"))?;
        self.apply_acl_policy(signed).await
    }

    pub fn acl_status(&self) -> AclStatusSnapshot {
        self.shared.acl.status_snapshot()
    }

    pub async fn api_token(&self) -> Option<String> {
        self.shared
            .control
            .read()
            .await
            .config
            .api_token
            .clone()
            .filter(|t| !t.trim().is_empty())
    }

    /// Checks whether an incoming HTTP API client (`peer_addr`) from the mesh virtual network
    /// is permitted by the active Mesh ACL policy. Loopback clients are always permitted.
    pub async fn check_http_peer_acl(&self, peer_addr: SocketAddr, api_port: u16) -> bool {
        if peer_addr.ip().is_loopback() {
            return true;
        }
        let IpAddr::V4(v4) = peer_addr.ip() else {
            return true;
        };
        let maybe_peer_id = {
            let ctrl = self.shared.control.read().await;
            ctrl.router.lookup_node_by_ip(v4)
        };
        match maybe_peer_id {
            Some(peer_id) => self.shared.acl.check_control_access(peer_id, api_port),
            None => true,
        }
    }

    /// Hot-pauses or resumes mesh connectivity without stopping the daemon process or IPC server.
    pub async fn set_paused(&self, paused: bool) {
        {
            let mut ctrl = self.shared.control.write().await;
            ctrl.paused = paused;
            if paused {
                ctrl.router.clear_direct_links();
            }
        }
        {
            let mut dp = self.shared.data.write().await;
            dp.paused = paused;
        }
        self.shared.sync_fast_routes().await;
        if !paused {
            maintenance_ping_and_prune(&self.shared, &self.transport, self.stale_link_timeout)
                .await;
            maintenance_gossip_and_punch(&self.shared, &self.transport).await;
        }
    }

    /// Hot-toggles `--accept-routes` at runtime, installing or cleaning up OS kernel routes
    /// and persisting the setting to `node.toml` when `config_path` is configured.
    pub async fn set_accept_routes(&self, enabled: bool) -> Result<()> {
        {
            let mut ctrl = self.shared.control.write().await;
            ctrl.persist_settings(|saved| saved.accept_routes = enabled)?;
            ctrl.config.accept_routes = enabled;
            ctrl.accept_routes = enabled;
        }
        self.shared.sync_fast_routes().await;
        if enabled && !supports_system_routes() {
            tracing::warn!("automatic subnet route installation is unavailable on this platform");
        }
        Ok(())
    }

    pub async fn set_manage_system_routes(&self, enabled: bool) -> Result<()> {
        {
            let mut ctrl = self.shared.control.write().await;
            ctrl.persist_settings(|saved| saved.manage_system_routes = enabled)?;
            ctrl.config.manage_system_routes = enabled;
        }
        self.shared.sync_fast_routes().await;
        Ok(())
    }

    pub async fn set_subnet_route_enabled(&self, cidr: &str, enabled: bool) -> Result<()> {
        let (network, prefix, _) = hypha_router::parse_ipv4_cidr(cidr.trim())
            .filter(|(_, prefix, _)| *prefix > 0)
            .with_context(|| format!("invalid IPv4 subnet: {cidr}"))?;
        {
            let mut ctrl = self.shared.control.write().await;
            let mut disabled = ctrl.config.disabled_subnet_routes.clone();
            disabled.retain(|cidr| {
                !hypha_router::parse_ipv4_cidr(cidr)
                    .is_some_and(|(net, len, _)| net == network && len == prefix)
            });
            if !enabled {
                disabled.push(format!("{network}/{prefix}"));
            }
            ctrl.persist_settings(|saved| saved.disabled_subnet_routes = disabled.clone())?;
            ctrl.config.disabled_subnet_routes = disabled;
        }
        self.shared.sync_fast_routes().await;
        Ok(())
    }

    /// Hot-updates local advertised LAN subnet CIDRs and triggers an immediate Gossip broadcast.
    pub async fn set_advertise_routes(&self, routes: Vec<String>) -> Result<()> {
        let mut advertised = Vec::new();
        let mut includes_default = false;
        for route in routes {
            let (network, prefix, _) =
                parse_ipv4_cidr(&route).ok_or_else(|| anyhow!("invalid IPv4 CIDR '{route}'"))?;
            if prefix == 0 {
                includes_default = true;
            } else {
                advertised.push(format!("{network}/{prefix}"));
            }
        }
        advertised.sort_unstable();
        advertised.dedup();
        {
            let mut ctrl = self.shared.control.write().await;
            let advertise_exit = includes_default || ctrl.config.advertise_exit_node;
            update_advertisements(&mut ctrl, advertised, advertise_exit)?;
        }
        self.publish_advertisements().await;
        Ok(())
    }

    pub async fn set_advertise_exit_node(&self, enabled: bool) -> Result<()> {
        {
            let mut ctrl = self.shared.control.write().await;
            let advertised = ctrl.config.advertise_routes.clone();
            update_advertisements(&mut ctrl, advertised, enabled)?;
        }
        self.publish_advertisements().await;
        Ok(())
    }

    async fn publish_advertisements(&self) {
        self.shared.sync_fast_routes().await;
        if !self.shared.data.read().await.paused {
            maintenance_gossip_and_punch(&self.shared, &self.transport).await;
        }
    }

    /// Updates the requested Exit Node. System routing reconciles asynchronously.
    pub async fn set_exit_node(&self, target: Option<String>) -> Result<()> {
        {
            let mut ctrl = self.shared.control.write().await;
            let normalized = target
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(ref t) = normalized {
                let Some(peer_id) = ctrl.resolve_target(t) else {
                    return Err(anyhow!("unknown exit node '{t}'"));
                };
                if peer_id == ctrl.router.local_id() {
                    return Err(anyhow!("cannot select self as exit node"));
                }
                if !ctrl.router.is_exit_node(peer_id) {
                    return Err(anyhow!(
                        "node '{t}' is not advertising Exit Node capability (--advertise-exit-node)"
                    ));
                }
            }
            ctrl.persist_settings(|saved| saved.exit_node = normalized.clone())?;
            ctrl.config.exit_node = normalized.clone();
            ctrl.exit_node = normalized;
        }
        self.shared.sync_fast_routes().await;
        Ok(())
    }

    pub async fn status(&self) -> ControlResponse {
        let established_peers: HashSet<NodeId> = {
            let dp = self.shared.data.read().await;
            dp.peer_x25519_pubs
                .keys()
                .copied()
                .filter(|&id| self.shared.sessions.is_established(id))
                .collect()
        };

        let ctrl = self.shared.control.read().await;
        let (active_exit_node, exit_node_status) = self.shared.exit_status(&ctrl).await;
        let local_cert = ctrl.router.local_cert();
        let mut peers = Vec::new();

        for (&peer_id, adv) in ctrl.router.peers() {
            let route = ctrl.router.lookup_route(peer_id);
            let direct_link = ctrl.router.direct_link(peer_id);
            let path_names = route
                .map(|r| r.path.iter().map(|&id| ctrl.router.peer_name(id)).collect())
                .unwrap_or_default();
            let next_hop_name = route.map(|r| ctrl.router.peer_name(r.next_hop.next_peer_id()));
            let last_seen_secs_ago = ctrl
                .router
                .peer_last_heard(peer_id)
                .map(|t| t.elapsed().as_secs())
                .unwrap_or(u64::MAX);

            let (software_version, platform) = ctrl.node_info.metadata(peer_id);
            peers.push(PeerStatusInfo {
                software_version,
                platform,
                node_id: peer_id,
                name: adv.cert.name.clone(),
                virtual_ip: adv.cert.virtual_ip,
                is_relay: adv.cert.is_relay,
                direct_addr: direct_link.map(|d| d.addr),
                next_hop: next_hop_name,
                path: path_names,
                rtt_ms: direct_link
                    .map(|d| d.rtt_ms)
                    .or_else(|| route.map(|r| r.cost_ms)),
                session_established: established_peers.contains(&peer_id),
                last_seen_secs_ago,
                is_exit_node: ctrl.router.is_exit_node(peer_id),
                nat_type: ctrl.nat.peer_type(peer_id),
            });
        }
        peers.sort_by(|a, b| a.virtual_ip.cmp(&b.virtual_ip));

        let installed = self.shared.data.read().await.installed_subnets.clone();
        let subnet_routes = ctrl
            .router
            .subnet_routes()
            .iter()
            .filter_map(|sub| {
                let gw_cert = ctrl.router.lookup_peer_cert(sub.gateway_id)?;
                let gw_route = ctrl.router.lookup_route(sub.gateway_id)?;
                Some(SubnetRouteStatusInfo {
                    cidr: sub.cidr.clone(),
                    enabled: ctrl.subnet_enabled(sub.network, sub.prefix),
                    local_lan_conflict: hypha_nat::local_lan_overlaps_cidr(
                        sub.network,
                        sub.prefix,
                        Some(local_cert.virtual_ip),
                    ),
                    os_route_installed: installed.contains(&(sub.network, sub.prefix)),
                    gateway_name: gw_cert.name.clone(),
                    gateway_ip: gw_cert.virtual_ip,
                    direct: gw_route.next_hop.is_direct(),
                    rtt_ms: ctrl
                        .router
                        .direct_link(sub.gateway_id)
                        .map(|d| d.rtt_ms)
                        .unwrap_or(gw_route.cost_ms),
                })
            })
            .collect();

        let exit_nodes: Vec<String> = ctrl
            .router
            .exit_nodes()
            .into_iter()
            .map(|id| ctrl.router.peer_name(id))
            .collect();

        let (software_version, platform) = ctrl.node_info.metadata(local_cert.node_id);
        ControlResponse::Status {
            software_version,
            platform,
            daemon_version: Some(env!("CARGO_PKG_VERSION").into()),
            network_name: ctrl.config.network_name.clone(),
            self_id: local_cert.node_id,
            self_name: local_cert.name.clone(),
            self_ip: local_cert.virtual_ip,
            listen_addr: self.transport.local_addr(),
            external_addr: ctrl.puncher.external_addr(),
            is_relay: local_cert.is_relay,
            nat_type: ctrl.nat.local_type(),
            dns_domain: ctrl.config.dns_domain.clone(),
            peers,
            paused: ctrl.paused,
            accept_routes: ctrl.accept_routes,
            manage_system_routes: ctrl.config.manage_system_routes,
            tun_name: ctrl.tun_name.clone(),
            accept_routes_mode: Some(if !ctrl.accept_routes {
                hypha_protocol::AcceptRoutesMode::Off
            } else if ctrl.paused || !ctrl.readiness().tunnel_ready {
                hypha_protocol::AcceptRoutesMode::Unavailable
            } else if (self.shared.exit_routing == ExitRouting::System
                || self.shared.virtual_dns.is_some())
                && ctrl.config.manage_system_routes
            {
                hypha_protocol::AcceptRoutesMode::System
            } else {
                hypha_protocol::AcceptRoutesMode::TunnelOnly
            }),
            advertised_routes: ctrl.router.local_advertised_routes().to_vec(),
            advertise_exit_node: ctrl.config.advertise_exit_node,
            subnet_routes,
            api_addr: ctrl.api_bound_addr,
            active_exit_node,
            requested_exit_node: ctrl.exit_node.clone(),
            exit_node_status,
            exit_nodes,
            readiness: Some(ctrl.readiness()),
        }
    }

    pub async fn readiness(&self) -> NodeReadiness {
        self.shared.control.read().await.readiness()
    }

    pub async fn routes(&self) -> ControlResponse {
        let ctrl = self.shared.control.read().await;
        let mut routes = Vec::new();
        for (&dst_id, r) in ctrl.router.routes() {
            let Some(cert) = ctrl.router.lookup_peer_cert(dst_id) else {
                continue;
            };
            routes.push(RouteInfo {
                dst_id,
                dst_name: cert.name.clone(),
                dst_ip: cert.virtual_ip,
                next_hop_name: ctrl.router.peer_name(r.next_hop.next_peer_id()),
                direct: r.next_hop.is_direct(),
                cost_ms: r.cost_ms,
                path: r.path.iter().map(|&id| ctrl.router.peer_name(id)).collect(),
            });
        }
        routes.sort_by(|a, b| a.dst_ip.cmp(&b.dst_ip));
        ControlResponse::Routes { routes }
    }

    pub async fn create_invite(
        &self,
        name: String,
        requested_ip: Option<Ipv4Addr>,
        is_relay: bool,
        ttl_secs: u64,
    ) -> Result<(InviteToken, Ipv4Addr)> {
        self.create_invite_with_replacement(name, requested_ip, is_relay, ttl_secs, false)
            .await
    }

    pub async fn create_invite_with_replacement(
        &self,
        name: String,
        requested_ip: Option<Ipv4Addr>,
        is_relay: bool,
        ttl_secs: u64,
        replace: bool,
    ) -> Result<(InviteToken, Ipv4Addr)> {
        let mut ctrl = self.shared.control.write().await;
        let ca_secret = ctrl.ca_secret.ok_or_else(|| {
            anyhow!("this node does not hold the network CA signing key (use offline `hypha-ca`)")
        })?;
        let (base_ip, prefix) = parse_cidr(&ctrl.config.cidr)?;
        let now = now_unix_secs();
        ctrl.pending_invites
            .retain(|_, invite| invite.expires_at >= now);
        let reserved: HashSet<_> = ctrl
            .pending_invites
            .values()
            .filter(|invite| invite.redeemed.is_none())
            .map(|invite| invite.assigned_ip)
            .collect();
        if replace && requested_ip.is_none() {
            return Err(anyhow!(
                "replacing a device requires an explicit virtual IP"
            ));
        }
        if ttl_secs == 0 {
            return Err(anyhow!("invite TTL must be greater than zero"));
        }
        let name = name.trim().to_owned();
        if name.is_empty() {
            return Err(anyhow!("node name cannot be empty"));
        }
        let assigned_ip = match requested_ip {
            Some(ip) => {
                let mask = u32::MAX << (32 - prefix);
                let network = u32::from(base_ip) & mask;
                let host = u32::from(ip);
                if host <= network || host >= (network | !mask) {
                    return Err(anyhow!(
                        "{ip} is outside usable hosts in {}",
                        ctrl.config.cidr
                    ));
                }
                if ip == ctrl.router.local_cert().virtual_ip || reserved.contains(&ip) {
                    return Err(anyhow!("virtual IP {ip} is already in use or reserved"));
                }
                let occupied = ctrl.router.lookup_node_by_ip(ip).is_some();
                if occupied && !replace {
                    return Err(anyhow!(
                        "virtual IP {ip} is already assigned; use --replace to reissue it"
                    ));
                }
                if replace && !occupied {
                    return Err(anyhow!("no device is assigned virtual IP {ip}"));
                }
                ip
            }
            None => ctrl
                .router
                .allocate_unreserved_ip(base_ip, prefix, &reserved)
                .ok_or_else(|| anyhow!("CIDR address space exhausted"))?,
        };

        let mut bootstrap_addrs = ctrl.router.local_endpoints().to_vec();
        if let Some(ext) = ctrl.puncher.external_addr() {
            if !bootstrap_addrs.contains(&ext) {
                bootstrap_addrs.insert(0, ext);
            }
        }
        let local_addr = self.transport.local_addr();
        if !local_addr.ip().is_unspecified() && !bootstrap_addrs.contains(&local_addr) {
            bootstrap_addrs.push(local_addr);
        }
        let mut tcp_bootstrap_addrs = ctrl.config.tcp_public_endpoints.clone();
        if let Some(listener) = self.transport.tcp_listen_addr() {
            if !listener.ip().is_unspecified() {
                tcp_bootstrap_addrs.push(listener);
            } else {
                tcp_bootstrap_addrs.extend(
                    bootstrap_addrs
                        .iter()
                        .filter(|addr| addr.is_ipv4() == listener.is_ipv4())
                        .map(|addr| SocketAddr::new(addr.ip(), listener.port())),
                );
            }
        }
        tcp_bootstrap_addrs.sort_unstable();
        tcp_bootstrap_addrs.dedup();

        let (token, pending) = build_invite_token(
            ctrl.config.network_name.clone(),
            ctrl.config.cidr.clone(),
            &ca_secret,
            ctrl.ca_pub,
            ctrl.router.local_cert().clone(),
            bootstrap_addrs,
            tcp_bootstrap_addrs,
            name,
            assigned_ip,
            prefix,
            is_relay,
            ttl_secs,
            if replace {
                ctrl.router.lookup_node_by_ip(assigned_ip)
            } else {
                None
            },
        );
        ctrl.pending_invites.insert(pending.invite_id, pending);
        Ok((token, assigned_ip))
    }

    pub async fn ping_peer(&self, target: &str, count: u32) -> Result<Vec<PingResult>> {
        let dst_id = {
            let ctrl = self.shared.control.read().await;
            ctrl.resolve_target(target)
                .ok_or_else(|| anyhow!("unknown peer '{target}'"))?
        };
        execute_ping_by_id(&self.shared, &self.transport, dst_id, count).await
    }

    pub async fn ping_from(
        &self,
        from: Option<&str>,
        target: &str,
        count: u32,
    ) -> Result<Vec<PingResult>> {
        let (local_id, from_id, dst_id) = {
            let ctrl = self.shared.control.read().await;
            let local_id = ctrl.router.local_id();
            let from_id = match from {
                Some(f) if !f.trim().is_empty() => ctrl
                    .resolve_target(f)
                    .ok_or_else(|| anyhow!("unknown source node '{f}'"))?,
                _ => local_id,
            };
            let dst_id = ctrl
                .resolve_target(target)
                .ok_or_else(|| anyhow!("unknown destination node '{target}'"))?;
            (local_id, from_id, dst_id)
        };

        if from_id == local_id {
            return execute_ping_by_id(&self.shared, &self.transport, dst_id, count).await;
        }

        if from_id == dst_id {
            return Err(anyhow!("source and destination nodes are identical"));
        }

        let (wire, next_addr, req_id, rx) = {
            let mut ctrl = self.shared.control.write().await;
            let route = ctrl.router.lookup_route(from_id).cloned().ok_or_else(|| {
                anyhow!(
                    "no mesh route to source node '{}'",
                    ctrl.router.peer_name(from_id)
                )
            })?;
            ctrl.remote_ping_seq += 1;
            let req_id = ctrl.remote_ping_seq;
            let (tx, rx) = oneshot::channel();
            ctrl.pending_remote_pings.insert(req_id, tx);

            let req = RemotePingReqPayload {
                request_id: req_id,
                target_id: dst_id,
                count: count.clamp(1, 5),
            };
            let pkt = Packet::new(
                PacketHeader::new(MsgType::RemotePingReq, local_id, from_id, 0),
                bincode::serialize(&req)?,
            );
            (pkt.encode(), route.next_hop.addr(), req_id, rx)
        };

        let _ = self.transport.send_to(&wire, next_addr).await;

        let wait_timeout = Duration::from_secs((count as u64).saturating_mul(2).max(4) + 3);
        match tokio::time::timeout(wait_timeout, rx).await {
            Ok(Ok(Ok(results))) => Ok(results),
            Ok(Ok(Err(err_msg))) => Err(anyhow!("{err_msg}")),
            _ => {
                self.shared
                    .control
                    .write()
                    .await
                    .pending_remote_pings
                    .remove(&req_id);
                Err(anyhow!(
                    "remote ping timed out (target node may need to be updated to support RemotePing)"
                ))
            }
        }
    }

    /// Replace an application-owned TUN without touching the node's Noise sessions.
    pub async fn swap_tun(&self, new_tun: Arc<dyn TunDevice>) -> Result<()> {
        anyhow::ensure!(
            !new_tun.is_system() && self.shared.exit_routing == ExitRouting::TunnelOnly,
            "only application-owned TUNs can be replaced"
        );
        anyhow::ensure!(!*self.shutdown_tx.borrow(), "node is stopping");
        self.shared.data.write().await.tun_mtu = new_tun.mtu();
        {
            let mut control = self.shared.control.write().await;
            control.tun_name = new_tun.if_name();
            control.tunnel_ready = true;
        }
        self.tun.send_replace(Some(new_tun));
        Ok(())
    }

    /// Rebind the underlay and advertise fresh endpoints after a network handover.
    pub async fn notify_network_changed(&self, upstream_dns: Vec<IpAddr>) -> Result<()> {
        let _change = self.network_change.lock().await;
        if let Some(dns) = &self.shared.virtual_dns {
            dns.set_upstreams(upstream_dns);
        }
        self.transport.rebind().await?;
        {
            let mut ctrl = self.shared.control.write().await;
            ctrl.nat.reset_local();
            ctrl.puncher.reset_network();
            ctrl.udp_missed_probes.clear();
            ctrl.upnp_external_addr = None;
            let endpoints = ctrl.config.public_endpoints.clone();
            ctrl.router.set_local_endpoints(endpoints);
        }
        if !self.shared.data.read().await.paused {
            refresh_local_interfaces(&self.shared, &self.transport).await;
            send_stun_probes(&self.shared, &self.transport).await;
            maintenance_ping_and_prune(&self.shared, &self.transport, self.stale_link_timeout)
                .await;
            maintenance_gossip_and_punch(&self.shared, &self.transport).await;
        }
        Ok(())
    }

    pub async fn route_to(&self, dst_id: NodeId) -> Option<hypha_router::ComputedRoute> {
        self.shared
            .control
            .read()
            .await
            .router
            .lookup_route(dst_id)
            .cloned()
    }
}

fn update_advertisements(
    ctrl: &mut ControlPlaneState,
    mut routes: Vec<String>,
    advertise_exit: bool,
) -> Result<()> {
    ctrl.persist_settings(|saved| {
        saved.advertise_routes.clone_from(&routes);
        saved.advertise_exit_node = advertise_exit;
    })?;
    ctrl.config.advertise_routes.clone_from(&routes);
    ctrl.config.advertise_exit_node = advertise_exit;
    if advertise_exit {
        routes.push("0.0.0.0/0".into());
    }
    ctrl.router.set_local_advertised_routes(routes);
    Ok(())
}

fn decode_crl_payload(crl_b64: &str) -> Result<RevocationList> {
    use bincode::Options;
    let raw = STANDARD
        .decode(crl_b64.trim())
        .context("invalid CRL base64")?;
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(raw.len() as u64)
        .deserialize(&raw)
        .context("invalid serialized CRL")
}

async fn serve_ipc_client(stream: ControlStream, handle: HyphaNodeHandle) -> Result<()> {
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Ok(());
    }

    let req: ControlRequest = match serde_json::from_str(line.trim()) {
        Ok(r) => r,
        Err(e) => {
            let resp = ControlResponse::Error {
                message: format!("invalid control request: {e}"),
            };
            let mut out = serde_json::to_string(&resp)?;
            out.push('\n');
            write_half.write_all(out.as_bytes()).await?;
            return Ok(());
        }
    };

    let resp = handle.control(req).await;
    let mut out = serde_json::to_string(&resp)?;
    out.push('\n');
    write_half.write_all(out.as_bytes()).await?;
    write_half.flush().await?;
    Ok(())
}

impl HyphaNodeHandle {
    pub async fn control(&self, req: ControlRequest) -> ControlResponse {
        let handle = self;
        match req {
        ControlRequest::Status => handle.status().await,
        ControlRequest::Routes => handle.routes().await,
        ControlRequest::Ping { target, count } => match handle.ping_peer(&target, count).await {
            Ok(results) => ControlResponse::Ping { results },
            Err(e) => ControlResponse::Error {
                message: e.to_string(),
            },
        },
        ControlRequest::MeshSnapshot { from } => {
            match handle.control_snapshot(from.as_deref()).await {
                Ok(snapshot) => ControlResponse::MeshSnapshot(Box::new(snapshot)),
                Err(error) => ControlResponse::Error {
                    message: error.to_string(),
                },
            }
        }
        ControlRequest::MeshMatrix => match handle.control_matrix().await {
            Ok(matrix) => ControlResponse::MeshMatrix(matrix),
            Err(error) => ControlResponse::Error {
                message: error.to_string(),
            },
        },
        ControlRequest::RemotePing { from, to, count } => {
            if from.trim().is_empty() || to.trim().is_empty() {
                ControlResponse::Error {
                    message: "source and destination are required".into(),
                }
            } else {
                match handle.ping_from(Some(&from), &to, count.clamp(1, 5)).await {
                    Ok(results) => ControlResponse::RemotePing { from, to, results },
                    Err(error) => ControlResponse::Error {
                        message: error.to_string(),
                    },
                }
            }
        }
        ControlRequest::CreateInvite {
            name,
            ip,
            is_relay,
            ttl_secs,
            replace,
        } => match handle
            .create_invite_with_replacement(name, ip, is_relay, ttl_secs, replace)
            .await
        {
            Ok((token, assigned_ip)) => match token.to_token_string() {
                Ok(token_str) => ControlResponse::Invite {
                    token: token_str,
                    assigned_ip,
                    expires_at: token.expires_at,
                },
                Err(e) => ControlResponse::Error {
                    message: e.to_string(),
                },
            },
            Err(e) => ControlResponse::Error {
                message: e.to_string(),
            },
        },
        ControlRequest::SetPaused { paused } => {
            handle.set_paused(paused).await;
            ControlResponse::Ok {
                message: if paused {
                    "mesh disconnected (paused)".into()
                } else {
                    "mesh connected".into()
                },
            }
        }
        ControlRequest::SetAcceptRoutes { enabled } => {
            match handle.set_accept_routes(enabled).await {
                Ok(()) => ControlResponse::Ok {
                    message: if enabled && !handle.readiness().await.tunnel_ready {
                        "Accept Routes requested. The tunnel is unavailable.".into()
                    } else if enabled && !supports_system_routes() {
                        "Accept Routes requested. Only traffic already entering TUN can use remote subnets. System routes are not installed.".into()
                    } else {
                        format!("Accept Routes requested: {enabled}")
                    },
                },
                Err(e) => ControlResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        ControlRequest::SetManageSystemRoutes { enabled } => {
            match handle.set_manage_system_routes(enabled).await {
                Ok(()) => ControlResponse::Ok { message: format!("Automatic system routes requested: {enabled}") },
                Err(error) => ControlResponse::Error { message: error.to_string() },
            }
        }
        ControlRequest::SetSubnetRouteEnabled { cidr, enabled } => {
            match handle.set_subnet_route_enabled(&cidr, enabled).await {
                Ok(()) => ControlResponse::Ok { message: format!("Remote subnet {cidr} enabled: {enabled}") },
                Err(error) => ControlResponse::Error { message: error.to_string() },
            }
        }
        ControlRequest::SetAdvertiseRoutes { routes } => {
            match handle.set_advertise_routes(routes).await {
                Ok(()) => ControlResponse::Ok {
                    message: "advertise_routes updated".into(),
                },
                Err(e) => ControlResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        ControlRequest::SetAdvertiseExitNode { enabled } => {
            match handle.set_advertise_exit_node(enabled).await {
                Ok(()) => ControlResponse::Ok { message: format!("advertise_exit_node: {enabled}") },
                Err(error) => ControlResponse::Error { message: error.to_string() },
            }
        }
        ControlRequest::ApplyCrl { crl_b64 } => {
            let result = match decode_crl_payload(&crl_b64) {
                Ok(crl) => handle.apply_crl_checked(crl).await,
                Err(error) => Err(error),
            };
            match result {
                Ok(()) => ControlResponse::Ok { message: "CRL applied".into() },
                Err(error) => ControlResponse::Error { message: error.to_string() },
            }
        }
        ControlRequest::CrlStatus => handle.crl_status().await,
        ControlRequest::SetExitNode { target } => match handle.set_exit_node(target.clone()).await {
            Ok(()) => ControlResponse::Ok {
                message: match target.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(t) => format!(
                        "requested Exit Node '{t}'. Check `hyphactl status` for the routing state."
                    ),
                    None => {
                        "requested Exit Node shutdown. Check `hyphactl status` for the routing state."
                            .into()
                    }
                },
            },
            Err(e) => ControlResponse::Error {
                message: e.to_string(),
            },
        },
        ControlRequest::ApplyAcl { policy_b64 } => {
            match handle.apply_acl_policy_b64(&policy_b64).await {
                Ok(true) => {
                    let st = handle.acl_status();
                    ControlResponse::Ok {
                        message: format!(
                            "ACL policy applied (seq={}, mode={}, rules={})",
                            st.seq.unwrap_or(0),
                            st.mode.as_deref().unwrap_or("enforce"),
                            st.rule_count
                        ),
                    }
                }
                Ok(false) => ControlResponse::Ok {
                    message: "ACL policy already up-to-date (seq not newer)".into(),
                },
                Err(e) => ControlResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        ControlRequest::AclDetail => handle.shared.acl.detail(),
        ControlRequest::AclStatus => {
            let st = handle.acl_status();
            ControlResponse::AclStatus {
                seq: st.seq,
                mode: st.mode,
                default_action: st.default_action,
                rule_count: st.rule_count,
                allowed_packets: st.allowed_packets,
                denied_packets: st.denied_packets,
                spoof_dropped: st.spoof_dropped,
                conntrack_entries: st.conntrack_entries,
            }
        }
    }
    }
}
