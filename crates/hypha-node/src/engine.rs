use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use hypha_crypto::SessionManager;
use hypha_nat::{discover_local_endpoints, is_stun_packet, HolePuncher};
use hypha_protocol::{MsgType, NodeId, Packet, PacketHeader, PunchCoordPayload, HEADER_LEN};
use hypha_router::MeshRouter;
use hypha_transport::Transport;
use tokio::sync::{watch, Mutex, RwLock};
use tokio::task::JoinSet;

use crate::acl::AclEngine;
use crate::api::ApiServer;
use crate::config::{decode_cert_b64, now_unix_secs, NodeConfig};
use crate::controlplane::{
    handle_acl_sync, handle_gossip, handle_gossip_digest, handle_gossip_fetch, handle_ping,
    handle_pong, handle_punch_coord, handle_stun_response, maintenance_gossip_and_punch,
    maintenance_ping_and_prune, refresh_local_interfaces, send_stun_probes,
};
use crate::crl;
use crate::dataplane::{
    forward_multihop_packet, handle_data_packet, handle_handshake_init, handle_handshake_resp,
    handle_outbound_tun_packet, handle_session_reset,
};
use crate::dns::MiniDnsServer;
pub use crate::handle::HyphaNodeHandle;
use crate::handle::StopOutcome;
use crate::ipc::ControlListener;
use crate::ipc_dispatch::serve_ipc_client;
use crate::nat_status::{handle_nat_report, NatStatus};
use crate::node_info::{handle_node_info, NodeInfoState};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use crate::os_route::OsRouteInstaller;
use crate::os_route::{supports_system_routes, DesiredOsRoutes};
use crate::rpc::{handle_join_request, handle_remote_ping_req, handle_remote_ping_resp};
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
    roam_rx: tokio::sync::mpsc::Receiver<(NodeId, SocketAddr, SocketAddr)>,
    pub(crate) shared: SharedNode,
    transport: Arc<dyn Transport>,
    tun: Option<Arc<dyn TunDevice>>,
    options: NodeOptions,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    os_routes: Option<OsRouteInstaller>,
}

impl HyphaNode {
    pub fn new(
        config: NodeConfig,
        transport: Arc<dyn Transport>,
        tun: Option<Arc<dyn TunDevice>>,
        options: NodeOptions,
    ) -> Result<Self> {
        Self::new_with_profile(config, transport, tun, options, None)
    }

    pub(crate) fn new_with_profile(
        config: NodeConfig,
        transport: Arc<dyn Transport>,
        tun: Option<Arc<dyn TunDevice>>,
        options: NodeOptions,
        profile_routes: Option<crate::profile_routes::ProfileRoutes>,
    ) -> Result<Self> {
        let cert = config.cert()?;
        let ca_pub = config.ca_pub()?;
        let ca_secret = config.ca_secret()?;
        config.resolved_api_token()?;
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
            let mut discovered =
                discover_local_endpoints(bound_addr.port(), v6_port, Some(cert.virtual_ip));
            if let Some(registry) = &profile_routes {
                discovered.retain(|endpoint| match endpoint.ip() {
                    IpAddr::V4(ip) => !registry.contains_virtual_ip(ip),
                    IpAddr::V6(_) => true,
                });
            }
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

        let mut dp = DataPlaneState::new(cert.node_id, cert.virtual_ip, config.mtu);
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
            digest_peers: HashMap::new(),
            legacy_gossip: HashMap::new(),
            upnp_external_addr: None,
        };

        let (roam, roam_rx) = tokio::sync::mpsc::channel(64);
        let shared = SharedNode {
            data: Arc::new(arc_swap::ArcSwap::from_pointee(dp)),
            data_writer: Default::default(),
            roam,
            sessions,
            acl,
            traffic: Arc::new(AtomicTrafficCounters::new()),
            last_rehandshake: Arc::new(StdMutex::new(HashMap::new())),
            control: Arc::new(RwLock::new(ctrl)),
            route_publish: Arc::new(Mutex::new(())),
            os_routes: watch::channel(DesiredOsRoutes::default()).0,
            exit_routing,
            profile_routes,
            virtual_dns: options
                .virtual_dns
                .clone()
                .map(crate::virtual_dns::VirtualDns::new)
                .map(Arc::new),
        };

        Ok(Self {
            roam_rx,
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
            enable_stun: self.options.enable_stun,
            discover_local_interfaces: self.options.discover_local_interfaces,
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
                        result = listener.accept(), if clients.len() < 64 => {
                            match result {
                                Ok(stream) => {
                                    let h = h.clone();
                                    clients.spawn(async move { let _ = serve_ipc_client(stream, |req| async move { h.control(req).await }).await; });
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

        // Authenticated endpoint changes are applied outside the packet loops.
        {
            let shared = self.shared.clone();
            let mut roam = self.roam_rx;
            let mut rx = shutdown_rx.clone();
            tasks.spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        event = roam.recv() => {
                            let Some((peer, previous, address)) = event else { break };
                            let changed = {
                                let mut ctrl = shared.control.write().await;
                                !ctrl.paused
                                    && ctrl.router.direct_link(peer).is_some_and(|link| link.addr == previous)
                                    && ctrl.router.roam_direct_link(peer, address)
                            };
                            if changed {
                                shared.sync_fast_routes().await;
                            }
                        }
                    }
                }
            });
        }

        // 1. Transport ingress loop (dispatches hot-path Data/Forwarding vs cold-path Control/RPC)
        {
            let shared = self.shared.clone();
            let transport = self.transport.clone();
            let tun = handle.tun.subscribe();
            let mut rx = shutdown_rx.clone();
            tasks.spawn(async move {
                let mut buf = vec![0u8; 65535];
                let mut scratch = vec![0u8; 65535];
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
                            // Charge dispatch work even when transport and snapshot reads are ready.
                            tokio::task::consume_budget().await;
                            let tun = tun.borrow().clone();
                            dispatch_incoming_datagram(&shared, &transport, &tun, (&mut buf[..n], &mut scratch), from, via_tcp).await;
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
                let mut wire = vec![0u8; 65535];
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
                                    // Atomic route reads no longer charge Tokio's cooperative budget.
                                    tokio::task::consume_budget().await;
                                    handle_outbound_tun_packet(&shared, &transport, tun.as_ref(), &mut buf[..n], &mut wire).await;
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
            let network_change = handle.network_change.clone();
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
                            if !shared.data.load().paused {
                                maintenance_ping_and_prune(&shared, &transport, opts.stale_link_timeout).await;
                            }
                        }
                        _ = gossip_tick.tick() => {
                            if !shared.data.load().paused {
                                maintenance_gossip_and_punch(&shared, &transport).await;
                            }
                        }
                        _ = iface_tick.tick() => {
                            if !shared.data.load().paused {
                                if opts.discover_local_interfaces {
                                    let _change = network_change.lock().await;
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

        // Each supervised profile watches the same host interfaces and recovers independently.
        if self.options.discover_local_interfaces {
            tasks.spawn(crate::network_monitor::monitor(handle.clone()));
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
                        completion.send_replace(Some(StopOutcome::RouteCleanupFailed));
                        return;
                    }
                }
            }
            drop(tun);
            completion.send_replace(Some(if failed {
                StopOutcome::TaskFailed
            } else {
                StopOutcome::Clean
            }));
        });

        Ok(handle)
    }
}

async fn dispatch_incoming_datagram(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    tun: &Option<Arc<dyn TunDevice>>,
    (data, plain): (&mut [u8], &mut [u8]),
    from: SocketAddr,
    via_tcp: bool,
) {
    if is_stun_packet(data) {
        handle_stun_response(shared, transport, data, from).await;
        return;
    }

    let Ok(header) = PacketHeader::decode(data) else {
        return;
    };

    if header.msg_type == MsgType::JoinRequest {
        let packet = Packet::new(header, data[HEADER_LEN..].to_vec());
        handle_join_request(shared, transport, &packet, from).await;
        return;
    }

    if header.msg_type == MsgType::Data {
        // Charge decryption or relay work before selecting a route snapshot.
        tokio::task::consume_budget().await;
    }
    let dp = shared.data.load();
    if dp.paused {
        return;
    }
    if header.dst_id != 0 && header.dst_id != dp.local_id {
        let next_addr = dp
            .id_to_route
            .get(&header.dst_id)
            .map(|route| route.next_addr);
        drop(dp);
        forward_multihop_packet(transport, header, data, next_addr).await;
        return;
    }

    let payload = &data[HEADER_LEN..];
    if header.msg_type == MsgType::Data {
        handle_data_packet(shared, transport, tun, header, (payload, plain, &dp), from).await;
        return;
    }
    drop(dp);
    let packet = Packet::new(header, payload.to_vec());
    match header.msg_type {
        MsgType::Data => unreachable!(),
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
