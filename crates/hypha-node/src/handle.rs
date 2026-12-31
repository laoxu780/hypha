use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use hypha_protocol::{
    ControlResponse, GossipMessage, InviteToken, MsgType, NodeId, NodeReadiness, Packet,
    PacketHeader, PeerStatusInfo, PingResult, RemotePingReqPayload, RevocationList, RouteInfo,
    SignedAclPolicy, SubnetRouteStatusInfo,
};
use hypha_router::parse_ipv4_cidr;
use hypha_transport::Transport;
use tokio::sync::{oneshot, watch, Mutex};

use crate::acl::AclStatusSnapshot;
use crate::config::{now_unix_secs, parse_cidr};
use crate::controlplane::{
    broadcast_acl_policy, maintenance_gossip_and_punch, maintenance_ping_and_prune,
    refresh_local_interfaces, send_stun_probes,
};
use crate::crl;
use crate::matrix::MatrixCache;
use crate::onboarding::{build_invite_token, InviteTokenParams};
use crate::os_route::supports_system_routes;
use crate::rpc::execute_ping_by_id;
use crate::state::{ControlPlaneState, ExitRouting, SharedNode};
use crate::tun_dev::TunDevice;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopOutcome {
    Clean,
    TaskFailed,
    RouteCleanupFailed,
}

#[derive(Clone)]
pub struct HyphaNodeHandle {
    pub(crate) shared: SharedNode,
    pub(crate) transport: Arc<dyn Transport>,
    pub(crate) shutdown_tx: watch::Sender<bool>,
    pub(crate) stopped: watch::Sender<Option<StopOutcome>>,
    pub(crate) matrix: Arc<Mutex<Option<Arc<MatrixCache>>>>,
    pub(crate) stale_link_timeout: Duration,
    pub(crate) enable_stun: bool,
    pub(crate) discover_local_interfaces: bool,
    pub(crate) tun: watch::Sender<Option<Arc<dyn TunDevice>>>,
    pub(crate) network_change: Arc<Mutex<()>>,
}

impl HyphaNodeHandle {
    pub fn shutdown(&self) {
        self.shutdown_tx.send_replace(true);
    }

    /// Waits for node tasks, IPC and system routes to be cleaned up.
    pub async fn wait_stopped(&self) -> Result<()> {
        match self.stop_outcome().await? {
            StopOutcome::Clean => Ok(()),
            StopOutcome::TaskFailed => {
                Err(anyhow!("a node task stopped unexpectedly; see daemon logs"))
            }
            StopOutcome::RouteCleanupFailed => {
                Err(anyhow!("system route cleanup failed; see daemon logs"))
            }
        }
    }

    pub(crate) async fn stop_outcome(&self) -> Result<StopOutcome> {
        let mut stopped = self.stopped.subscribe();
        let result = stopped.wait_for(Option::is_some).await?;
        (*result).context("node shutdown did not report an outcome")
    }

    pub async fn local_id(&self) -> NodeId {
        self.shared.data.load().local_id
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

    pub(crate) async fn apply_crl_checked(&self, crl: RevocationList) -> Result<()> {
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

    pub async fn api_token(&self) -> Result<Option<String>> {
        Ok(self
            .shared
            .control
            .read()
            .await
            .config
            .resolved_api_token()?
            .filter(|t| !t.trim().is_empty()))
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
        self.shared.update_data(|dp| dp.paused = paused);
        self.shared.sync_fast_routes().await;
        if !paused {
            maintenance_ping_and_prune(&self.shared, &self.transport, self.stale_link_timeout)
                .await;
            maintenance_gossip_and_punch(&self.shared, &self.transport).await;
        }
    }

    pub(crate) async fn dns_records(&self) -> ControlResponse {
        let ctrl = self.shared.control.read().await;
        ControlResponse::DnsRecords {
            domain: ctrl.config.dns_domain.clone(),
            records: ctrl
                .config
                .dns_records
                .iter()
                .map(|(name, &ip)| (name.clone(), ip))
                .collect(),
        }
    }

    pub(crate) async fn set_dns_record(&self, name: &str, address: Option<Ipv4Addr>) -> Result<()> {
        let mut ctrl = self.shared.control.write().await;
        let name = hypha_config::dns_record_name(name, &ctrl.config.dns_domain)?;
        ctrl.persist_settings(|state, saved| {
            let mut saved = saved.clone();
            hypha_config::update_dns_record(&mut saved, &name, address);
            state.set_dns_records(saved.dns_records);
            Ok(())
        })?;
        hypha_config::update_dns_record(&mut ctrl.config, &name, address);
        Ok(())
    }

    /// Hot-toggles `--accept-routes` at runtime, installing or cleaning up OS kernel routes
    /// and persisting the setting to the runtime state file when `config_path` is configured.
    pub async fn set_accept_routes(&self, enabled: bool) -> Result<()> {
        {
            let mut ctrl = self.shared.control.write().await;
            if enabled {
                if let Some(registry) = &self.shared.profile_routes {
                    for route in ctrl
                        .router
                        .subnet_routes()
                        .iter()
                        .filter(|route| ctrl.subnet_enabled(route.network, route.prefix))
                    {
                        registry.check_remote(route.network, route.prefix, route.mask)?;
                    }
                }
            }
            ctrl.persist_settings(|state, _| {
                state.accept_routes = Some(enabled);
                Ok(())
            })?;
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
            ctrl.persist_settings(|state, _| {
                state.manage_system_routes = Some(enabled);
                Ok(())
            })?;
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
            if enabled {
                if let Some(registry) = &self.shared.profile_routes {
                    registry.check_remote(network, prefix, u32::MAX << (32 - prefix))?;
                }
            }
            if !enabled {
                disabled.push(format!("{network}/{prefix}"));
            }
            ctrl.persist_settings(|state, _| {
                state.disabled_subnet_routes = Some(disabled.clone());
                Ok(())
            })?;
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
            if let Some(registry) = &self.shared.profile_routes {
                registry.update_advertised(advertised, |advertised| {
                    update_advertisements(&mut ctrl, advertised, advertise_exit)
                })?;
            } else {
                update_advertisements(&mut ctrl, advertised, advertise_exit)?;
            }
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
        if !self.shared.data.load().paused {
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
            let persist = || {
                ctrl.persist_settings(|state, _| {
                    state.exit_node = Some(normalized.clone().map_or(
                        hypha_config::ExitNodeOverride::Clear,
                        hypha_config::ExitNodeOverride::Set,
                    ));
                    Ok(())
                })
            };
            if let Some(registry) = &self.shared.profile_routes {
                registry.update_exit(normalized.is_some(), persist)?;
            } else {
                persist()?;
            }
            ctrl.config.exit_node = normalized.clone();
            ctrl.exit_node = normalized;
        }
        self.shared.sync_fast_routes().await;
        Ok(())
    }

    pub async fn status(&self) -> ControlResponse {
        let established_peers: HashSet<NodeId> = {
            let dp = self.shared.data.load();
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

        let installed = self.shared.data.load().installed_subnets.clone();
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
                    conflicting_profile: self.shared.profile_routes.as_ref().and_then(|registry| {
                        registry.remote_conflict(sub.network, sub.prefix, sub.mask)
                    }),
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

        let (token, pending) = build_invite_token(InviteTokenParams {
            network_name: ctrl.config.network_name.clone(),
            cidr: ctrl.config.cidr.clone(),
            ca_secret: &ca_secret,
            ca_pub: ctrl.ca_pub,
            inviter_cert: ctrl.router.local_cert().clone(),
            bootstrap_addrs,
            tcp_bootstrap_addrs,
            node_name: name,
            assigned_ip,
            cidr_prefix: prefix,
            is_relay,
            ttl_secs,
            replaces: if replace {
                ctrl.router.lookup_node_by_ip(assigned_ip)
            } else {
                None
            },
        });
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
        self.shared.update_data(|dp| dp.tun_mtu = new_tun.mtu());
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
        self.recover_network(Some(upstream_dns)).await
    }

    pub(crate) async fn recover_network(&self, upstream_dns: Option<Vec<IpAddr>>) -> Result<()> {
        let _change = self.network_change.lock().await;
        if let (Some(dns), Some(upstreams)) = (&self.shared.virtual_dns, upstream_dns) {
            dns.set_upstreams(upstreams);
        }
        let rebound = self.transport.rebind().await;
        {
            let mut ctrl = self.shared.control.write().await;
            ctrl.router.clear_direct_links();
            ctrl.nat.reset_local();
            ctrl.puncher.reset_network();
            ctrl.udp_missed_probes.clear();
            let configured_tcp = ctrl.config.tcp_fallback.clone();
            for target in ctrl.automatic_tcp_fallback.drain() {
                if !configured_tcp.contains(&target) {
                    self.transport.set_tcp_fallback(target, false);
                }
            }
            ctrl.upnp_external_addr = None;
            let endpoints = ctrl.config.public_endpoints.clone();
            ctrl.router.set_local_endpoints(endpoints);
        }
        self.shared.sync_fast_routes().await;
        rebound?;
        if !self.shared.data.load().paused {
            if self.discover_local_interfaces {
                refresh_local_interfaces(&self.shared, &self.transport).await;
            }
            if self.enable_stun {
                send_stun_probes(&self.shared, &self.transport).await;
            }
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
    ctrl.persist_settings(|state, _| {
        state.advertise_routes = Some(routes.clone());
        state.advertise_exit_node = Some(advertise_exit);
        Ok(())
    })?;
    ctrl.config.advertise_routes.clone_from(&routes);
    ctrl.config.advertise_exit_node = advertise_exit;
    if advertise_exit {
        routes.push("0.0.0.0/0".into());
    }
    ctrl.router.set_local_advertised_routes(routes);
    Ok(())
}
