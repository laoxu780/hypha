use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hypha_nat::{
    build_binding_request, discover_and_map_port, is_fake_ip_v4, new_transaction_id,
    parse_binding_response,
};
use hypha_protocol::{
    GossipDigestPayload, GossipFetchPayload, GossipMessage, MsgType, NodeId, Packet, PacketHeader,
    PingPayload, PongPayload, PunchCoordPayload, SignedAclPolicy,
};
use hypha_transport::Transport;
use tokio::net::lookup_host;

use crate::config::{now_unix_ms, now_unix_secs};
use crate::crl;
use crate::nat_status::{publish_nat_report, send_cached_nat_reports, PROBE_TIMEOUT};
use crate::node_info::{publish_node_info, send_cached_node_info};
use crate::state::SharedNode;

/// Number of consecutive missed UDP ping probes to a relay before automatically failing over to TCP.
const AUTO_TCP_FALLBACK_MISSES: u32 = 3;

pub(crate) async fn handle_stun_response(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    data: &[u8],
    from: SocketAddr,
) {
    if let SocketAddr::V4(v4) = from {
        if is_fake_ip_v4(*v4.ip()) {
            tracing::debug!(%from, "ignoring STUN response from Fake-IP proxy range");
            return;
        }
    }
    let Some(tx_id) = data.get(8..20).and_then(|id| id.try_into().ok()) else {
        return;
    };
    let Ok(ext_addr) = parse_binding_response(data, Some(&tx_id)) else {
        return;
    };
    let mut ctrl = shared.control.write().await;
    if !ctrl
        .nat
        .stun_requests
        .get(&tx_id)
        .is_some_and(|&(target, sent)| target == from && sent.elapsed() <= PROBE_TIMEOUT)
    {
        return;
    }
    ctrl.nat.stun_requests.remove(&tx_id);
    ctrl.nat.observe_mapping(from, ext_addr);
    if ctrl.puncher.update_external_addr(ext_addr) {
        tracing::info!(%ext_addr, "discovered external NAT endpoint via STUN");
        ctrl.router.add_local_endpoint(ext_addr);
    }
    drop(ctrl);
    publish_nat_report(shared, transport).await;
}

pub(crate) async fn handle_gossip(shared: &SharedNode, packet: Packet) {
    // 3-tier backwards-compatible deserialization for seamless zero-downtime rolling upgrades:
    // v3 (advertisements + crl + subnets) -> v2 (advertisements + crl) -> v1 (advertisements only).
    let mut msg = if let Ok(m) = bincode::deserialize::<GossipMessage>(&packet.payload) {
        m
    } else if let Ok((advertisements, crl)) = bincode::deserialize::<(
        Vec<hypha_protocol::PeerAdvertisement>,
        Option<hypha_protocol::RevocationList>,
    )>(&packet.payload)
    {
        GossipMessage {
            advertisements,
            crl,
            subnets: Vec::new(),
        }
    } else if let Ok(advertisements) =
        bincode::deserialize::<Vec<hypha_protocol::PeerAdvertisement>>(&packet.payload)
    {
        GossipMessage {
            advertisements,
            crl: None,
            subnets: Vec::new(),
        }
    } else {
        return;
    };
    let updated = {
        let mut ctrl = shared.control.write().await;
        let mut revoked = false;
        if let Some(crl) = msg.crl.take().filter(|crl| {
            ctrl.router
                .crl()
                .is_none_or(|current| crl.seq > current.seq)
        }) {
            let ca_pub = ctrl.ca_pub;
            let path = crl::store_path(ctrl.config_path.as_ref(), &ca_pub);
            match crl::apply(&mut ctrl.router, &ca_pub, path.as_deref(), crl) {
                Ok(()) => revoked = true,
                Err(error) => tracing::warn!(%error, "could not apply gossiped Mesh CRL"),
            }
        }
        usize::from(revoked) + ctrl.router.ingest_gossip(msg, now_unix_secs())
    };
    if updated > 0 {
        tracing::debug!(
            src = packet.header.src_id,
            updated,
            "ingested Gossip updates and synced fast route table"
        );
        shared.sync_fast_routes().await;
    }
}

/// P1 Gossip Digest handler: compares remote `(NodeId, seq)` digest against local state and
/// sends a compact `GossipFetch` ONLY if the remote peer has strictly newer entries.
pub(crate) async fn handle_gossip_digest(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    packet: Packet,
    from: SocketAddr,
) {
    let Ok(digest) = bincode::deserialize::<GossipDigestPayload>(&packet.payload) else {
        return;
    };
    let src_id = packet.header.src_id;
    let local_acl_seq = shared.acl.current_seq();

    let fetch_wire = {
        let mut ctrl = shared.control.write().await;
        if ctrl.router.is_revoked(src_id) {
            return;
        }
        if !packet.header.is_relayed()
            && ctrl
                .router
                .direct_link(src_id)
                .is_some_and(|link| link.addr == from)
        {
            ctrl.digest_peers.insert(src_id, from);
        }
        let fetch = ctrl.router.diff_gossip_digest(&digest, local_acl_seq);
        if fetch.is_empty() {
            return;
        }
        let local_id = ctrl.router.local_id();
        bincode::serialize(&fetch).ok().map(|payload| {
            Packet::new(
                PacketHeader::new(MsgType::GossipFetch, local_id, src_id, 0),
                payload,
            )
            .encode()
        })
    };

    if let Some(wire) = fetch_wire {
        let _ = transport.send_to(&wire, from).await;
    }
}

/// P1 Selective Gossip Fetch handler: replies with ONLY the requested peer/subnet/CRL chunks
/// (MTU-safe <= 1050 bytes each) plus `AclSync` if the requester wants a newer ACL policy.
pub(crate) async fn handle_gossip_fetch(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    packet: Packet,
    from: SocketAddr,
) {
    let Ok(req) = bincode::deserialize::<GossipFetchPayload>(&packet.payload) else {
        return;
    };
    let src_id = packet.header.src_id;

    let (local_id, gossip_wires) = {
        let mut ctrl = shared.control.write().await;
        if ctrl.router.is_revoked(src_id) {
            return;
        }
        let local_id = ctrl.router.local_id();
        let chunks = ctrl
            .router
            .build_gossip_chunks_for_fetch(&req, now_unix_secs(), 1050);
        let wires: Vec<Vec<u8>> = chunks
            .iter()
            .filter_map(|g| bincode::serialize(g).ok())
            .map(|payload| {
                Packet::new(
                    PacketHeader::new(MsgType::Gossip, local_id, src_id, 0),
                    payload,
                )
                .encode()
            })
            .collect();
        (local_id, wires)
    };

    for wire in gossip_wires {
        let _ = transport.send_to(&wire, from).await;
    }

    let is_direct = !packet.header.is_relayed()
        && shared
            .control
            .read()
            .await
            .router
            .direct_link(src_id)
            .is_some_and(|link| link.addr == from);
    if is_direct && !req.want_peers.is_empty() {
        send_cached_node_info(shared, transport, (src_id, from), Some(&req.want_peers)).await;
        send_cached_nat_reports(shared, transport, (src_id, from), Some(&req.want_peers)).await;
    }

    if req.want_acl {
        if let Some(signed_acl) = shared.acl.signed_policy() {
            if let Ok(payload) = bincode::serialize(&signed_acl) {
                let pkt = Packet::new(
                    PacketHeader::new(MsgType::AclSync, local_id, src_id, 0),
                    payload,
                );
                let _ = transport.send_to(&pkt.encode(), from).await;
            }
        }
    }
}

/// Decentralized ACL synchronization handler: verifies CA signature & monotonic `seq`,
/// persists the policy for its signing CA and floods it to all other direct peers.
pub(crate) async fn handle_acl_sync(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    packet: Packet,
) {
    let Ok(signed) = bincode::deserialize::<SignedAclPolicy>(&packet.payload) else {
        return;
    };
    let src_id = packet.header.src_id;
    let (ca_pub, persist_path) = {
        let ctrl = shared.control.read().await;
        if ctrl.router.is_revoked(src_id) {
            return;
        }
        (
            ctrl.ca_pub,
            SharedNode::acl_persist_path(ctrl.config_path.as_ref(), &ctrl.ca_pub),
        )
    };

    match shared
        .acl
        .ingest_signed_policy(signed.clone(), &ca_pub, persist_path.as_deref())
    {
        Ok(true) => {
            broadcast_acl_policy(shared, transport, &signed, Some(src_id)).await;
        }
        Ok(false) => {}
        Err(e) => {
            tracing::warn!(src_id, error = %e, "rejected unverified AclSync policy");
        }
    }
}

/// Pushes a verified `SignedAclPolicy` immediately to all direct peers (except `exclude_peer`).
pub(crate) async fn broadcast_acl_policy(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    signed: &SignedAclPolicy,
    exclude_peer: Option<NodeId>,
) {
    let Ok(payload) = bincode::serialize(signed) else {
        return;
    };
    let targets: Vec<(NodeId, SocketAddr)> = {
        let ctrl = shared.control.read().await;
        let local_id = ctrl.router.local_id();
        let _ = local_id;
        ctrl.router
            .direct_links()
            .iter()
            .filter(|(&id, _)| Some(id) != exclude_peer)
            .map(|(&id, link)| (id, link.addr))
            .collect()
    };
    let local_id = shared.data.load().local_id;
    for (peer_id, addr) in targets {
        let pkt = Packet::new(
            PacketHeader::new(MsgType::AclSync, local_id, peer_id, 0),
            payload.clone(),
        );
        let _ = transport.send_to(&pkt.encode(), addr).await;
    }
}

pub(crate) async fn handle_ping(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    packet: Packet,
    from: SocketAddr,
    via_tcp: bool,
) {
    let Ok(ping) = bincode::deserialize::<PingPayload>(&packet.payload) else {
        return;
    };
    let (local_id, reply_target, send_reverse_probe) = {
        let ctrl = shared.control.read().await;
        let local_id = ctrl.router.local_id();
        let src_id = packet.header.src_id;
        if ctrl.router.is_revoked(src_id) {
            return;
        }
        if !packet.header.is_relayed() {
            // Never promote a peer to `direct_link` on a one-way inbound Ping!
            // Reply with Pong and send a reverse Ping so direct links are confirmed on round-trip Pong.
            let send_reverse_probe = ctrl.router.direct_link(src_id).is_none()
                && ctrl.router.lookup_peer_cert(src_id).is_some();
            (local_id, from, send_reverse_probe)
        } else if let Some(route) = ctrl.router.lookup_route(src_id) {
            (local_id, route.next_hop.addr(), false)
        } else {
            (local_id, from, false)
        }
    };

    let pong = PongPayload {
        seq: ping.seq,
        sent_at_ms: ping.sent_at_ms,
        observed_addr: from,
        is_punch_probe: ping.is_punch_probe,
    };
    if let Ok(payload) = bincode::serialize(&pong) {
        let resp = Packet::new(
            PacketHeader::new(MsgType::Pong, local_id, packet.header.src_id, 0),
            payload,
        );
        let wire = resp.encode();
        if !via_tcp && !packet.header.is_relayed() {
            let _ = transport.send_udp(&wire, reply_target).await;
        } else {
            let _ = transport.send_to(&wire, reply_target).await;
        }
    }
    if send_reverse_probe {
        send_direct_probe(
            shared,
            transport,
            packet.header.src_id,
            from,
            ping.is_punch_probe,
        )
        .await;
    }
}

pub(crate) async fn handle_pong(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    packet: Packet,
    from: SocketAddr,
    via_tcp: bool,
) {
    let received_at_ms = now_unix_ms();
    let Ok(pong) = bincode::deserialize::<PongPayload>(&packet.payload) else {
        return;
    };
    let (routes_changed, new_direct) = {
        let mut ctrl = shared.control.write().await;
        let src_id = packet.header.src_id;
        if ctrl.router.is_revoked(src_id) {
            return;
        }
        let had_link = ctrl.router.direct_link(src_id).is_some();
        let rtt_ms = received_at_ms.saturating_sub(pong.sent_at_ms).max(1) as u32;
        let via_relay = packet.header.is_relayed();
        let mut changed = false;

        if !via_relay {
            if !via_tcp
                && ctrl
                    .nat
                    .observe_pong(pong.seq, src_id, from, pong.observed_addr)
            {
                ctrl.udp_missed_probes.remove(&from);
                if ctrl.automatic_tcp_fallback.remove(&from) {
                    transport.set_tcp_fallback(from, false);
                    tracing::info!(%from, "UDP probes to relay recovered; disabling automatic TCP fallback");
                }
            }
            let was_direct = ctrl
                .router
                .lookup_route(src_id)
                .map(|r| r.next_hop.is_direct())
                .unwrap_or(false);
            changed = ctrl
                .router
                .record_direct_link(src_id, from, rtt_ms, pong.is_punch_probe);
            if !was_direct && pong.is_punch_probe {
                tracing::info!(
                    peer = %ctrl.router.peer_name(src_id),
                    %from,
                    rtt_ms,
                    "UDP hole punch succeeded! Upgraded route from Relay -> Direct P2P"
                );
            }
            if ctrl.puncher.update_external_addr(pong.observed_addr) {
                ctrl.router.add_local_endpoint(pong.observed_addr);
            }
        }

        if let Some(waiter) = ctrl.pending_pings.remove(&pong.seq) {
            let elapsed_ms = waiter.sent_at.elapsed().as_secs_f64() * 1000.0;
            let _ = waiter.tx.send((elapsed_ms, via_relay));
        }
        (
            changed,
            !had_link && ctrl.router.direct_link(src_id).is_some(),
        )
    };

    if routes_changed {
        shared.sync_fast_routes().await;
    }
    if new_direct {
        publish_node_info(shared, transport).await;
        let target = (packet.header.src_id, from);
        send_cached_node_info(shared, transport, target, None).await;
        send_cached_nat_reports(shared, transport, target, None).await;
    }
    if !via_tcp && !packet.header.is_relayed() {
        publish_nat_report(shared, transport).await;
    }
}

async fn send_direct_probe(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    peer_id: NodeId,
    endpoint: SocketAddr,
    is_punch_probe: bool,
) {
    let (local_id, seq) = {
        let mut ctrl = shared.control.write().await;
        ctrl.ping_seq += 1;
        (ctrl.router.local_id(), ctrl.ping_seq)
    };
    // Stamp each datagram separately so a retry never includes the earlier send's delay.
    let ping = PingPayload {
        seq,
        sent_at_ms: now_unix_ms(),
        is_punch_probe,
    };
    if let Ok(payload) = bincode::serialize(&ping) {
        let packet = Packet::new(
            PacketHeader::new(MsgType::Ping, local_id, peer_id, 0),
            payload,
        );
        let _ = transport.send_to(&packet.encode(), endpoint).await;
    }
}

pub(crate) async fn initiate_hole_punch(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    peer_id: NodeId,
) {
    let (coord_wire, relay_addr, direct_probes) = {
        let mut ctrl = shared.control.write().await;
        let Some(route) = ctrl.router.lookup_route(peer_id).cloned() else {
            return;
        };
        if route.next_hop.is_direct() {
            return;
        }
        let nonce = ctrl.puncher.record_attempt(peer_id);
        let candidates = ctrl
            .puncher
            .gather_candidates(ctrl.router.local_endpoints(), transport.local_addr());
        let local_id = ctrl.router.local_id();
        let coord = PunchCoordPayload {
            requester_id: local_id,
            endpoints: candidates,
            nonce,
            is_reply: false,
        };
        let coord_pkt = Packet::new(
            PacketHeader::new(MsgType::PunchCoord, local_id, peer_id, 0),
            bincode::serialize(&coord).unwrap_or_default(),
        );

        (
            coord_pkt.encode(),
            route.next_hop.addr(),
            ctrl.router.peer_endpoints(peer_id),
        )
    };

    let _ = transport.send_to(&coord_wire, relay_addr).await;
    for endpoint in direct_probes {
        send_direct_probe(shared, transport, peer_id, endpoint, true).await;
    }
}

pub(crate) async fn handle_punch_coord(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    peer_id: NodeId,
    coord: PunchCoordPayload,
) {
    let reply = if !coord.is_reply {
        let ctrl = shared.control.read().await;
        ctrl.router.lookup_route(peer_id).map(|route| {
            let local_id = ctrl.router.local_id();
            let candidates = ctrl
                .puncher
                .gather_candidates(ctrl.router.local_endpoints(), transport.local_addr());
            let resp_coord = PunchCoordPayload {
                requester_id: local_id,
                endpoints: candidates,
                nonce: coord.nonce,
                is_reply: true,
            };
            let pkt = Packet::new(
                PacketHeader::new(MsgType::PunchCoord, local_id, peer_id, 0),
                bincode::serialize(&resp_coord).unwrap_or_default(),
            );
            (pkt.encode(), route.next_hop.addr())
        })
    } else {
        None
    };

    if let Some((wire, via)) = reply {
        let _ = transport.send_to(&wire, via).await;
    }

    for round in 0..2 {
        if round > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        for &endpoint in &coord.endpoints {
            send_direct_probe(shared, transport, peer_id, endpoint, true).await;
        }
    }
}

pub(crate) async fn maintenance_ping_and_prune(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    stale_timeout: Duration,
) {
    let (pruned_any, udp_probes, tcp_probes) = {
        let mut ctrl = shared.control.write().await;
        let now = now_unix_secs();
        ctrl.pending_invites
            .retain(|_, invite| invite.expires_at >= now);
        ctrl.nat.expire();
        let removed = ctrl.router.prune_stale_links(stale_timeout);
        ctrl.prune_node_info();

        let local_id = ctrl.router.local_id();
        let peer_ids: Vec<NodeId> = ctrl.router.peers().keys().copied().collect();
        let mut udp_probes = Vec::new();
        let mut tcp_probes = Vec::new();

        for peer_id in peer_ids {
            let is_direct = ctrl.router.direct_link(peer_id).is_some();
            let is_relay = ctrl
                .router
                .lookup_peer_cert(peer_id)
                .map(|c| c.is_relay)
                .unwrap_or(false);
            if !is_direct && !is_relay {
                continue;
            }
            let mut endpoints = ctrl.router.peer_endpoints(peer_id);
            if let Some(link) = ctrl.router.direct_link(peer_id) {
                endpoints.retain(|ep| *ep == link.addr || ctrl.automatic_tcp_fallback.contains(ep));
            }
            for ep in endpoints {
                if is_relay && !is_direct && !transport.is_tcp_fallback(ep) {
                    let misses = ctrl.udp_missed_probes.entry(ep).or_insert(0);
                    *misses = misses.saturating_add(1);
                    if *misses >= AUTO_TCP_FALLBACK_MISSES {
                        tracing::info!(%ep, "UDP probes to relay timed out; activating automatic TCP fallback");
                        transport.set_tcp_fallback(ep, true);
                        ctrl.automatic_tcp_fallback.insert(ep);
                    }
                }
                let use_tcp = transport.is_tcp_fallback(ep);
                let probe_udp = !use_tcp || ctrl.automatic_tcp_fallback.contains(&ep);
                let probe_tcp = use_tcp
                    && ctrl
                        .router
                        .direct_link(peer_id)
                        .is_none_or(|link| ep == link.addr);
                let mut next_probe = || {
                    ctrl.ping_seq += 1;
                    let seq = ctrl.ping_seq;
                    let ping = PingPayload {
                        seq,
                        sent_at_ms: now_unix_ms(),
                        is_punch_probe: false,
                    };
                    let payload = bincode::serialize(&ping).ok()?;
                    let packet = Packet::new(
                        PacketHeader::new(MsgType::Ping, local_id, peer_id, 0),
                        payload,
                    );
                    Some((seq, packet.encode()))
                };
                if probe_tcp {
                    if let Some((_, wire)) = next_probe() {
                        tcp_probes.push((wire, ep));
                    }
                }
                if probe_udp {
                    if let Some((seq, wire)) = next_probe() {
                        ctrl.nat.track_ping(seq, peer_id, ep);
                        udp_probes.push((wire, ep));
                    }
                }
            }
        }
        (!removed.is_empty(), udp_probes, tcp_probes)
    };

    if pruned_any {
        shared.sync_fast_routes().await;
    }
    for (wire, ep) in udp_probes {
        let _ = transport.send_udp(&wire, ep).await;
    }
    for (wire, ep) in tcp_probes {
        if transport.is_tcp_fallback(ep) {
            let _ = transport.send_to(&wire, ep).await;
        }
    }

    publish_nat_report(shared, transport).await;
    publish_node_info(shared, transport).await;

    // P0 Noise lifecycle maintenance: background zero-drop Rekey, Keepalive, and expired-slot pruning
    maintenance_noise_sessions(shared, transport).await;
}

/// Executes periodic Noise IK session hygiene:
/// 1. Initiates background zero-drop Rekey (`HandshakeInit`) for sessions > 120s (old session stays live!)
/// 2. Sends authenticated empty Keepalive `Data` frames for idle sessions (> 25s) to preserve NAT mappings
/// 3. Prunes hard-expired sessions (> 180s) and aged `previous` grace slots
pub(crate) async fn maintenance_noise_sessions(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
) {
    shared.sessions.prune_expired_sessions();

    let rekey_peers = shared.sessions.peers_needing_rekey();
    let keepalive_peers = shared.sessions.peers_needing_keepalive();
    if rekey_peers.is_empty() && keepalive_peers.is_empty() {
        return;
    }

    let mut outbound: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
    {
        let dp = shared.data.load();
        if dp.paused {
            return;
        }
        let local_id = dp.local_id;

        for peer_id in rekey_peers {
            let (Some(&peer_pub), Some(route)) = (
                dp.peer_x25519_pubs.get(&peer_id),
                dp.id_to_route.get(&peer_id),
            ) else {
                continue;
            };
            if let Ok(Some((new_sid, init_payload))) =
                shared.sessions.try_initiate_handshake(peer_id, &peer_pub)
            {
                let pkt = Packet::new(
                    PacketHeader::new(MsgType::HandshakeInit, local_id, peer_id, new_sid),
                    init_payload,
                );
                tracing::debug!(peer_id, new_sid, "initiated zero-drop periodic Noise Rekey");
                outbound.push((pkt.encode(), route.next_addr));
            }
        }

        for peer_id in keepalive_peers {
            let Some(route) = dp.id_to_route.get(&peer_id) else {
                continue;
            };
            if let Ok(Some((sid, ct))) = shared.sessions.encrypt_keepalive(peer_id) {
                let pkt = Packet::new(PacketHeader::new(MsgType::Data, local_id, peer_id, sid), ct);
                outbound.push((pkt.encode(), route.next_addr));
            }
        }
    }

    for (wire, addr) in outbound {
        let _ = transport.send_to(&wire, addr).await;
    }
}

pub(crate) async fn maintenance_gossip_and_punch(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
) {
    let acl_seq = shared.acl.current_seq();

    let (gossip_sends, relay_peers_to_punch) = {
        let mut ctrl = shared.control.write().await;
        let local_id = ctrl.router.local_id();
        let links: Vec<_> = ctrl
            .router
            .direct_links()
            .iter()
            .map(|(&id, link)| (id, link.addr))
            .collect();
        let ctrl = &mut *ctrl;
        ctrl.digest_peers.retain(|id, addr| {
            ctrl.router
                .direct_link(*id)
                .is_some_and(|link| link.addr == *addr)
        });
        ctrl.legacy_gossip.retain(|id, (addr, _)| {
            ctrl.router
                .direct_link(*id)
                .is_some_and(|link| link.addr == *addr)
        });

        let digest_payload = bincode::serialize(&ctrl.router.build_gossip_digest(acl_seq)).ok();
        let mut sends = Vec::new();
        let mut legacy_payloads = None;
        for (peer_id, addr) in links {
            if let Some(ref payload) = digest_payload {
                let pkt = Packet::new(
                    PacketHeader::new(MsgType::GossipDigest, local_id, peer_id, 0),
                    payload.clone(),
                );
                sends.push((pkt.encode(), addr));
            }
            if ctrl.digest_peers.contains_key(&peer_id)
                || ctrl
                    .legacy_gossip
                    .get(&peer_id)
                    .is_some_and(|(_, sent)| sent.elapsed() < Duration::from_secs(60))
            {
                continue;
            }
            let payloads: &Vec<Vec<u8>> = legacy_payloads.get_or_insert_with(|| {
                ctrl.router
                    .build_gossip_chunks(now_unix_secs(), 1050)
                    .iter()
                    .filter_map(|chunk| bincode::serialize(chunk).ok())
                    .collect()
            });
            for payload in payloads {
                let pkt = Packet::new(
                    PacketHeader::new(MsgType::Gossip, local_id, peer_id, 0),
                    payload.clone(),
                );
                sends.push((pkt.encode(), addr));
            }
            ctrl.legacy_gossip.insert(peer_id, (addr, Instant::now()));
        }

        let mut punch_candidates = Vec::new();
        for (&dst_id, route) in ctrl.router.routes() {
            if !route.next_hop.is_direct() && ctrl.puncher.should_initiate(dst_id) {
                punch_candidates.push(dst_id);
            }
        }

        (sends, punch_candidates)
    };

    for (wire, addr) in gossip_sends {
        let _ = transport.send_to(&wire, addr).await;
    }
    for peer_id in relay_peers_to_punch {
        initiate_hole_punch(shared, transport, peer_id).await;
    }
}

pub(crate) async fn refresh_local_interfaces(shared: &SharedNode, transport: &Arc<dyn Transport>) {
    let Ok(addresses) = crate::network_monitor::snapshot(shared).await else {
        return;
    };
    let (upnp_enabled, is_relay, local_v4_lan, v4_port) = {
        let mut ctrl = shared.control.write().await;
        let bound = transport.local_addr();
        let v4_port = bound.port();
        let v6_port = transport.local_v6_addr().map(|a| a.port());
        let discovered = hypha_nat::endpoints_for_addresses(&addresses, v4_port, v6_port);
        ctrl.nat.set_local_endpoints(bound, &discovered);
        let local_v4_lan = discovered.iter().find_map(|ep| match ep.ip() {
            IpAddr::V4(ip) if ip.is_private() => Some(ip),
            _ => None,
        });
        let mut advertised = ctrl.config.public_endpoints.clone();
        for endpoint in discovered
            .into_iter()
            .chain(ctrl.upnp_external_addr)
            .chain(ctrl.puncher.external_addr())
            .chain(
                (!bound.ip().is_unspecified()
                    && (bound.ip().is_loopback() || addresses.contains(&bound.ip())))
                .then_some(bound),
            )
        {
            if !advertised.contains(&endpoint) {
                advertised.push(endpoint);
            }
        }
        ctrl.router.set_local_endpoints(advertised);
        (
            ctrl.config.upnp_enabled,
            ctrl.router.local_cert().is_relay,
            local_v4_lan,
            v4_port,
        )
    };

    // P0 Best-effort NAT-PMP / UPnP-IGD port mapping off the async runtime thread
    if upnp_enabled && !is_relay {
        if let Some(lan_v4) = local_v4_lan {
            let mapped =
                tokio::task::spawn_blocking(move || discover_and_map_port(lan_v4, v4_port, 3600))
                    .await
                    .ok()
                    .flatten();

            if let Some(res) = mapped {
                let mut ctrl = shared.control.write().await;
                let changed = ctrl.upnp_external_addr != Some(res.external_addr);
                ctrl.upnp_external_addr = Some(res.external_addr);
                ctrl.puncher.update_external_addr(res.external_addr);
                ctrl.router.add_local_endpoint(res.external_addr);
                if changed {
                    tracing::info!(
                        protocol = res.protocol,
                        external_addr = %res.external_addr,
                        lease_secs = res.lease_secs,
                        "automatic NAT port mapping succeeded"
                    );
                }
            }
        }
    }
}

pub(crate) async fn send_stun_probes(shared: &SharedNode, transport: &Arc<dyn Transport>) {
    let servers = shared.control.read().await.config.stun_servers.clone();
    let mut probed = HashSet::new();
    for server in servers {
        if let Ok(addrs) = lookup_host(&server).await {
            let eligible = addrs.into_iter().find(|addr| {
                matches!(addr, SocketAddr::V4(v4) if !is_fake_ip_v4(*v4.ip()))
                    && !probed.contains(&addr.ip())
                    && !transport.is_tcp_fallback(*addr)
            });
            if let Some(addr) = eligible {
                probed.insert(addr.ip());
                let tx_id = new_transaction_id();
                let req = build_binding_request(tx_id);
                {
                    let mut ctrl = shared.control.write().await;
                    ctrl.nat.stun_requests.insert(tx_id, (addr, Instant::now()));
                }
                let _ = transport.send_to(&req, addr).await;
                if probed.len() == 4 {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HyphaNode, NodeConfig, NodeOptions, DEFAULT_CIDR};
    use hypha_transport::{NatBehavior, SimNetwork};

    #[tokio::test]
    async fn punch_retry_has_its_own_sequence_and_send_timestamp() {
        let network = SimNetwork::new();
        let local_addr = "192.0.2.1:51820".parse().unwrap();
        let peer_addr = "192.0.2.2:51820".parse().unwrap();
        let transport: Arc<dyn Transport> = network.add_node(local_addr, NatBehavior::Public);
        let peer = network.add_node(peer_addr, NatBehavior::Public);
        let config = NodeConfig::init_network(
            "testmesh".into(),
            "local".into(),
            DEFAULT_CIDR.into(),
            local_addr,
            Vec::new(),
            false,
            None,
        )
        .unwrap();
        let node = HyphaNode::new(
            config,
            transport.clone(),
            None,
            NodeOptions::fast_for_tests(),
        )
        .unwrap();
        let peer_id = 2;
        let coord = PunchCoordPayload {
            requester_id: peer_id,
            endpoints: vec![peer_addr],
            nonce: 1,
            is_reply: true,
        };
        handle_punch_coord(&node.shared, &transport, peer_id, coord).await;

        let mut probes = Vec::new();
        let mut buf = [0; 128];
        for _ in 0..2 {
            let (len, from) =
                tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            let packet = Packet::decode(&buf[..len]).unwrap();
            assert_eq!(from, local_addr);
            assert_eq!(packet.header.msg_type, MsgType::Ping);
            assert_eq!(packet.header.dst_id, peer_id);
            let ping: PingPayload = bincode::deserialize(&packet.payload).unwrap();
            assert!(ping.is_punch_probe);
            probes.push(ping);
        }
        assert_ne!(probes[0].seq, probes[1].seq);
        assert!(probes[1].sent_at_ms.saturating_sub(probes[0].sent_at_ms) >= 20);
    }
}
