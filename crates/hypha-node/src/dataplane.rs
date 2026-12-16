use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hypha_crypto::{verify_session_reset, CryptoError, EncryptOutcome};
use hypha_protocol::{MsgType, NodeId, Packet, PacketHeader, SessionResetPayload};
use hypha_transport::Transport;

use crate::config::now_unix_secs;
use crate::controlplane::initiate_hole_punch;
use crate::state::{DataPlaneState, ExitRouting, SharedNode};
use crate::tcp_mss::clamp_ipv4_tcp_mss;
use crate::tun_dev::{parse_ipv4_dst, TunDevice};

/// Hot-path TUN egress:
/// - Acquires ONLY `shared.data.read().await` (zero global write lock contention!)
/// - Evaluates ACL + registers outbound Stateful Conntrack entry
/// - Clamps TCP SYN MSS to avoid PMTUD black holes
/// - Encrypts using per-peer sharded Noise IK (`shared.sessions`)
/// - Updates lock-free atomic traffic counters (`shared.traffic`)
pub(crate) async fn handle_outbound_tun_packet(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    tun: &dyn TunDevice,
    ip_packet: &[u8],
) {
    let Some(dst_ip) = parse_ipv4_dst(ip_packet) else {
        return;
    };

    let dp = shared.data.read().await;
    if dst_ip == dp.local_ip {
        // Some point-to-point interfaces route their own address into the TUN.
        // Reinject it for local delivery, before considering mesh or exit routes.
        drop(dp);
        if let Err(error) = tun.send(ip_packet).await {
            tracing::debug!(%dst_ip, %error, "could not deliver local TUN packet");
        }
        return;
    }
    if dp.paused {
        return;
    }
    let Some((route, is_exit)) = dp.lookup_route_for_ip(dst_ip) else {
        tracing::trace!(%dst_ip, "no mesh or subnet route for destination IP");
        return;
    };
    let Some(&peer_pub) = dp.peer_x25519_pubs.get(&route.dst_id) else {
        return;
    };
    let local_id = dp.local_id;
    let max_mss = dp.tun_mtu.saturating_sub(40);

    // ACL Egress pre-check + Stateful Conntrack outbound registration
    if !shared.acl.check_egress(ip_packet, route.dst_id, is_exit) {
        return;
    }

    // Only allocate a mutable copy for TCP SYN packets (protocol == 6 and SYN bit set)
    let mut clamped_buf;
    let payload_ref: &[u8] = if ip_packet.len() >= 40 && ip_packet[9] == 6 && {
        let ihl = ((ip_packet[0] & 0x0F) as usize) * 4;
        ihl >= 20 && ip_packet.len() > ihl + 13 && (ip_packet[ihl + 13] & 0x02) != 0
    } {
        clamped_buf = ip_packet.to_vec();
        clamp_ipv4_tcp_mss(&mut clamped_buf, max_mss);
        &clamped_buf
    } else {
        ip_packet
    };

    let dst_id = route.dst_id;
    let (wire_opt, payload_len) =
        match shared
            .sessions
            .encrypt_or_queue(dst_id, &peer_pub, payload_ref)
        {
            Ok(EncryptOutcome::Encrypted {
                session_id,
                ciphertext,
            }) => {
                let pkt = Packet::new(
                    PacketHeader::new(MsgType::Data, local_id, dst_id, session_id),
                    ciphertext,
                );
                (Some(pkt.encode()), payload_ref.len())
            }
            Ok(EncryptOutcome::NeedHandshake {
                session_id,
                init_payload,
            }) => {
                let pkt = Packet::new(
                    PacketHeader::new(MsgType::HandshakeInit, local_id, dst_id, session_id),
                    init_payload,
                );
                (Some(pkt.encode()), 0)
            }
            Ok(EncryptOutcome::Queued) => (None, 0),
            Err(e) => {
                tracing::warn!(dst_id, error = %e, "failed to encrypt outbound TUN packet");
                (None, 0)
            }
        };
    // Handshake completion revalidates queued packets under the same routing lock.
    drop(dp);

    if let Some(wire) = wire_opt {
        send_and_record_payload(
            shared,
            transport,
            route.next_addr,
            &wire,
            dst_id,
            payload_len,
        )
        .await;
    }

    // Relay-first, Upgrade-to-Direct: trigger background UDP hole punching off the data-plane lock!
    if !route.direct {
        let should_punch = shared.control.read().await.puncher.should_initiate(dst_id);
        if should_punch {
            initiate_hole_punch(shared, transport, dst_id).await;
        }
    }
}

async fn send_and_record_payload(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    addr: SocketAddr,
    wire: &[u8],
    peer: NodeId,
    payload_len: usize,
) {
    if transport
        .send_to(wire, addr)
        .await
        .is_ok_and(|sent| sent == wire.len())
        && payload_len != 0
    {
        shared.traffic.record_tx(peer, payload_len as u64);
    }
}

/// Hot-path multi-hop Mesh forwarding: inspects only `dst_id` and `ttl` under `data.read()`,
/// never contending with control-plane locks and never decrypting end-to-end payloads.
pub(crate) async fn forward_multihop_packet(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    mut packet: Packet,
) {
    if packet.header.ttl <= 1 {
        tracing::debug!(
            src = packet.header.src_id,
            dst = packet.header.dst_id,
            "dropped packet with expired TTL"
        );
        return;
    }
    packet.header.ttl -= 1;
    packet.header.mark_relayed();

    let next_addr = {
        let dp = shared.data.read().await;
        dp.id_to_route
            .get(&packet.header.dst_id)
            .map(|r| r.next_addr)
    };
    if let Some(addr) = next_addr {
        let _ = transport.send_to(&packet.encode(), addr).await;
    }
}

/// Hot-path Noise Data ingress:
/// - Acquires ONLY `shared.data.read().await` in steady state (write lock only on rare endpoint roaming!)
/// - Decrypts via per-peer sharded `SessionManager` (with `previous` grace slot for zero-drop Rekey)
/// - Handles empty Noise Keepalive frames silently without touching TUN
/// - Enforces Zero-Trust Ingress ACL + Anti-Spoofing + Stateful Conntrack before TUN delivery
/// - Starts an authenticated Noise IK handshake on stale session detection
pub(crate) async fn handle_data_packet(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    tun: &Option<Arc<dyn TunDevice>>,
    packet: Packet,
    from: SocketAddr,
) {
    let src_id = packet.header.src_id;
    let is_relayed = packet.header.is_relayed();

    let res = shared
        .sessions
        .decrypt(src_id, packet.header.session_id, &packet.payload);

    match res {
        Ok(mut ip_pkt) => {
            // Check if direct peer roamed to a new IP/port (read-lock fast check first!)
            let (max_mss, need_roam) = {
                let dp = shared.data.read().await;
                let roamed = !is_relayed
                    && dp
                        .id_to_route
                        .get(&src_id)
                        .map(|r| r.direct && r.next_addr != from)
                        .unwrap_or(false);
                (dp.tun_mtu.saturating_sub(40), roamed)
            };

            if need_roam {
                // Check the new underlay endpoint before activating the system exit fallback.
                if shared.exit_routing != ExitRouting::TunnelOnly {
                    let changed = shared
                        .control
                        .write()
                        .await
                        .router
                        .roam_direct_link(src_id, from);
                    if changed {
                        shared.sync_fast_routes().await;
                    }
                } else {
                    let did_roam = shared.data.write().await.roam_peer_endpoint(src_id, from);
                    if did_roam {
                        shared
                            .control
                            .write()
                            .await
                            .router
                            .roam_direct_link(src_id, from);
                    }
                }
            }

            // Empty Noise plaintext = authenticated Keepalive frame (NAT pinhole & liveness only)
            if ip_pkt.is_empty() {
                tracing::trace!(src_id, "received authenticated Noise keepalive");
                return;
            }

            // Zero-Trust Ingress ACL + Anti-Spoofing + Stateful Conntrack enforcement
            if !shared.acl.check_ingress(src_id, &ip_pkt) {
                return;
            }

            clamp_ipv4_tcp_mss(&mut ip_pkt, max_mss);
            if let Some(tun_dev) = tun {
                if tun_dev
                    .send(&ip_pkt)
                    .await
                    .is_ok_and(|sent| sent == ip_pkt.len())
                {
                    shared.traffic.record_rx(src_id, ip_pkt.len() as u64);
                }
            }
        }
        Err(CryptoError::NoSession(_)) | Err(CryptoError::SessionMismatch { .. }) => {
            let allow = {
                let mut map = shared.last_rehandshake.lock().unwrap();
                let ok = map
                    .get(&src_id)
                    .map(|t| t.elapsed() >= Duration::from_secs(1))
                    .unwrap_or(true);
                if ok {
                    map.insert(src_id, Instant::now());
                }
                ok
            };
            if allow {
                let (local_id, peer_pub_opt, reply_addr) = {
                    let dp = shared.data.read().await;
                    let reply = if !is_relayed {
                        from
                    } else if let Some(route) = dp.id_to_route.get(&src_id) {
                        route.next_addr
                    } else {
                        from
                    };
                    (
                        dp.local_id,
                        dp.peer_x25519_pubs.get(&src_id).copied(),
                        reply,
                    )
                };

                // A verified HandshakeInit replaces the stale session at the peer. Sending a
                // SessionReset as well makes older peers start a competing handshake.
                if let Some(peer_pub) = peer_pub_opt {
                    if let Ok(Some((new_sid, init_payload))) =
                        shared.sessions.try_initiate_handshake(src_id, &peer_pub)
                    {
                        let init_pkt = Packet::new(
                            PacketHeader::new(MsgType::HandshakeInit, local_id, src_id, new_sid),
                            init_payload,
                        );
                        tracing::info!(
                            src_id,
                            stale_sid = packet.header.session_id,
                            "stale Noise session detected; initiated re-handshake"
                        );
                        let _ = transport.send_to(&init_pkt.encode(), reply_addr).await;
                    }
                }
            }
        }
        Err(e) => {
            tracing::debug!(src = src_id, error = %e, "failed to decrypt incoming Data packet");
        }
    }
}

/// Handles a cryptographically signed `SessionReset` from a peer that restarted or lost session state,
/// clearing only the matching stale `session_id` and immediately rebuilding a fresh 1-RTT Noise tunnel.
pub(crate) async fn handle_session_reset(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    packet: Packet,
    from: SocketAddr,
) {
    let Ok(reset) = bincode::deserialize::<SessionResetPayload>(&packet.payload) else {
        return;
    };
    let src_id = packet.header.src_id;
    if reset.sender_id != src_id {
        return;
    }
    let now = now_unix_secs();
    if now.abs_diff(reset.timestamp) > 60 {
        return;
    }

    let (local_id, ed_pub, x_pub, reply_addr) = {
        let dp = shared.data.read().await;
        if dp.paused {
            return;
        }
        let Some(&ed_pub) = dp.peer_ed25519_pubs.get(&src_id) else {
            return;
        };
        let Some(&x_pub) = dp.peer_x25519_pubs.get(&src_id) else {
            return;
        };
        let reply = if !packet.header.is_relayed() {
            from
        } else if let Some(route) = dp.id_to_route.get(&src_id) {
            route.next_addr
        } else {
            from
        };
        (dp.local_id, ed_pub, x_pub, reply)
    };

    if verify_session_reset(&ed_pub, &reset).is_err() {
        tracing::warn!(
            src_id,
            "rejected forged SessionReset with invalid signature"
        );
        return;
    }

    if shared
        .sessions
        .handle_session_reset(src_id, reset.unknown_session_id)
    {
        if let Ok(Some((new_sid, init_payload))) =
            shared.sessions.try_initiate_handshake(src_id, &x_pub)
        {
            let init_pkt = Packet::new(
                PacketHeader::new(MsgType::HandshakeInit, local_id, src_id, new_sid),
                init_payload,
            );
            tracing::info!(
                src_id,
                cleared_sid = reset.unknown_session_id,
                "accepted verified SessionReset; re-establishing Noise session in 1-RTT"
            );
            let _ = transport.send_to(&init_pkt.encode(), reply_addr).await;
        }
    }
}

pub(crate) async fn handle_handshake_init(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    packet: Packet,
    from: SocketAddr,
) {
    let src_id = packet.header.src_id;
    let dp = shared.data.read().await;
    let (local_id, expected_pub, reply_addr) = {
        if dp.paused {
            return;
        }
        let Some(&expected_pub) = dp.peer_x25519_pubs.get(&src_id) else {
            tracing::warn!(
                src_id,
                "ignoring HandshakeInit from unknown or revoked peer"
            );
            return;
        };
        let reply = if !packet.header.is_relayed() {
            from
        } else if let Some(route) = dp.id_to_route.get(&src_id) {
            route.next_addr
        } else {
            from
        };
        (dp.local_id, expected_pub, reply)
    };

    revalidate_pending_packets(shared, &dp, src_id);
    let data_addr = dp
        .id_to_route
        .get(&src_id)
        .map_or(reply_addr, |route| route.next_addr);
    let mut outbound = Vec::new();
    match shared.sessions.handle_handshake_init(
        src_id,
        &expected_pub,
        packet.header.session_id,
        &packet.payload,
    ) {
        Ok((resp_payload, flushed)) => {
            let resp_pkt = Packet::new(
                PacketHeader::new(
                    MsgType::HandshakeResp,
                    local_id,
                    src_id,
                    packet.header.session_id,
                ),
                resp_payload,
            );
            outbound.push((resp_pkt.encode(), reply_addr, 0));

            for (sid, ct) in flushed {
                let nbytes = ct.len().saturating_sub(24);
                let data_pkt =
                    Packet::new(PacketHeader::new(MsgType::Data, local_id, src_id, sid), ct);
                outbound.push((data_pkt.encode(), data_addr, nbytes));
            }
        }
        Err(CryptoError::SimultaneousHandshake) => {}
        Err(e) => {
            tracing::warn!(src_id, error = %e, "HandshakeInit rejected");
        }
    }
    drop(dp);

    for (wire, addr, nbytes) in outbound {
        send_and_record_payload(shared, transport, addr, &wire, src_id, nbytes).await;
    }
}

pub(crate) async fn handle_handshake_resp(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    packet: Packet,
    from: SocketAddr,
) {
    let src_id = packet.header.src_id;
    let dp = shared.data.read().await;
    if dp.paused || !dp.peer_x25519_pubs.contains_key(&src_id) {
        return;
    }
    let local_id = dp.local_id;
    let data_addr = dp
        .id_to_route
        .get(&src_id)
        .map_or(from, |route| route.next_addr);

    revalidate_pending_packets(shared, &dp, src_id);
    let mut outbound = Vec::new();
    match shared
        .sessions
        .handle_handshake_resp(src_id, packet.header.session_id, &packet.payload)
    {
        Ok(flushed) => {
            for (sid, ct) in flushed {
                let nbytes = ct.len().saturating_sub(24);
                let data_pkt =
                    Packet::new(PacketHeader::new(MsgType::Data, local_id, src_id, sid), ct);
                outbound.push((data_pkt.encode(), data_addr, nbytes));
            }
        }
        Err(e) => {
            tracing::warn!(src_id, error = %e, "HandshakeResp failed");
        }
    }
    drop(dp);

    for (wire, addr, nbytes) in outbound {
        send_and_record_payload(shared, transport, addr, &wire, src_id, nbytes).await;
    }
}

fn revalidate_pending_packets(shared: &SharedNode, dp: &DataPlaneState, peer: NodeId) {
    // A Noise handshake can finish after a route or policy changed while the packet waited.
    shared.sessions.retain_pending_packets(peer, |packet| {
        parse_ipv4_dst(packet)
            .and_then(|ip| dp.lookup_route_for_ip(ip))
            .is_some_and(|(route, is_exit)| {
                route.dst_id == peer && (!is_exit || shared.acl.permits_exit_egress(packet, peer))
            })
    });
}
