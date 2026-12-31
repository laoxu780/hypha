use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use hypha_protocol::{
    JoinRequestEnvelope, JoinResponseEnvelope, MsgType, NodeId, Packet, PacketHeader, PingPayload,
    PingResult, RemotePingReqPayload, RemotePingRespPayload,
};
use hypha_transport::Transport;
use tokio::sync::oneshot;

use crate::config::{now_unix_ms, now_unix_secs};
use crate::onboarding::{fulfill_join_request, reject_join_request, RedeemedInvite};
use crate::state::{PendingPingWaiter, SharedNode};

pub(crate) async fn execute_ping_by_id(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    dst_id: NodeId,
    count: u32,
) -> Result<Vec<PingResult>> {
    let (dst_name, dst_ip, is_local) = {
        let ctrl = shared.control.read().await;
        let cert = ctrl
            .router
            .lookup_peer_cert(dst_id)
            .ok_or_else(|| anyhow!("peer certificate missing for node {dst_id:08x}"))?;
        (
            cert.name.clone(),
            cert.virtual_ip,
            dst_id == ctrl.router.local_id(),
        )
    };

    if is_local {
        return Ok((1..=count)
            .map(|seq| PingResult {
                target_name: dst_name.clone(),
                target_ip: dst_ip,
                seq,
                // No network round trip is involved in a local daemon check.
                rtt_ms: Some(0.),
                via_relay: false,
                path: vec![dst_name.clone()],
            })
            .collect());
    }

    let mut results = Vec::new();
    for seq_idx in 1..=count {
        let (wire, next_addr, path_names, rx) = {
            let mut ctrl = shared.control.write().await;
            let Some(route) = ctrl.router.lookup_route(dst_id).cloned() else {
                results.push(PingResult {
                    target_name: dst_name.clone(),
                    target_ip: dst_ip,
                    seq: seq_idx,
                    rtt_ms: None,
                    via_relay: false,
                    path: vec![],
                });
                continue;
            };
            let path_names: Vec<String> = route
                .path
                .iter()
                .map(|&id| ctrl.router.peer_name(id))
                .collect();
            ctrl.ping_seq += 1;
            let seq = ctrl.ping_seq;
            let (tx, rx) = oneshot::channel();
            ctrl.pending_pings.insert(
                seq,
                PendingPingWaiter {
                    tx,
                    sent_at: Instant::now(),
                },
            );
            let payload = PingPayload {
                seq,
                sent_at_ms: now_unix_ms(),
                is_punch_probe: false,
            };
            let pkt = Packet::new(
                PacketHeader::new(MsgType::Ping, ctrl.router.local_id(), dst_id, 0),
                bincode::serialize(&payload)?,
            );
            (pkt.encode(), route.next_hop.addr(), path_names, rx)
        };

        let _ = transport.send_to(&wire, next_addr).await;

        match tokio::time::timeout(Duration::from_secs(2), rx).await {
            Ok(Ok((rtt_ms, via_relay))) => {
                results.push(PingResult {
                    target_name: dst_name.clone(),
                    target_ip: dst_ip,
                    seq: seq_idx,
                    rtt_ms: Some(rtt_ms),
                    via_relay,
                    path: path_names,
                });
            }
            _ => {
                results.push(PingResult {
                    target_name: dst_name.clone(),
                    target_ip: dst_ip,
                    seq: seq_idx,
                    rtt_ms: None,
                    via_relay: false,
                    path: path_names,
                });
            }
        }
        if seq_idx < count {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }
    Ok(results)
}

pub(crate) async fn handle_remote_ping_req(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    packet: Packet,
    from: SocketAddr,
) {
    let Ok(req) = bincode::deserialize::<RemotePingReqPayload>(&packet.payload) else {
        return;
    };
    let requester_id = packet.header.src_id;
    let (local_id, authorized) = {
        let ctrl = shared.control.read().await;
        (
            ctrl.router.local_id(),
            ctrl.router.lookup_peer_cert(requester_id).is_some()
                && !ctrl.router.is_revoked(requester_id),
        )
    };
    if !authorized {
        return;
    }
    if !shared.acl.check_control_access(requester_id, 8081) {
        tracing::warn!(
            requester_id,
            "ACL denied RemotePingReq from unauthorized peer"
        );
        return;
    }

    let sh = shared.clone();
    let tr = transport.clone();
    let relayed = packet.header.is_relayed();
    tokio::spawn(async move {
        let count = req.count.clamp(1, 5);
        let resp_payload = match execute_ping_by_id(&sh, &tr, req.target_id, count).await {
            Ok(results) => RemotePingRespPayload {
                request_id: req.request_id,
                results,
                error: None,
            },
            Err(e) => RemotePingRespPayload {
                request_id: req.request_id,
                results: Vec::new(),
                error: Some(e.to_string()),
            },
        };
        let reply_addr = {
            let ctrl = sh.control.read().await;
            if !relayed {
                from
            } else if let Some(r) = ctrl.router.lookup_route(requester_id) {
                r.next_hop.addr()
            } else {
                from
            }
        };
        if let Ok(bytes) = bincode::serialize(&resp_payload) {
            let resp_pkt = Packet::new(
                PacketHeader::new(MsgType::RemotePingResp, local_id, requester_id, 0),
                bytes,
            );
            let _ = tr.send_to(&resp_pkt.encode(), reply_addr).await;
        }
    });
}

pub(crate) async fn handle_remote_ping_resp(shared: &SharedNode, packet: Packet) {
    let Ok(resp) = bincode::deserialize::<RemotePingRespPayload>(&packet.payload) else {
        return;
    };
    let mut ctrl = shared.control.write().await;
    if let Some(tx) = ctrl.pending_remote_pings.remove(&resp.request_id) {
        match resp.error {
            Some(err) => {
                let _ = tx.send(Err(err));
            }
            None => {
                let _ = tx.send(Ok(resp.results));
            }
        }
    }
}

pub(crate) async fn handle_join_request(
    shared: &SharedNode,
    transport: &Arc<dyn Transport>,
    packet: &Packet,
    from: SocketAddr,
) {
    let Ok(envelope) = bincode::deserialize::<JoinRequestEnvelope>(&packet.payload) else {
        return;
    };

    let (response_wire, onboarded) = {
        let mut ctrl = shared.control.write().await;
        let Some(ca_secret) = ctrl.ca_secret else {
            return;
        };
        let Some(pending) = ctrl.pending_invites.get(&envelope.invite_id) else {
            tracing::warn!(
                invite_id = envelope.invite_id,
                "unknown or already used invite"
            );
            return;
        };
        let now = now_unix_secs();
        if pending.expires_at < now {
            (
                rejection_wire(
                    ctrl.router.local_id(),
                    pending,
                    &envelope,
                    "invite token expired",
                ),
                false,
            )
        } else if let Some(redeemed) = &pending.redeemed {
            let wire = if redeemed.request == envelope.ciphertext {
                Some(redeemed.response.clone())
            } else {
                rejection_wire(
                    ctrl.router.local_id(),
                    pending,
                    &envelope,
                    "invite token already redeemed; request a new invitation",
                )
            };
            (wire, false)
        } else {
            let occupant = ctrl.router.lookup_node_by_ip(pending.assigned_ip);
            let ip_conflict = occupant != pending.replaces;
            let issued_at = occupant
                .and_then(|id| ctrl.router.lookup_peer_cert(id))
                .map_or(now, |cert| now.max(cert.issued_at.saturating_add(1)));
            let known_peers: Vec<_> = ctrl
                .router
                .peers()
                .values()
                .filter(|p| !p.signature.is_empty() && Some(p.cert.node_id) != pending.replaces)
                .cloned()
                .collect();

            match fulfill_join_request(
                &ca_secret,
                ctrl.ca_pub,
                &ctrl.config.network_name,
                &ctrl.config.cidr,
                &ctrl.config.dns_domain,
                pending,
                &envelope,
                known_peers,
                ip_conflict,
                issued_at,
            ) {
                Ok((new_cert, resp_env)) => {
                    let onboarded = new_cert.is_some();
                    if let Some(cert) = new_cert {
                        let (name, ip) = (cert.name.clone(), cert.virtual_ip);
                        if !ctrl.router.upsert_peer_cert(cert, vec![from], now) {
                            tracing::warn!(%ip, "could not register invited node certificate");
                            return;
                        }
                        if occupant.is_some() {
                            ctrl.router.recompute_routes();
                        }
                        tracing::info!(node = %name, %ip, %from, "onboarded new peer via invite token");
                    }
                    let Some(wire) = join_response_wire(ctrl.router.local_id(), &resp_env) else {
                        return;
                    };
                    if let Some(invite) = ctrl.pending_invites.get_mut(&envelope.invite_id) {
                        invite.redeemed = Some(RedeemedInvite {
                            request: envelope.ciphertext,
                            response: wire.clone(),
                        });
                    }
                    (Some(wire), onboarded)
                }
                Err(e) => {
                    tracing::warn!(error = %e, "failed to fulfill join request");
                    (None, false)
                }
            }
        }
    };

    if onboarded {
        shared.sync_fast_routes().await;
    }
    if let Some(wire) = response_wire {
        let _ = transport.send_to(&wire, from).await;
    }
}

fn rejection_wire(
    id: NodeId,
    pending: &crate::onboarding::PendingInvite,
    envelope: &JoinRequestEnvelope,
    reason: &str,
) -> Option<Vec<u8>> {
    let response = reject_join_request(pending, envelope, reason).ok()?;
    join_response_wire(id, &response)
}

fn join_response_wire(id: NodeId, response: &JoinResponseEnvelope) -> Option<Vec<u8>> {
    Some(
        Packet::new(
            PacketHeader::new(MsgType::JoinResponse, id, 0, 0),
            bincode::serialize(response).ok()?,
        )
        .encode(),
    )
}
