use std::collections::BTreeSet;
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use hypha_config::{
    default_stun_servers, encode_cert_b64, normalize_dns_domain, now_unix_secs,
    BootstrapPeerConfig, NodeConfig, DEFAULT_DNS_DOMAIN, DEFAULT_MTU,
};
use hypha_crypto::{
    decrypt_with_secret, encrypt_with_secret, generate_ed25519_keypair, generate_x25519_keypair,
    verify_invite_token, verify_node_cert,
};
use hypha_protocol::{
    InviteToken, JoinNetworkSettings, JoinRequestEnvelope, JoinRequestPayload,
    JoinResponseEnvelope, JoinResponsePayload, MsgType, Packet, PacketHeader,
};
use hypha_transport::{TcpFallbackTransport, Transport};
use tokio::task::JoinSet;

/// Join using the invite's UDP and TCP endpoints, plus optional explicit TCP relays.
pub async fn join_network(
    token: &InviteToken,
    listen_addr: SocketAddr,
    override_name: Option<String>,
    tcp_fallback: Vec<SocketAddr>,
) -> Result<NodeConfig> {
    verify_join_invite(token)?;
    let mut endpoints = tcp_fallback;
    endpoints.extend(token.tcp_bootstrap_addrs.iter().copied());
    endpoints.sort_unstable();
    endpoints.dedup();
    let transport = Arc::new(TcpFallbackTransport::bind(listen_addr, None, Vec::new()).await?);
    let result = perform_join_to(
        token,
        listen_addr,
        transport.clone(),
        override_name,
        &endpoints,
        Some(transport.clone()),
    )
    .await;
    transport.request_shutdown();
    transport.wait_shutdown().await;
    result
}

/// Executes the zero-config `hyphactl join <token>` onboarding handshake against the inviter.
pub async fn perform_join(
    token: &InviteToken,
    listen_addr: SocketAddr,
    transport: Arc<dyn Transport>,
    override_name: Option<String>,
) -> Result<NodeConfig> {
    verify_join_invite(token)?;
    perform_join_to(
        token,
        listen_addr,
        transport,
        override_name,
        &token.tcp_bootstrap_addrs,
        None,
    )
    .await
}

fn verify_join_invite(token: &InviteToken) -> Result<()> {
    let now = now_unix_secs();
    verify_invite_token(token, now).with_context(|| {
        if token.expires_at != 0 && token.expires_at < now {
            "invite expired; ask the network administrator for a new invitation"
        } else {
            "invite validation failed; ask the network administrator to verify the invitation"
        }
    })
}

async fn perform_join_to(
    token: &InviteToken,
    listen_addr: SocketAddr,
    transport: Arc<dyn Transport>,
    override_name: Option<String>,
    tcp_fallback: &[SocketAddr],
    hybrid: Option<Arc<TcpFallbackTransport>>,
) -> Result<NodeConfig> {
    if token.bootstrap_addrs.is_empty() && tcp_fallback.is_empty() {
        return Err(anyhow!("invite token contains no bootstrap addresses"));
    }

    let (x_secret, x_pub) = generate_x25519_keypair();
    let (e_secret, e_pub) = generate_ed25519_keypair();
    let node_name = override_name.unwrap_or_else(|| token.node_name.clone());

    let req = JoinRequestPayload {
        invite_id: token.invite_id,
        node_name,
        x25519_pub: x_pub,
        ed25519_pub: e_pub,
    };
    let req_bytes = bincode::serialize(&req)?;
    let ciphertext = encrypt_with_secret(&token.shared_secret, &req_bytes)?;
    let env = JoinRequestEnvelope {
        invite_id: token.invite_id,
        ciphertext,
    };
    let pkt = Packet::new(
        PacketHeader::new(MsgType::JoinRequest, 0, token.inviter_id, 0),
        bincode::serialize(&env)?,
    );
    let wire: Arc<[u8]> = pkt.encode().into();

    let mut recv_buf = vec![0u8; 65535];
    let mut joined_resp = None;

    for attempt in 0..5 {
        let targets: BTreeSet<_> = token
            .bootstrap_addrs
            .iter()
            .map(|&addr| (addr, false))
            .chain(
                tcp_fallback
                    .iter()
                    .filter(|_| attempt > 0 || token.bootstrap_addrs.is_empty())
                    .map(|&addr| (addr, true)),
            )
            .collect();
        let mut sends = JoinSet::new();
        for (addr, tcp) in targets {
            let wire = wire.clone();
            let transport = transport.clone();
            let hybrid = hybrid.clone();
            sends.spawn(async move {
                if tcp {
                    transport.set_tcp_fallback(addr, true);
                } else if let Some(hybrid) = hybrid {
                    let _ = hybrid.send_udp(&wire, addr).await;
                    return;
                }
                let _ = transport.send_to(&wire, addr).await;
            });
        }
        let wait = if tcp_fallback.is_empty() {
            Duration::from_millis(800)
        } else if attempt == 0 {
            Duration::from_millis(900)
        } else {
            Duration::from_secs(2)
        };
        let deadline = tokio::time::Instant::now() + wait;
        while tokio::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let recv_res =
                tokio::time::timeout(remaining, transport.recv_from(&mut recv_buf)).await;
            let Ok(Ok((n, from))) = recv_res else {
                break;
            };
            let Ok(packet) = Packet::decode(&recv_buf[..n]) else {
                continue;
            };
            if packet.header.msg_type != MsgType::JoinResponse
                || packet.header.src_id != token.inviter_id
            {
                continue;
            }
            let Ok(response) = bincode::deserialize::<JoinResponseEnvelope>(&packet.payload) else {
                continue;
            };
            if response.invite_id != token.invite_id {
                continue;
            }
            let Ok(plain) = decrypt_with_secret(&token.shared_secret, &response.ciphertext) else {
                continue;
            };
            let mut reader = Cursor::new(plain.as_slice());
            let payload: JoinResponsePayload = bincode::deserialize_from(&mut reader)?;
            let settings: Option<JoinNetworkSettings> =
                if (reader.position() as usize) < plain.len() {
                    Some(bincode::deserialize_from(&mut reader)?)
                } else {
                    None
                };
            joined_resp = Some((payload, settings, from));
            break;
        }
        if joined_resp.is_some() {
            sends.shutdown().await;
            break;
        }
        tracing::debug!(attempt, "retrying hyphactl join handshake...");
    }

    let (resp, settings, from) = joined_resp
        .ok_or_else(|| anyhow!("join timed out without a reply: confirm the inviter is online and the invite endpoints are reachable, allow UDP through the firewall or use --tcp-fallback. If the inviter restarted, request a fresh invitation"))?;
    if let Some(err) = resp.error {
        return Err(anyhow!("inviter rejected join request: {err}"));
    }
    let cert = resp
        .cert
        .ok_or_else(|| anyhow!("inviter response missing signed node certificate"))?;
    verify_node_cert(&token.ca_pub, &cert, now_unix_secs())?;
    if cert.x25519_pub != x_pub || cert.ed25519_pub != e_pub || cert.virtual_ip != token.assigned_ip
    {
        return Err(anyhow!(
            "inviter returned a certificate for a different join request"
        ));
    }

    let mut bootstrap_peers = vec![BootstrapPeerConfig {
        cert_b64: encode_cert_b64(&token.inviter_cert)?,
        endpoints: token.bootstrap_addrs.clone(),
    }];
    let persistent_tcp: Vec<_> = tcp_fallback
        .iter()
        .copied()
        .filter(|&address| address == from && transport.is_tcp_fallback(from))
        .collect();
    if !persistent_tcp.is_empty() && !bootstrap_peers[0].endpoints.contains(&from) {
        bootstrap_peers[0].endpoints.push(from);
    }

    for adv in resp.known_peers {
        if adv.cert.node_id == cert.node_id || adv.cert.node_id == token.inviter_id {
            continue;
        }
        if !adv.endpoints.is_empty() {
            bootstrap_peers.push(BootstrapPeerConfig {
                cert_b64: encode_cert_b64(&adv.cert)?,
                endpoints: adv.endpoints,
            });
        }
    }

    Ok(NodeConfig {
        schema_version: hypha_config::CURRENT_SCHEMA_VERSION,
        network_name: resp.network_name,
        cidr: resp.cidr,
        dns_domain: match settings {
            Some(settings) => normalize_dns_domain(&settings.dns_domain)?,
            None => DEFAULT_DNS_DOMAIN.to_owned(),
        },
        listen_addr,
        public_endpoints: Vec::new(),
        stun_servers: default_stun_servers(),
        mtu: DEFAULT_MTU,
        control_socket: None,
        ca_pub_hex: hex::encode(token.ca_pub),
        ca_secret_hex: None,
        x25519_secret_hex: hex::encode(x_secret),
        ed25519_secret_hex: hex::encode(e_secret),
        cert_b64: encode_cert_b64(&cert)?,
        bootstrap_peers,
        advertise_routes: Vec::new(),
        accept_routes: false,
        manage_system_routes: true,
        disabled_subnet_routes: Vec::new(),
        advertise_exit_node: false,
        exit_node: None,
        dns_records: std::collections::HashMap::new(),
        api_token: None,
        upnp_enabled: !cert.is_relay,
        tcp_listen: None,
        tcp_fallback: persistent_tcp,
        tcp_public_endpoints: Vec::new(),
    })
}
