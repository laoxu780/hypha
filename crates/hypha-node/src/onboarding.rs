use std::net::{Ipv4Addr, SocketAddr};

use anyhow::{anyhow, Result};
use hypha_crypto::{
    decrypt_with_secret, derive_node_id, encrypt_with_secret, sign_invite_token, sign_node_cert,
};
use hypha_protocol::{
    InviteToken, JoinNetworkSettings, JoinRequestEnvelope, JoinRequestPayload,
    JoinResponseEnvelope, JoinResponsePayload, NodeCert, NodeId,
};
use rand::{Rng, RngCore};

use crate::config::{now_unix_secs, CERT_VALIDITY_SECS};

pub use hypha_client::perform_join;

#[derive(Debug, Clone)]
pub struct PendingInvite {
    pub invite_id: u64,
    pub assigned_ip: Ipv4Addr,
    pub cidr_prefix: u8,
    pub node_name: String,
    pub is_relay: bool,
    pub shared_secret: [u8; 32],
    pub expires_at: u64,
    pub replaces: Option<NodeId>,
    pub redeemed: Option<RedeemedInvite>,
}

#[derive(Debug, Clone)]
pub struct RedeemedInvite {
    pub request: Vec<u8>,
    pub response: Vec<u8>,
}

pub struct InviteTokenParams<'a> {
    pub network_name: String,
    pub cidr: String,
    pub ca_secret: &'a [u8; 32],
    pub ca_pub: [u8; 32],
    pub inviter_cert: NodeCert,
    pub bootstrap_addrs: Vec<SocketAddr>,
    pub tcp_bootstrap_addrs: Vec<SocketAddr>,
    pub node_name: String,
    pub assigned_ip: Ipv4Addr,
    pub cidr_prefix: u8,
    pub is_relay: bool,
    pub ttl_secs: u64,
    pub replaces: Option<NodeId>,
}

pub fn build_invite_token(params: InviteTokenParams<'_>) -> (InviteToken, PendingInvite) {
    let InviteTokenParams {
        network_name,
        cidr,
        ca_secret,
        ca_pub,
        inviter_cert,
        bootstrap_addrs,
        tcp_bootstrap_addrs,
        node_name,
        assigned_ip,
        cidr_prefix,
        is_relay,
        ttl_secs,
        replaces,
    } = params;
    let invite_id: u64 = rand::thread_rng().gen();
    let mut shared_secret = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut shared_secret);
    let expires_at = now_unix_secs().saturating_add(ttl_secs);

    let mut token = InviteToken {
        network_name,
        cidr,
        invite_id,
        bootstrap_addrs,
        inviter_id: inviter_cert.node_id,
        inviter_cert,
        assigned_ip,
        cidr_prefix,
        node_name: node_name.clone(),
        is_relay,
        shared_secret,
        ca_pub,
        expires_at,
        signature: Vec::new(),
        tcp_bootstrap_addrs,
    };
    sign_invite_token(ca_secret, &mut token);

    let pending = PendingInvite {
        invite_id,
        assigned_ip,
        cidr_prefix,
        node_name,
        is_relay,
        shared_secret,
        expires_at,
        replaces,
        redeemed: None,
    };

    (token, pending)
}

/// Processes a JoinRequest on the inviter node, returning a signed `NodeCert` and
/// the encrypted `JoinResponseEnvelope` payload.
pub fn fulfill_join_request(
    ca_secret: &[u8; 32],
    ca_pub: [u8; 32],
    network_name: &str,
    cidr: &str,
    dns_domain: &str,
    pending: &PendingInvite,
    envelope: &JoinRequestEnvelope,
    known_peers: Vec<hypha_protocol::PeerAdvertisement>,
    ip_conflict: bool,
    issued_at: u64,
) -> Result<(Option<NodeCert>, JoinResponseEnvelope)> {
    let now = now_unix_secs();
    if now > pending.expires_at {
        return Err(anyhow!("invite token expired"));
    }

    let plain = decrypt_with_secret(&pending.shared_secret, &envelope.ciphertext)?;
    let req: JoinRequestPayload = bincode::deserialize(&plain)?;
    if req.invite_id != pending.invite_id {
        return Err(anyhow!("invite ID mismatch"));
    }

    let cert = if ip_conflict {
        None
    } else {
        let mut cert = NodeCert {
            node_id: derive_node_id(&req.x25519_pub),
            name: if req.node_name.is_empty() {
                pending.node_name.clone()
            } else {
                req.node_name
            },
            virtual_ip: pending.assigned_ip,
            cidr_prefix: pending.cidr_prefix,
            x25519_pub: req.x25519_pub,
            ed25519_pub: req.ed25519_pub,
            is_relay: pending.is_relay,
            issued_at,
            expires_at: now + CERT_VALIDITY_SECS,
            ca_signature: Vec::new(),
        };
        sign_node_cert(ca_secret, &mut cert);
        Some(cert)
    };

    let resp_payload = JoinResponsePayload {
        network_name: network_name.to_string(),
        cidr: cidr.to_string(),
        ca_pub,
        cert: cert.clone(),
        known_peers,
        error: ip_conflict
            .then(|| format!("virtual IP {} is already assigned", pending.assigned_ip)),
    };
    let response = encode_join_response(pending, dns_domain, resp_payload)?;
    Ok((cert, response))
}

pub(crate) fn reject_join_request(
    pending: &PendingInvite,
    envelope: &JoinRequestEnvelope,
    reason: &str,
) -> Result<JoinResponseEnvelope> {
    let plain = decrypt_with_secret(&pending.shared_secret, &envelope.ciphertext)?;
    let request: JoinRequestPayload = bincode::deserialize(&plain)?;
    anyhow::ensure!(request.invite_id == pending.invite_id, "invite ID mismatch");
    encode_join_response(
        pending,
        "",
        JoinResponsePayload {
            network_name: String::new(),
            cidr: String::new(),
            ca_pub: [0; 32],
            cert: None,
            known_peers: Vec::new(),
            error: Some(reason.into()),
        },
    )
}

fn encode_join_response(
    pending: &PendingInvite,
    dns_domain: &str,
    payload: JoinResponsePayload,
) -> Result<JoinResponseEnvelope> {
    let mut plain = bincode::serialize(&payload)?;
    bincode::serialize_into(
        &mut plain,
        &JoinNetworkSettings {
            dns_domain: dns_domain.into(),
        },
    )?;
    Ok(JoinResponseEnvelope {
        invite_id: pending.invite_id,
        ciphertext: encrypt_with_secret(&pending.shared_secret, &plain)?,
    })
}
