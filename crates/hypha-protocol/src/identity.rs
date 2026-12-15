use std::io::Cursor;
use std::net::{Ipv4Addr, SocketAddr};

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use serde::{Deserialize, Serialize};

use crate::{error::ProtocolError, gossip::PeerAdvertisement, packet::NodeId};

pub const INVITE_PREFIX: &str = "hypha1_";
pub const TCP_INVITE_PREFIX: &str = "hypha2_";

/// Signed certificate binding a node's identity, keys, virtual IP, and role
/// to the mesh network's Root CA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCert {
    pub node_id: NodeId,
    pub name: String,
    pub virtual_ip: Ipv4Addr,
    pub cidr_prefix: u8,
    pub x25519_pub: [u8; 32],
    pub ed25519_pub: [u8; 32],
    pub is_relay: bool,
    pub issued_at: u64,
    pub expires_at: u64,
    pub ca_signature: Vec<u8>,
}

impl NodeCert {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut unsigned = self.clone();
        unsigned.ca_signature.clear();
        bincode::serialize(&unsigned).expect("NodeCert serialization should never fail")
    }
}

/// CA-signed Certificate Revocation List (CRL) gossiped across the mesh to
/// evict compromised or removed nodes without requiring a central server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationList {
    pub seq: u64,
    pub revoked_ids: Vec<NodeId>,
    pub updated_at: u64,
    pub ca_signature: Vec<u8>,
}

impl RevocationList {
    pub fn encode_b64(&self) -> Result<String, ProtocolError> {
        let raw =
            bincode::serialize(self).map_err(|e| ProtocolError::Serialization(e.to_string()))?;
        Ok(STANDARD.encode(raw))
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut unsigned = self.clone();
        unsigned.ca_signature.clear();
        bincode::serialize(&unsigned).expect("RevocationList serialization should never fail")
    }
}

/// One-time signed invitation token for zero-config onboarding (`hyphactl join <token>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteToken {
    pub network_name: String,
    pub cidr: String,
    pub invite_id: u64,
    pub bootstrap_addrs: Vec<SocketAddr>,
    pub inviter_id: NodeId,
    pub inviter_cert: NodeCert,
    pub assigned_ip: Ipv4Addr,
    pub cidr_prefix: u8,
    pub node_name: String,
    pub is_relay: bool,
    pub shared_secret: [u8; 32],
    pub ca_pub: [u8; 32],
    pub expires_at: u64,
    pub signature: Vec<u8>,
    // Extended tokens append signed TCP endpoint data to the original wire layout.
    #[serde(skip)]
    pub tcp_bootstrap_addrs: Vec<SocketAddr>,
}

impl InviteToken {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut unsigned = self.clone();
        unsigned.signature.clear();
        unsigned
            .wire_bytes()
            .expect("InviteToken serialization should never fail")
    }

    fn wire_bytes(&self) -> Result<Vec<u8>, bincode::Error> {
        let mut raw = bincode::serialize(self)?;
        if !self.tcp_bootstrap_addrs.is_empty() {
            bincode::serialize_into(&mut raw, &self.tcp_bootstrap_addrs)?;
        }
        Ok(raw)
    }

    pub fn to_token_string(&self) -> Result<String, ProtocolError> {
        let raw = self
            .wire_bytes()
            .map_err(|e| ProtocolError::Serialization(e.to_string()))?;
        let prefix = if self.tcp_bootstrap_addrs.is_empty() {
            INVITE_PREFIX
        } else {
            TCP_INVITE_PREFIX
        };
        Ok(format!("{prefix}{}", URL_SAFE_NO_PAD.encode(raw)))
    }

    pub fn from_token_string(token: &str) -> Result<Self, ProtocolError> {
        let trimmed = token.trim();
        let (encoded, extended) = if let Some(encoded) = trimmed.strip_prefix(INVITE_PREFIX) {
            (encoded, false)
        } else if let Some(encoded) = trimmed.strip_prefix(TCP_INVITE_PREFIX) {
            (encoded, true)
        } else {
            return Err(ProtocolError::InvalidInviteToken(format!(
                "expected '{INVITE_PREFIX}' or '{TCP_INVITE_PREFIX}' prefix"
            )));
        };
        let raw = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| ProtocolError::InvalidInviteToken(e.to_string()))?;
        let mut reader = Cursor::new(raw.as_slice());
        let invalid = |e: bincode::Error| ProtocolError::InvalidInviteToken(e.to_string());
        let mut invite: Self = bincode::deserialize_from(&mut reader).map_err(invalid)?;
        if extended {
            invite.tcp_bootstrap_addrs = bincode::deserialize_from(&mut reader).map_err(invalid)?;
            if invite.tcp_bootstrap_addrs.is_empty() {
                return Err(ProtocolError::InvalidInviteToken(
                    "missing TCP bootstrap endpoints".into(),
                ));
            }
        }
        if reader.position() as usize != raw.len() {
            return Err(ProtocolError::InvalidInviteToken(
                "unexpected trailing invite data".into(),
            ));
        }
        Ok(invite)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinRequestEnvelope {
    pub invite_id: u64,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinRequestPayload {
    pub invite_id: u64,
    pub node_name: String,
    pub x25519_pub: [u8; 32],
    pub ed25519_pub: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinResponseEnvelope {
    pub invite_id: u64,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinResponsePayload {
    pub network_name: String,
    pub cidr: String,
    pub ca_pub: [u8; 32],
    pub cert: Option<NodeCert>,
    pub known_peers: Vec<PeerAdvertisement>,
    pub error: Option<String>,
}

/// Optional extension appended after the original encrypted join response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinNetworkSettings {
    pub dns_domain: String,
}
