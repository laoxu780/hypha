use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::{
    control::PingResult,
    identity::{NodeCert, RevocationList},
    packet::NodeId,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkMetric {
    pub peer_id: NodeId,
    pub rtt_ms: u32,
    pub direct: bool,
}

/// Signed link-state advertisement broadcast across the mesh via Gossip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAdvertisement {
    pub cert: NodeCert,
    pub seq: u64,
    pub endpoints: Vec<SocketAddr>,
    pub neighbors: Vec<LinkMetric>,
    pub timestamp: u64,
    pub signature: Vec<u8>,
}

impl PeerAdvertisement {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut unsigned = self.clone();
        unsigned.signature.clear();
        bincode::serialize(&unsigned).expect("PeerAdvertisement serialization should never fail")
    }
}

/// Signed subnet route advertisement (Subnet Router, e.g. `192.168.16.0/24`).
/// Carried separately inside `GossipMessage` so `PeerAdvertisement` remains wire-compatible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubnetAdvertisement {
    pub node_id: NodeId,
    pub seq: u64,
    pub routes: Vec<String>,
    pub signature: Vec<u8>,
}

impl SubnetAdvertisement {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut unsigned = self.clone();
        unsigned.signature.clear();
        bincode::serialize(&unsigned).expect("SubnetAdvertisement serialization should never fail")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GossipMessage {
    pub advertisements: Vec<PeerAdvertisement>,
    pub crl: Option<RevocationList>,
    pub subnets: Vec<SubnetAdvertisement>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingPayload {
    pub seq: u64,
    pub sent_at_ms: u64,
    pub is_punch_probe: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PongPayload {
    pub seq: u64,
    pub sent_at_ms: u64,
    pub observed_addr: SocketAddr,
    pub is_punch_probe: bool,
}

/// Sent over an established mesh path (e.g., via a relay peer) to coordinate
/// simultaneous UDP hole-punching between two NATed peers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PunchCoordPayload {
    pub requester_id: NodeId,
    pub endpoints: Vec<SocketAddr>,
    pub nonce: u64,
    pub is_reply: bool,
}

/// Authenticated mesh-internal RPC asking a remote peer to execute real Ping probes
/// to `target_id` from its own network vantage point (host-agnostic diagnostics).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemotePingReqPayload {
    pub request_id: u64,
    pub target_id: NodeId,
    pub count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemotePingRespPayload {
    pub request_id: u64,
    pub results: Vec<PingResult>,
    pub error: Option<String>,
}

/// Compact Digest broadcast (`MsgType::GossipDigest`) listing only `(NodeId, seq)` pairs
/// plus CRL and ACL sequence numbers. Allows large meshes to stay silent unless a delta exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GossipDigestPayload {
    pub peer_seqs: Vec<(NodeId, u64)>,
    pub subnet_seqs: Vec<(NodeId, u64)>,
    pub crl_seq: u64,
    pub acl_seq: u64,
}

/// On-demand delta pull request (`MsgType::GossipFetch`) sent only for stale/missing items.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GossipFetchPayload {
    pub want_peers: Vec<NodeId>,
    pub want_subnets: Vec<NodeId>,
    pub want_crl: bool,
    pub want_acl: bool,
}

impl GossipFetchPayload {
    pub fn is_empty(&self) -> bool {
        self.want_peers.is_empty()
            && self.want_subnets.is_empty()
            && !self.want_crl
            && !self.want_acl
    }
}

/// IPv4 UDP mapping observed by the node. These values describe mapping, not inbound filtering.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatType {
    #[default]
    Unknown,
    Untranslated,
    Translated,
    EndpointIndependent,
    EndpointDependent,
}

impl std::fmt::Display for NatType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unknown => "unknown",
            Self::Untranslated => "no translation observed",
            Self::Translated => "NAT (type unconfirmed)",
            Self::EndpointIndependent => "endpoint-independent mapping",
            Self::EndpointDependent => "endpoint-dependent mapping",
        })
    }
}

/// Periodically flooded alongside Gossip in a separate packet for wire compatibility.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatReport {
    pub node_id: NodeId,
    pub timestamp: u64,
    pub nat_type: NatType,
    pub signature: Vec<u8>,
}

impl NatReport {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = b"hypha:nat-report:v1".to_vec();
        bytes.extend(
            bincode::serialize(&(self.node_id, self.timestamp, self.nat_type))
                .expect("NAT report serialization should never fail"),
        );
        bytes
    }
}

/// Signed software and platform metadata carried independently of peer advertisements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInfoReport {
    pub node_id: NodeId,
    pub timestamp: u64,
    pub version: String,
    pub os: String,
    pub arch: String,
    pub platform_hint: Option<String>,
    pub signature: Vec<u8>,
}

impl NodeInfoReport {
    pub const MAX_WIRE_BYTES: usize = 256;

    pub fn valid_platform_field(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= 24
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    }

    pub fn valid_fields(&self) -> bool {
        !self.version.is_empty()
            && self.version.len() <= 32
            && self
                .version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
            && Self::valid_platform_field(&self.os)
            && Self::valid_platform_field(&self.arch)
            && self
                .platform_hint
                .as_deref()
                .is_none_or(Self::valid_platform_field)
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = b"hypha:node-info:v1".to_vec();
        bytes.extend(
            bincode::serialize(&(
                self.node_id,
                self.timestamp,
                &self.version,
                &self.os,
                &self.arch,
                &self.platform_hint,
            ))
            .expect("node info serialization should never fail"),
        );
        bytes
    }
}

/// Signed notification (`MsgType::SessionReset`) sent when a node receives Noise `Data`
/// for an unknown/stale `session_id` (e.g., after peer reboot), triggering 1-RTT recovery
/// without allowing spoofed session teardown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionResetPayload {
    pub sender_id: NodeId,
    pub unknown_session_id: u32,
    pub timestamp: u64,
    pub signature: Vec<u8>,
}

impl SessionResetPayload {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut unsigned = self.clone();
        unsigned.signature.clear();
        bincode::serialize(&unsigned).expect("SessionResetPayload serialization should never fail")
    }
}
