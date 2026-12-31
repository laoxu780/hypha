use std::net::{Ipv4Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::{gossip::NatType, packet::NodeId, AclMode, AclPolicy};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlRequest {
    Status,
    Routes,
    Ping {
        target: String,
        count: u32,
    },
    CreateInvite {
        name: String,
        ip: Option<Ipv4Addr>,
        is_relay: bool,
        ttl_secs: u64,
        #[serde(default)]
        replace: bool,
    },
    SetPaused {
        paused: bool,
    },
    SetAcceptRoutes {
        enabled: bool,
    },
    SetAdvertiseRoutes {
        routes: Vec<String>,
    },
    SetAdvertiseExitNode {
        enabled: bool,
    },
    SetExitNode {
        target: Option<String>,
    },
    ApplyAcl {
        policy_b64: String,
    },
    AclStatus,
    ApplyCrl {
        crl_b64: String,
    },
    CrlStatus,
    MeshSnapshot {
        from: Option<String>,
    },
    MeshMatrix,
    RemotePing {
        from: String,
        to: String,
        count: u32,
    },
    AclDetail,
    SetManageSystemRoutes {
        enabled: bool,
    },
    SetSubnetRouteEnabled {
        cidr: String,
        enabled: bool,
    },
    Profile {
        #[serde(default)]
        profile: Option<String>,
        request: Box<ControlRequest>,
    },
    ListProfiles,
    ProfilesStatus,
    StartProfile {
        profile: String,
    },
    StopProfile {
        profile: String,
    },
    RemoveProfile {
        profile: String,
    },
    ShowConfig,
    DnsRecords,
    SetProfileDnsDomain {
        profile: String,
        domain: String,
    },
    SetDnsRecord {
        name: String,
        address: Option<Ipv4Addr>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubnetRouteStatusInfo {
    pub cidr: String,
    pub gateway_name: String,
    pub gateway_ip: Ipv4Addr,
    pub direct: bool,
    pub rtt_ms: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub local_lan_conflict: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflicting_profile: Option<String>,
    #[serde(default)]
    pub os_route_installed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerStatusInfo {
    pub node_id: NodeId,
    pub name: String,
    pub virtual_ip: Ipv4Addr,
    pub is_relay: bool,
    pub direct_addr: Option<SocketAddr>,
    pub next_hop: Option<String>,
    pub path: Vec<String>,
    pub rtt_ms: Option<u32>,
    pub session_established: bool,
    pub last_seen_secs_ago: u64,
    #[serde(default)]
    pub is_exit_node: bool,
    #[serde(default)]
    pub nat_type: NatType,
    #[serde(default)]
    pub software_version: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteInfo {
    pub dst_id: NodeId,
    pub dst_name: String,
    pub dst_ip: Ipv4Addr,
    pub next_hop_name: String,
    pub direct: bool,
    pub cost_ms: u32,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingResult {
    pub target_name: String,
    pub target_ip: Ipv4Addr,
    pub seq: u32,
    pub rtt_ms: Option<f64>,
    pub via_relay: bool,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeReadiness {
    pub tunnel_ready: bool,
    pub dns_addr: Option<SocketAddr>,
    pub dns_error: Option<String>,
    #[serde(default)]
    pub config_path: Option<std::path::PathBuf>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitNodeState {
    #[default]
    Unknown,
    Off,
    Waiting,
    Active,
    Cleaning,
    Failed,
    TunnelOnly,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExitNodeStatus {
    pub state: ExitNodeState,
    pub remaining_split_routes: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcceptRoutesMode {
    Off,
    Unavailable,
    TunnelOnly,
    System,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileStatus {
    pub profile: String,
    pub active: bool,
    #[serde(default)]
    pub reconnecting: bool,
    #[serde(default)]
    pub network_name: Option<String>,
    #[serde(default)]
    pub cidr: Option<String>,
    #[serde(default)]
    pub dns_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Box<ControlResponse>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProfileConflictKind {
    Cidr,
    DnsDomain,
    UdpPort,
    TcpPort,
    ExitNode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlResponse {
    Status {
        #[serde(default)]
        daemon_version: Option<String>,
        #[serde(default)]
        software_version: Option<String>,
        #[serde(default)]
        platform: Option<String>,
        network_name: String,
        self_id: NodeId,
        self_name: String,
        self_ip: Ipv4Addr,
        listen_addr: SocketAddr,
        external_addr: Option<SocketAddr>,
        is_relay: bool,
        #[serde(default)]
        nat_type: NatType,
        dns_domain: String,
        peers: Vec<PeerStatusInfo>,
        #[serde(default)]
        paused: bool,
        #[serde(default)]
        accept_routes: bool,
        #[serde(default = "default_true")]
        manage_system_routes: bool,
        #[serde(default)]
        tun_name: Option<String>,
        #[serde(default)]
        accept_routes_mode: Option<AcceptRoutesMode>,
        #[serde(default)]
        advertised_routes: Vec<String>,
        #[serde(default)]
        advertise_exit_node: bool,
        #[serde(default)]
        subnet_routes: Vec<SubnetRouteStatusInfo>,
        #[serde(default)]
        api_addr: Option<SocketAddr>,
        #[serde(default)]
        active_exit_node: Option<String>,
        #[serde(default)]
        requested_exit_node: Option<String>,
        #[serde(default)]
        exit_node_status: ExitNodeStatus,
        #[serde(default)]
        exit_nodes: Vec<String>,
        #[serde(default)]
        readiness: Option<NodeReadiness>,
    },
    Routes {
        routes: Vec<RouteInfo>,
    },
    Ping {
        results: Vec<PingResult>,
    },
    Invite {
        token: String,
        assigned_ip: Ipv4Addr,
        expires_at: u64,
    },
    AclStatus {
        seq: Option<u64>,
        mode: Option<String>,
        default_action: Option<String>,
        rule_count: usize,
        allowed_packets: u64,
        denied_packets: u64,
        spoof_dropped: u64,
        conntrack_entries: usize,
    },
    CrlStatus {
        seq: u64,
        revoked_ids: Vec<String>,
    },
    Ok {
        message: String,
    },
    Error {
        message: String,
    },
    MeshSnapshot(Box<MeshSnapshot>),
    MeshMatrix(MatrixSnapshot),
    RemotePing {
        from: String,
        to: String,
        results: Vec<PingResult>,
    },
    AclDetail {
        seq: Option<u64>,
        mode: Option<AclMode>,
        policy: Option<AclPolicy>,
        stats: AclStatusSnapshot,
    },
    Profiles {
        profiles: Vec<ProfileStatus>,
    },
    ProfileConflict {
        kind: ProfileConflictKind,
        profile: String,
        conflicting_profile: String,
        resource: String,
        existing_resource: String,
        message: String,
    },
    RedactedConfig {
        toml: String,
    },
    DnsRecords {
        domain: String,
        records: std::collections::BTreeMap<String, Ipv4Addr>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshNodeView {
    pub id: u32,
    pub id_hex: String,
    pub name: String,
    pub virtual_ip: Ipv4Addr,
    pub is_view: bool,
    pub is_relay: bool,
    pub is_exit_node: bool,
    pub online: bool,
    pub direct: bool,
    pub direct_addr: Option<SocketAddr>,
    pub endpoints: Vec<SocketAddr>,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub nat_type: NatType,
    #[serde(default)]
    pub software_version: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
    pub advertised_routes: Vec<String>,
    pub rtt_ms: Option<u32>,
    pub path: Vec<String>,
    pub last_seen_secs_ago: u64,
    /// Payload bytes received by the daemon serving this snapshot, from this peer.
    /// For the serving node's own row, this is the sum across all peers.
    pub rx_bytes: u64,
    /// Payload bytes sent by the serving daemon, to this peer (or in total for itself).
    pub tx_bytes: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshEdgeView {
    pub from_id: u32,
    pub to_id: u32,
    pub from_name: String,
    pub to_name: String,
    pub rtt_ms: u32,
    pub direct: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshRouteView {
    pub dst_name: String,
    pub dst_ip: Ipv4Addr,
    pub next_hop_name: String,
    pub direct: bool,
    pub rtt_ms: u32,
    pub cost_ms: u32,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshSubnetRouteView {
    pub cidr: String,
    pub gateway_name: String,
    pub gateway_ip: Ipv4Addr,
    pub direct: bool,
    pub rtt_ms: u32,
    pub cost_ms: u32,
    pub path: Vec<String>,
}

/// Pairwise connectivity matrix cell for any ordered pair `(from -> to)` in the mesh.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatrixCell {
    pub from_id: u32,
    pub to_id: u32,
    pub from_name: String,
    pub to_name: String,
    pub online: bool,
    pub direct: bool,
    pub rtt_ms: Option<u32>,
    pub path: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshSnapshot {
    pub network_name: String,
    pub cidr: String,
    pub dns_domain: String,
    pub local_name: String,
    pub local_ip: Ipv4Addr,
    pub view_id: u32,
    pub view_name: String,
    pub view_ip: Ipv4Addr,
    pub can_invite: bool,
    pub listen_addr: SocketAddr,
    pub listen_v6_addr: Option<SocketAddr>,
    pub external_addr: Option<SocketAddr>,
    pub uptime_secs: u64,
    pub active_exit_node: Option<String>,
    #[serde(default)]
    pub requested_exit_node: Option<String>,
    #[serde(default)]
    pub exit_node_status: ExitNodeStatus,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub total_rx_bps: u64,
    pub total_tx_bps: u64,
    pub traffic_history: Vec<TrafficSample>,
    pub nodes: Vec<MeshNodeView>,
    pub edges: Vec<MeshEdgeView>,
    pub routes: Vec<MeshRouteView>,
    pub subnet_routes: Vec<MeshSubnetRouteView>,
    pub matrix: Vec<MatrixCell>,
    pub acl: AclStatusSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AclStatusSnapshot {
    pub seq: Option<u64>,
    pub mode: Option<String>,
    pub default_action: Option<String>,
    pub rule_count: usize,
    pub allowed_packets: u64,
    pub denied_packets: u64,
    pub spoof_dropped: u64,
    pub conntrack_entries: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficSample {
    pub timestamp_secs: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixNode {
    pub id: NodeId,
    pub name: String,
    pub virtual_ip: Ipv4Addr,
    #[serde(default)]
    pub nat_type: NatType,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatrixSnapshot {
    pub nodes: Vec<MatrixNode>,
    pub matrix: Vec<MatrixCell>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_snapshot_perspective_over_ipc() {
        let request: ControlRequest =
            serde_json::from_str(r#"{"MeshSnapshot":{"from":"node.hypha"}}"#).unwrap();
        assert!(
            matches!(request, ControlRequest::MeshSnapshot { from: Some(ref from) } if from == "node.hypha")
        );
        let request = ControlRequest::MeshSnapshot { from: None };
        assert_eq!(
            serde_json::to_string(&request).unwrap(),
            r#"{"MeshSnapshot":{"from":null}}"#
        );
    }

    #[test]
    fn mesh_matrix_preserves_direction() {
        assert_eq!(
            serde_json::to_string(&ControlRequest::MeshMatrix).unwrap(),
            r#""MeshMatrix""#
        );
        let response = ControlResponse::MeshMatrix(MatrixSnapshot {
            nodes: vec![],
            matrix: vec![MatrixCell {
                from_id: 1,
                to_id: 2,
                from_name: "relay".into(),
                to_name: "client".into(),
                online: true,
                direct: true,
                rtt_ms: Some(8),
                path: vec!["relay".into(), "client".into()],
                reason: "Direct".into(),
            }],
        });
        let wire = serde_json::to_string(&response).unwrap();
        let ControlResponse::MeshMatrix(matrix) = serde_json::from_str(&wire).unwrap() else {
            panic!("expected MatrixSnapshot")
        };
        assert_eq!((matrix.matrix[0].from_id, matrix.matrix[0].to_id), (1, 2));
        assert_eq!(matrix.matrix[0].rtt_ms, Some(8));
    }

    #[test]
    fn remote_ping_has_explicit_source_and_target() {
        let request = ControlRequest::RemotePing {
            from: "source".into(),
            to: "100.64.0.2".into(),
            count: 3,
        };
        let wire = serde_json::to_string(&request).unwrap();
        assert_eq!(
            wire,
            r#"{"RemotePing":{"from":"source","to":"100.64.0.2","count":3}}"#
        );
        assert!(
            matches!(serde_json::from_str(&wire).unwrap(), ControlRequest::RemotePing { from, to, count: 3 } if from == "source" && to == "100.64.0.2")
        );
        assert!(serde_json::from_str::<ControlRequest>(
            r#"{"RemotePing":{"to":"destination","count":3}}"#
        )
        .is_err());
    }
}

fn default_true() -> bool {
    true
}

#[cfg(test)]
mod route_compatibility_tests {
    use super::*;

    #[test]
    fn legacy_status_defaults_to_automatic_routes_and_enabled_subnets() {
        let mut status = serde_json::json!({"Status": {
            "network_name":"test", "self_id":1, "self_name":"local", "self_ip":"10.66.0.1",
            "listen_addr":"127.0.0.1:51820", "external_addr":null, "is_relay":false,
            "dns_domain":"hypha", "peers":[], "subnet_routes":[{
                "cidr":"192.0.2.0/24", "gateway_name":"peer", "gateway_ip":"10.66.0.2", "direct":true, "rtt_ms":5
            }]
        }});
        for enabled in [true, false] {
            if !enabled {
                status["Status"]["manage_system_routes"] = false.into();
                status["Status"]["subnet_routes"][0]["enabled"] = false.into();
            }
            let ControlResponse::Status {
                manage_system_routes,
                subnet_routes,
                ..
            } = serde_json::from_value(status.clone()).unwrap()
            else {
                panic!("expected status");
            };
            assert_eq!(manage_system_routes, enabled);
            assert_eq!(subnet_routes[0].enabled, enabled);
        }
    }
}

impl ControlRequest {
    pub fn for_profile(self, profile: Option<&str>) -> Self {
        match profile {
            None => self,
            Some(profile) => Self::Profile {
                profile: Some(profile.into()),
                request: Box::new(self),
            },
        }
    }
}

impl ControlResponse {
    pub fn error_message(&self) -> Option<&str> {
        match self {
            Self::Error { message } | Self::ProfileConflict { message, .. } => Some(message),
            _ => None,
        }
    }
}
