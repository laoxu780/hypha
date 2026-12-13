use std::net::{Ipv4Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::packet::NodeId;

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
    SetExitNode {
        target: Option<String>,
    },
    ApplyAcl {
        policy_b64: String,
    },
    AclStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubnetRouteStatusInfo {
    pub cidr: String,
    pub gateway_name: String,
    pub gateway_ip: Ipv4Addr,
    pub direct: bool,
    pub rtt_ms: u32,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlResponse {
    Status {
        network_name: String,
        self_id: NodeId,
        self_name: String,
        self_ip: Ipv4Addr,
        listen_addr: SocketAddr,
        external_addr: Option<SocketAddr>,
        is_relay: bool,
        dns_domain: String,
        peers: Vec<PeerStatusInfo>,
        #[serde(default)]
        paused: bool,
        #[serde(default)]
        accept_routes: bool,
        #[serde(default)]
        advertised_routes: Vec<String>,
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
    Ok {
        message: String,
    },
    Error {
        message: String,
    },
}
