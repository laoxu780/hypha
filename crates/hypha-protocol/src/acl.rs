use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

use std::collections::BTreeMap;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};

use crate::error::ProtocolError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AclAction {
    Allow,
    Deny,
}

impl Default for AclAction {
    fn default() -> Self {
        Self::Deny
    }
}

impl AclAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AclMode {
    /// Logs policy denials without dropping packets (safe rollout / dry-run).
    Audit,
    /// Enforces policy rules and drops unauthorized traffic at Ingress & Egress.
    Enforce,
}

impl Default for AclMode {
    fn default() -> Self {
        Self::Enforce
    }
}

impl AclMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Enforce => "enforce",
        }
    }
}

/// Human-friendly ACL rule.
///
/// Examples:
/// - `src = ["group:admin"]`, `dst = ["*:*"]`
/// - `src = ["group:guest"]`, `dst = ["unraid:443,8096", "192.168.16.10:8096"]`
/// - `src = ["group:infra"]`, `dst = ["group:infra:icmp,22,8081"]`
/// - `src = ["group:admin"]`, `dst = ["exit:routeros"]`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclRule {
    #[serde(default = "default_allow")]
    pub action: AclAction,
    pub src: Vec<String>,
    pub dst: Vec<String>,
}

fn default_allow() -> AclAction {
    AclAction::Allow
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclPolicy {
    #[serde(default)]
    pub default_action: AclAction,
    /// Named node groups, e.g. `admin = ["mac", "win"]`.
    /// Uses `BTreeMap` so bincode serialization is deterministic for Ed25519 signing.
    #[serde(default)]
    pub groups: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub rules: Vec<AclRule>,
}

impl Default for AclPolicy {
    fn default() -> Self {
        Self {
            default_action: AclAction::Allow,
            groups: BTreeMap::new(),
            rules: Vec::new(),
        }
    }
}

/// Human-authored TOML file format parsed by `hypha-ca acl sign` / `hypha-ca acl test`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclPolicyFile {
    #[serde(default)]
    pub default_action: AclAction,
    #[serde(default)]
    pub mode: AclMode,
    #[serde(default)]
    pub groups: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub rules: Vec<AclRule>,
}

impl AclPolicyFile {
    pub fn into_policy(self) -> (AclMode, AclPolicy) {
        (
            self.mode,
            AclPolicy {
                default_action: self.default_action,
                groups: self.groups,
                rules: self.rules,
            },
        )
    }
}

/// CA-signed, monotonically versioned Mesh ACL policy distributed over Gossip / AclSync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAclPolicy {
    pub seq: u64,
    pub issued_at: u64,
    pub mode: AclMode,
    pub policy: AclPolicy,
    pub ca_signature: Vec<u8>,
}

impl SignedAclPolicy {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut unsigned = self.clone();
        unsigned.ca_signature.clear();
        bincode::serialize(&unsigned).expect("SignedAclPolicy serialization should never fail")
    }

    pub fn encode_b64(&self) -> Result<String, ProtocolError> {
        let raw =
            bincode::serialize(self).map_err(|e| ProtocolError::Serialization(e.to_string()))?;
        Ok(STANDARD.encode(raw))
    }

    pub fn decode_b64(s: &str) -> Result<Self, ProtocolError> {
        let raw = STANDARD
            .decode(s.trim())
            .map_err(|e| ProtocolError::Serialization(e.to_string()))?;
        bincode::deserialize(&raw).map_err(|e| ProtocolError::Serialization(e.to_string()))
    }
}

pub fn parse_ipv4_cidr(cidr: &str) -> Option<(Ipv4Addr, u8, u32)> {
    let (ip_str, prefix_str) = cidr.trim().split_once('/')?;
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    if prefix == 0 {
        if ip != Ipv4Addr::UNSPECIFIED {
            return None;
        }
        return Some((Ipv4Addr::UNSPECIFIED, 0, 0));
    }
    let mask = !0u32 << (32 - prefix);
    let network = Ipv4Addr::from(u32::from(ip) & mask);
    Some((network, prefix, mask))
}

#[derive(Debug, Clone)]
enum CompiledPortMatcher {
    Any,
    Icmp,
    PortRange {
        proto: Option<u8>,
        start: u16,
        end: u16,
    },
}

impl CompiledPortMatcher {
    fn matches(&self, proto: u8, dst_port: u16) -> bool {
        match self {
            Self::Any => true,
            Self::Icmp => proto == IPPROTO_ICMP,
            Self::PortRange {
                proto: p_opt,
                start,
                end,
            } => {
                if let Some(expected_p) = p_opt {
                    if proto != *expected_p {
                        return false;
                    }
                } else if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
                    return false;
                }
                dst_port >= *start && dst_port <= *end
            }
        }
    }
}

#[derive(Debug, Clone)]
enum CompiledHostMatcher {
    Any,
    NodeName(String),
    Group(String),
    Cidr { network: u32, mask: u32 },
    ExitNode(String), // "*" or node name
}

#[derive(Debug, Clone)]
struct CompiledDstMatcher {
    host: CompiledHostMatcher,
    ports: Vec<CompiledPortMatcher>,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    action: AclAction,
    src: Vec<CompiledHostMatcher>,
    dst: Vec<CompiledDstMatcher>,
}

#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    pub signed: SignedAclPolicy,
    groups_lower: HashMap<String, HashSet<String>>,
    rules: Vec<CompiledRule>,
}

fn parse_host_spec(raw: &str) -> CompiledHostMatcher {
    let s = raw.trim().to_lowercase();
    if s == "*" || s.is_empty() {
        return CompiledHostMatcher::Any;
    }
    if let Some(g) = s.strip_prefix("group:") {
        return CompiledHostMatcher::Group(g.trim().to_string());
    }
    if let Some(exit) = s.strip_prefix("exit:") {
        return CompiledHostMatcher::ExitNode(exit.trim().to_string());
    }
    if let Some((net, _, mask)) = parse_ipv4_cidr(&s) {
        return CompiledHostMatcher::Cidr {
            network: u32::from(net),
            mask,
        };
    }
    if let Ok(ip) = s.parse::<Ipv4Addr>() {
        return CompiledHostMatcher::Cidr {
            network: u32::from(ip),
            mask: u32::MAX,
        };
    }
    CompiledHostMatcher::NodeName(s)
}

fn parse_ports_spec(ports_str: &str) -> Vec<CompiledPortMatcher> {
    let mut out = Vec::new();
    for item in ports_str.split(',') {
        let tok = item.trim().to_lowercase();
        if tok.is_empty() || tok == "*" {
            out.push(CompiledPortMatcher::Any);
            continue;
        }
        if tok == "icmp" {
            out.push(CompiledPortMatcher::Icmp);
            continue;
        }
        let (proto_opt, rest) = if let Some(r) = tok.strip_prefix("tcp/") {
            (Some(IPPROTO_TCP), r)
        } else if let Some(r) = tok.strip_prefix("udp/") {
            (Some(IPPROTO_UDP), r)
        } else {
            (None, tok.as_str())
        };
        if let Some((a, b)) = rest.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                out.push(CompiledPortMatcher::PortRange {
                    proto: proto_opt,
                    start: start.min(end),
                    end: start.max(end),
                });
            }
        } else if let Ok(p) = rest.parse::<u16>() {
            out.push(CompiledPortMatcher::PortRange {
                proto: proto_opt,
                start: p,
                end: p,
            });
        }
    }
    if out.is_empty() {
        out.push(CompiledPortMatcher::Any);
    }
    out
}

fn parse_dst_spec(raw: &str) -> CompiledDstMatcher {
    let trimmed = raw.trim();
    // Handle `exit:<node>` (no port suffix needed)
    if trimmed.to_lowercase().starts_with("exit:") {
        let rest = &trimmed[5..];
        let (node, ports) = match rest.rsplit_once(':') {
            Some((n, p)) => (n, parse_ports_spec(p)),
            None => (rest, vec![CompiledPortMatcher::Any]),
        };
        return CompiledDstMatcher {
            host: CompiledHostMatcher::ExitNode(node.trim().to_lowercase()),
            ports,
        };
    }
    // Handle `group:<name>:<ports>` or `<host>:<ports>`
    if let Some(after_group) = trimmed
        .strip_prefix("group:")
        .or_else(|| trimmed.strip_prefix("GROUP:"))
    {
        let (group_name, ports) = match after_group.split_once(':') {
            Some((g, p)) => (g, parse_ports_spec(p)),
            None => (after_group, vec![CompiledPortMatcher::Any]),
        };
        return CompiledDstMatcher {
            host: CompiledHostMatcher::Group(group_name.trim().to_lowercase()),
            ports,
        };
    }
    let (host_part, ports) = match trimmed.rsplit_once(':') {
        Some((h, p)) => (h, parse_ports_spec(p)),
        None => (trimmed, vec![CompiledPortMatcher::Any]),
    };
    CompiledDstMatcher {
        host: parse_host_spec(host_part),
        ports,
    }
}

pub fn compile_policy(signed: SignedAclPolicy) -> CompiledPolicy {
    let mut groups_lower: HashMap<String, HashSet<String>> = HashMap::new();
    for (gname, members) in &signed.policy.groups {
        let set = members.iter().map(|m| m.trim().to_lowercase()).collect();
        groups_lower.insert(gname.trim().to_lowercase(), set);
    }

    let rules = signed
        .policy
        .rules
        .iter()
        .map(|r| CompiledRule {
            action: r.action,
            src: r.src.iter().map(|s| parse_host_spec(s)).collect(),
            dst: r.dst.iter().map(|d| parse_dst_spec(d)).collect(),
        })
        .collect();

    CompiledPolicy {
        signed,
        groups_lower,
        rules,
    }
}

fn host_matches(
    matcher: &CompiledHostMatcher,
    groups: &HashMap<String, HashSet<String>>,
    node_name_lower: &str,
    ip: Ipv4Addr,
    is_exit_traffic: bool,
    exit_node_name_lower: Option<&str>,
) -> bool {
    match matcher {
        CompiledHostMatcher::Any => true,
        CompiledHostMatcher::NodeName(n) => !node_name_lower.is_empty() && n == node_name_lower,
        CompiledHostMatcher::Group(g) => {
            !node_name_lower.is_empty()
                && groups
                    .get(g)
                    .map(|members| members.contains(node_name_lower))
                    .unwrap_or(false)
        }
        CompiledHostMatcher::Cidr { network, mask } => (u32::from(ip) & *mask) == *network,
        CompiledHostMatcher::ExitNode(target) => {
            if !is_exit_traffic {
                return false;
            }
            if target == "*" {
                return true;
            }
            exit_node_name_lower.map(|n| n == target).unwrap_or(false)
        }
    }
}

/// Evaluates an `AclPolicy` offline (used by `hypha-ca acl test` and unit tests).
/// Returns `(AclAction, Option<matched_rule_index>)`.
pub fn evaluate_policy_offline(
    policy: &AclPolicy,
    src_name: &str,
    src_ip: Ipv4Addr,
    dst_name: &str,
    dst_ip: Ipv4Addr,
    proto: u8,
    dst_port: u16,
    is_exit_traffic: bool,
    exit_node_name: Option<&str>,
) -> (AclAction, Option<usize>) {
    let compiled = compile_policy(SignedAclPolicy {
        seq: 0,
        issued_at: 0,
        mode: AclMode::Enforce,
        policy: policy.clone(),
        ca_signature: Vec::new(),
    });
    eval_compiled(
        &compiled,
        &src_name.to_lowercase(),
        src_ip,
        &dst_name.to_lowercase(),
        dst_ip,
        proto,
        dst_port,
        is_exit_traffic,
        exit_node_name.map(|s| s.to_lowercase()).as_deref(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn eval_compiled(
    compiled: &CompiledPolicy,
    src_name_lower: &str,
    src_ip: Ipv4Addr,
    dst_name_lower: &str,
    dst_ip: Ipv4Addr,
    proto: u8,
    dst_port: u16,
    is_exit_traffic: bool,
    exit_node_name_lower: Option<&str>,
) -> (AclAction, Option<usize>) {
    for (idx, rule) in compiled.rules.iter().enumerate() {
        let src_ok = rule.src.iter().any(|m| {
            host_matches(
                m,
                &compiled.groups_lower,
                src_name_lower,
                src_ip,
                false,
                None,
            )
        });
        if !src_ok {
            continue;
        }
        let dst_ok = rule.dst.iter().any(|d| {
            let h_ok = host_matches(
                &d.host,
                &compiled.groups_lower,
                dst_name_lower,
                dst_ip,
                is_exit_traffic,
                exit_node_name_lower,
            );
            h_ok && d.ports.iter().any(|pm| pm.matches(proto, dst_port))
        });
        if dst_ok {
            return (rule.action, Some(idx));
        }
    }
    (compiled.signed.policy.default_action, None)
}

pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
