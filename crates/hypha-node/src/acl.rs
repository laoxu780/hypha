use arc_swap::{ArcSwap, ArcSwapOption};
use hypha_protocol::recover_lock;

use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use hypha_crypto::verify_acl_policy;
use hypha_protocol::{
    compile_policy, eval_compiled, AclAction, AclMode, CompiledPolicy, NodeId, SignedAclPolicy,
};

const CONNTRACK_SHARDS: usize = 16;
const MAX_CONNTRACK_ENTRIES: usize = 16_384 / CONNTRACK_SHARDS;
const TCP_CONNTRACK_TTL: Duration = Duration::from_secs(300);
const UDP_CONNTRACK_TTL: Duration = Duration::from_secs(60);
const ICMP_CONNTRACK_TTL: Duration = Duration::from_secs(15);

fn persist_policy(path: &Path, policy: &SignedAclPolicy, migrate: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(&bincode::serialize(policy)?)?;
    file.as_file().sync_all()?;
    if migrate {
        match file.persist_noclobber(path) {
            Ok(_) => (),
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error.into()),
        }
    } else {
        file.persist(path)?;
    }
    Ok(())
}

pub use hypha_protocol::{evaluate_policy_offline, IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP};

/// Zero-allocation parsed L3/L4 header fields of an IPv4 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedIpPacket {
    pub proto: u8,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
}

impl ParsedIpPacket {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() < 20 || (raw[0] >> 4) != 4 {
            return None;
        }
        let ihl = ((raw[0] & 0x0F) as usize) * 4;
        if ihl < 20 || raw.len() < ihl {
            return None;
        }
        let proto = raw[9];
        let src_ip = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
        let dst_ip = Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]);

        let (src_port, dst_port, tcp_flags) = match proto {
            IPPROTO_TCP if raw.len() >= ihl + 14 => (
                u16::from_be_bytes([raw[ihl], raw[ihl + 1]]),
                u16::from_be_bytes([raw[ihl + 2], raw[ihl + 3]]),
                raw[ihl + 13],
            ),
            IPPROTO_UDP if raw.len() >= ihl + 4 => (
                u16::from_be_bytes([raw[ihl], raw[ihl + 1]]),
                u16::from_be_bytes([raw[ihl + 2], raw[ihl + 3]]),
                0,
            ),
            IPPROTO_ICMP if raw.len() >= ihl + 8 => {
                // Use ICMP Echo identifier as synthetic port for stateful Echo Request/Reply matching
                let icmp_id = u16::from_be_bytes([raw[ihl + 4], raw[ihl + 5]]);
                (icmp_id, icmp_id, 0)
            }
            _ => (0, 0, 0),
        };

        Some(Self {
            proto,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            tcp_flags,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    proto: u8,
    local_ip: Ipv4Addr,
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
}

/// Lightweight bounded Stateful Connection Tracking table allowing return traffic for
/// unidirectional ACL rules (e.g., `mac -> unraid:22` allowed while `unraid -> mac:*` denied).
struct ConntrackTable {
    entries: HashMap<FlowKey, Instant>,
    last_sweep: Instant,
}

impl ConntrackTable {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            last_sweep: Instant::now(),
        }
    }

    fn ttl_for_proto(proto: u8) -> Duration {
        match proto {
            IPPROTO_TCP => TCP_CONNTRACK_TTL,
            IPPROTO_UDP => UDP_CONNTRACK_TTL,
            IPPROTO_ICMP => ICMP_CONNTRACK_TTL,
            _ => UDP_CONNTRACK_TTL,
        }
    }

    fn record_outbound(&mut self, key: FlowKey) {
        let now = Instant::now();
        if self.entries.len() >= MAX_CONNTRACK_ENTRIES
            || self.last_sweep.elapsed() >= Duration::from_secs(30)
        {
            self.entries.retain(|_, exp| *exp > now);
            self.last_sweep = now;
            if self.entries.len() >= MAX_CONNTRACK_ENTRIES {
                // Evict oldest ~10% when saturated
                let to_drop = MAX_CONNTRACK_ENTRIES / 10;
                let keys: Vec<FlowKey> = self.entries.keys().take(to_drop).copied().collect();
                for k in keys {
                    self.entries.remove(&k);
                }
            }
        }
        self.entries
            .insert(key, now + Self::ttl_for_proto(key.proto));
    }

    /// Checks whether an incoming packet matches a previously allowed outbound flow (reverse 5-tuple).
    fn check_return_traffic(&mut self, rev_key: FlowKey) -> bool {
        let now = Instant::now();
        if let Some(exp) = self.entries.get_mut(&rev_key) {
            if *exp > now {
                *exp = now + Self::ttl_for_proto(rev_key.proto);
                return true;
            }
            self.entries.remove(&rev_key);
        }
        false
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

struct Conntrack([Mutex<ConntrackTable>; CONNTRACK_SHARDS]);

impl Conntrack {
    fn new() -> Self {
        Self(std::array::from_fn(|_| Mutex::new(ConntrackTable::new())))
    }

    fn shard(&self, key: &FlowKey) -> &Mutex<ConntrackTable> {
        let mut hash = DefaultHasher::new();
        key.hash(&mut hash);
        &self.0[hash.finish() as usize % CONNTRACK_SHARDS]
    }

    fn record_outbound(&self, pkt: &ParsedIpPacket) {
        let key = FlowKey {
            proto: pkt.proto,
            local_ip: pkt.src_ip,
            local_port: pkt.src_port,
            remote_ip: pkt.dst_ip,
            remote_port: pkt.dst_port,
        };
        recover_lock(self.shard(&key).lock()).record_outbound(key);
    }

    fn check_return_traffic(&self, pkt: &ParsedIpPacket) -> bool {
        let key = FlowKey {
            proto: pkt.proto,
            local_ip: pkt.dst_ip,
            local_port: pkt.dst_port,
            remote_ip: pkt.src_ip,
            remote_port: pkt.src_port,
        };
        recover_lock(self.shard(&key).lock()).check_return_traffic(key)
    }

    fn len(&self) -> usize {
        self.0
            .iter()
            .map(|shard| recover_lock(shard.lock()).len())
            .sum()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAclIdentity {
    pub node_id: NodeId,
    pub name: String,
    pub virtual_ip: Ipv4Addr,
    pub advertised_cidrs: Vec<(u32, u32)>,
    pub is_exit_node: bool,
}

pub use hypha_protocol::AclStatusSnapshot;

#[derive(PartialEq, Eq)]
struct IndexedPeer {
    identity: PeerAclIdentity,
    name_lower: String,
}

struct PeerDirectory {
    local_id: NodeId,
    local_name_lower: String,
    local_ip: Ipv4Addr,
    by_id: HashMap<NodeId, IndexedPeer>,
    ip_to_name_lower: HashMap<Ipv4Addr, String>,
    mesh_ips: HashSet<Ipv4Addr>,
}

/// Thread-safe, lock-minimized Mesh ACL & Stateful Conntrack Engine.
/// Packet checks read policy and peer metadata from atomic snapshots.
pub struct AclEngine {
    policy: ArcSwapOption<CompiledPolicy>,
    policy_writer: Mutex<()>,
    peers: ArcSwap<PeerDirectory>,
    conntrack: Conntrack,
    allowed_packets: AtomicU64,
    denied_packets: AtomicU64,
    spoof_dropped: AtomicU64,
}

impl AclEngine {
    pub fn new(local_id: NodeId, local_name: String, local_ip: Ipv4Addr) -> Self {
        let mut dir = PeerDirectory {
            local_id,
            local_name_lower: local_name.to_lowercase(),
            local_ip,
            by_id: HashMap::new(),
            ip_to_name_lower: HashMap::new(),
            mesh_ips: HashSet::new(),
        };
        dir.ip_to_name_lower
            .insert(local_ip, dir.local_name_lower.clone());
        dir.mesh_ips.insert(local_ip);
        Self {
            policy: ArcSwapOption::empty(),
            policy_writer: Mutex::new(()),
            peers: ArcSwap::from_pointee(dir),
            conntrack: Conntrack::new(),
            allowed_packets: AtomicU64::new(0),
            denied_packets: AtomicU64::new(0),
            spoof_dropped: AtomicU64::new(0),
        }
    }

    pub fn update_peers(&self, list: Vec<PeerAclIdentity>) {
        let current = self.peers.load();
        if list.len() == current.by_id.len()
            && list.iter().all(|p| {
                current
                    .by_id
                    .get(&p.node_id)
                    .is_some_and(|old| old.identity == *p)
            })
        {
            return;
        }
        let mut dir = PeerDirectory {
            local_id: current.local_id,
            local_ip: current.local_ip,
            local_name_lower: current.local_name_lower.clone(),
            by_id: HashMap::with_capacity(list.len()),
            ip_to_name_lower: HashMap::with_capacity(list.len() + 1),
            mesh_ips: HashSet::with_capacity(list.len() + 1),
        };
        dir.ip_to_name_lower
            .insert(dir.local_ip, dir.local_name_lower.clone());
        dir.mesh_ips.insert(dir.local_ip);
        for identity in list {
            let name_lower = identity.name.to_lowercase();
            dir.ip_to_name_lower
                .insert(identity.virtual_ip, name_lower.clone());
            dir.mesh_ips.insert(identity.virtual_ip);
            dir.by_id.insert(
                identity.node_id,
                IndexedPeer {
                    identity,
                    name_lower,
                },
            );
        }
        self.peers.store(Arc::new(dir));
    }

    pub fn current_seq(&self) -> u64 {
        self.policy
            .load()
            .as_ref()
            .map(|p| p.signed.seq)
            .unwrap_or(0)
    }

    pub fn signed_policy(&self) -> Option<SignedAclPolicy> {
        self.policy.load().as_ref().map(|p| p.signed.clone())
    }

    /// Verifies CA signature + monotonic `seq`, installs the policy atomically, and optionally
    /// persists it to disk so it is enforced immediately on node reboot.
    pub fn ingest_signed_policy(
        &self,
        signed: SignedAclPolicy,
        ca_pub: &[u8; 32],
        persist_path: Option<&Path>,
    ) -> Result<bool> {
        verify_acl_policy(ca_pub, &signed)
            .map_err(|e| anyhow!("ACL CA signature verification failed: {e}"))?;
        let _writer = recover_lock(self.policy_writer.lock());
        let policy = self.policy.load();
        if signed.seq <= policy.as_ref().map_or(0, |current| current.signed.seq) {
            return Ok(false);
        }
        if let Some(path) = persist_path {
            if let Err(error) = persist_policy(path, &signed, false) {
                tracing::warn!(?path, %error, "could not persist verified Mesh ACL policy");
            }
        }
        tracing::info!(
            seq = signed.seq,
            mode = signed.mode.as_str(),
            default_action = signed.policy.default_action.as_str(),
            rules = signed.policy.rules.len(),
            "installed CA-signed Mesh ACL policy"
        );
        let compiled = compile_policy(signed);
        self.policy.store(Some(Arc::new(compiled)));
        Ok(true)
    }

    pub fn load_persisted(&self, path: &Path, ca_pub: &[u8; 32]) {
        let (bytes, migrate) = match std::fs::read(path) {
            Ok(bytes) => (bytes, false),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // Keep the shared legacy file for older binaries and for its signing CA.
                let Ok(bytes) = std::fs::read(path.with_file_name("acl.bin")) else {
                    return;
                };
                (bytes, true)
            }
            Err(error) => {
                tracing::warn!(?path, %error, "could not read saved Mesh ACL policy");
                return;
            }
        };
        let Ok(signed) = bincode::deserialize::<SignedAclPolicy>(&bytes) else {
            return;
        };
        if self
            .ingest_signed_policy(signed, ca_pub, None)
            .is_ok_and(|applied| applied)
            && migrate
        {
            if let Some(verified) = self.signed_policy() {
                if let Err(error) = persist_policy(path, &verified, true) {
                    tracing::warn!(?path, %error, "could not migrate the verified legacy Mesh ACL policy");
                }
            }
        }
    }

    /// Egress hook: checks outbound IPv4 packet before encrypting & transmitting.
    /// Records allowed outbound flows in Stateful Conntrack so return packets are always accepted.
    pub fn check_egress(&self, raw_ip: &[u8], dst_peer_id: NodeId, is_exit_traffic: bool) -> bool {
        let Some(pkt) = ParsedIpPacket::parse(raw_ip) else {
            return true;
        };
        let dir = self.peers.load();
        let policy_guard = self.policy.load();
        let Some(ref compiled) = *policy_guard else {
            // No ACL loaded yet: still track outbound flows so hot-applying an ACL doesn't break active sessions!
            self.conntrack.record_outbound(&pkt);
            self.allowed_packets.fetch_add(1, Ordering::Relaxed);
            return true;
        };

        // Check if this outbound packet is itself return traffic for an inbound session we accepted
        if !is_exit_traffic && self.conntrack.check_return_traffic(&pkt) {
            self.allowed_packets.fetch_add(1, Ordering::Relaxed);
            return true;
        }

        let action = Self::egress_action(compiled, &dir, &pkt, dst_peer_id, is_exit_traffic);

        match action {
            AclAction::Allow => {
                self.conntrack.record_outbound(&pkt);
                self.allowed_packets.fetch_add(1, Ordering::Relaxed);
                true
            }
            AclAction::Deny => {
                self.denied_packets.fetch_add(1, Ordering::Relaxed);
                if compiled.signed.mode == AclMode::Audit {
                    tracing::info!(
                        src = %dir.local_name_lower,
                        dst_ip = %pkt.dst_ip,
                        proto = pkt.proto,
                        dst_port = pkt.dst_port,
                        "ACL audit: would deny egress packet"
                    );
                    self.conntrack.record_outbound(&pkt);
                    true
                } else {
                    tracing::debug!(
                        src = %dir.local_name_lower,
                        dst_ip = %pkt.dst_ip,
                        proto = pkt.proto,
                        dst_port = pkt.dst_port,
                        "ACL denied egress packet"
                    );
                    false
                }
            }
        }
    }

    pub(crate) fn permits_exit_egress(&self, raw_ip: &[u8], dst_peer_id: NodeId) -> bool {
        let Some(pkt) = ParsedIpPacket::parse(raw_ip) else {
            return false;
        };
        let dir = self.peers.load();
        self.policy.load().as_ref().is_none_or(|compiled| {
            compiled.signed.mode == AclMode::Audit
                || Self::egress_action(compiled, &dir, &pkt, dst_peer_id, true) == AclAction::Allow
        })
    }

    fn egress_action(
        compiled: &CompiledPolicy,
        dir: &PeerDirectory,
        pkt: &ParsedIpPacket,
        dst_peer_id: NodeId,
        is_exit_traffic: bool,
    ) -> AclAction {
        let exit_name = is_exit_traffic.then(|| {
            dir.by_id
                .get(&dst_peer_id)
                .map(|peer| peer.name_lower.as_str())
                .unwrap_or_default()
        });
        let dst_name = dir
            .ip_to_name_lower
            .get(&pkt.dst_ip)
            .map(String::as_str)
            .unwrap_or_default();
        eval_compiled(
            compiled,
            &dir.local_name_lower,
            pkt.src_ip,
            dst_name,
            pkt.dst_ip,
            pkt.proto,
            pkt.dst_port,
            is_exit_traffic,
            exit_name,
        )
        .0
    }

    /// Ingress hook (true zero-trust security boundary):
    /// 1. Anti-Spoofing check against authenticated Noise `src_id`
    /// 2. Stateful Conntrack reverse-flow check (allows return packets for our outbound connections)
    /// 3. CA-signed ACL rule evaluation (for local host, LAN subnet forwarding, and Exit Node traffic)
    pub fn check_ingress(&self, src_id: NodeId, raw_ip: &[u8]) -> bool {
        let Some(pkt) = ParsedIpPacket::parse(raw_ip) else {
            return true;
        };
        let dir = self.peers.load();
        let Some(src_peer) = dir.by_id.get(&src_id) else {
            self.spoof_dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        };

        // 1. Anti-Spoofing check:
        //    - Exact virtual_ip match is always valid
        //    - Verified advertised subnet CIDR match is valid
        //    - If `src_peer` is an Exit Node, any non-mesh IP is valid (external internet return traffic),
        //      but it may NEVER spoof another mesh peer's virtual IP!
        let src_u32 = u32::from(pkt.src_ip);
        let valid_src = pkt.src_ip == src_peer.identity.virtual_ip
            || src_peer
                .identity
                .advertised_cidrs
                .iter()
                .any(|&(net, mask)| (src_u32 & mask) == net)
            || (src_peer.identity.is_exit_node && !dir.mesh_ips.contains(&pkt.src_ip));

        if !valid_src {
            self.spoof_dropped.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                src_node = %src_peer.identity.name,
                spoofed_src_ip = %pkt.src_ip,
                "ACL anti-spoofing dropped packet with unauthorized source IP"
            );
            return false;
        }

        // 2. Stateful Conntrack check (return traffic for an outbound connection we initiated)
        if self.conntrack.check_return_traffic(&pkt) {
            self.allowed_packets.fetch_add(1, Ordering::Relaxed);
            return true;
        }

        let policy_guard = self.policy.load();
        let Some(ref compiled) = *policy_guard else {
            self.allowed_packets.fetch_add(1, Ordering::Relaxed);
            return true;
        };

        // Determine if this inbound packet is targeting us directly, our LAN subnet, or internet via us (Exit Node)
        let is_local_ip = pkt.dst_ip == dir.local_ip;
        let is_mesh_ip = dir.mesh_ips.contains(&pkt.dst_ip);
        let is_exit_traffic = !is_local_ip && !is_mesh_ip && !pkt.dst_ip.is_private();
        let dst_name = if is_local_ip {
            dir.local_name_lower.as_str()
        } else {
            dir.ip_to_name_lower
                .get(&pkt.dst_ip)
                .map(|s| s.as_str())
                .unwrap_or("")
        };
        let exit_name = if is_exit_traffic {
            Some(dir.local_name_lower.as_str())
        } else {
            None
        };

        let (action, _) = eval_compiled(
            compiled,
            &src_peer.name_lower,
            pkt.src_ip,
            dst_name,
            pkt.dst_ip,
            pkt.proto,
            pkt.dst_port,
            is_exit_traffic,
            exit_name,
        );

        match action {
            AclAction::Allow => {
                // Record the accepted inbound flow `(src -> dst)` verbatim so our outbound replies
                // `(dst -> src)` match `check_return_traffic` symmetrically in `check_egress`!
                self.conntrack.record_outbound(&pkt);
                self.allowed_packets.fetch_add(1, Ordering::Relaxed);
                true
            }
            AclAction::Deny => {
                self.denied_packets.fetch_add(1, Ordering::Relaxed);
                if compiled.signed.mode == AclMode::Audit {
                    tracing::info!(
                        src_node = %src_peer.identity.name,
                        dst_ip = %pkt.dst_ip,
                        proto = pkt.proto,
                        dst_port = pkt.dst_port,
                        "ACL audit: would deny ingress packet"
                    );
                    true
                } else {
                    tracing::debug!(
                        src_node = %src_peer.identity.name,
                        dst_ip = %pkt.dst_ip,
                        proto = pkt.proto,
                        dst_port = pkt.dst_port,
                        "ACL denied ingress packet"
                    );
                    false
                }
            }
        }
    }

    /// Checks whether `src_id` is authorized to access this node's legacy HTTP API or diagnostic RPC (`tcp:8081` by default).
    pub fn check_control_access(&self, src_id: NodeId, api_port: u16) -> bool {
        let dir = self.peers.load();
        let policy_guard = self.policy.load();
        let Some(ref compiled) = *policy_guard else {
            return true;
        };
        if src_id == dir.local_id {
            return true;
        }
        let Some(src_peer) = dir.by_id.get(&src_id) else {
            return false;
        };
        let (action, _) = eval_compiled(
            compiled,
            &src_peer.name_lower,
            src_peer.identity.virtual_ip,
            &dir.local_name_lower,
            dir.local_ip,
            IPPROTO_TCP,
            api_port,
            false,
            None,
        );
        match action {
            AclAction::Allow => true,
            AclAction::Deny => compiled.signed.mode == AclMode::Audit,
        }
    }

    pub fn status_snapshot(&self) -> AclStatusSnapshot {
        let policy_guard = self.policy.load();
        self.snapshot_for(policy_guard.as_deref())
    }

    pub fn detail(&self) -> hypha_protocol::ControlResponse {
        let policy_guard = self.policy.load();
        let compiled = policy_guard.as_deref();
        hypha_protocol::ControlResponse::AclDetail {
            seq: compiled.map(|p| p.signed.seq),
            mode: compiled.map(|p| p.signed.mode),
            policy: compiled.map(|p| p.signed.policy.clone()),
            stats: self.snapshot_for(compiled),
        }
    }

    fn snapshot_for(&self, compiled: Option<&CompiledPolicy>) -> AclStatusSnapshot {
        let (seq, mode, default_action, rule_count) = match compiled {
            Some(c) => (
                Some(c.signed.seq),
                Some(c.signed.mode.as_str().to_string()),
                Some(c.signed.policy.default_action.as_str().to_string()),
                c.signed.policy.rules.len(),
            ),
            None => (None, None, None, 0),
        };
        AclStatusSnapshot {
            seq,
            mode,
            default_action,
            rule_count,
            allowed_packets: self.allowed_packets.load(Ordering::Relaxed),
            denied_packets: self.denied_packets.load(Ordering::Relaxed),
            spoof_dropped: self.spoof_dropped.load(Ordering::Relaxed),
            conntrack_entries: self.conntrack.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypha_crypto::{generate_ed25519_keypair, sign_acl_policy};
    use hypha_protocol::{AclPolicy, AclRule};
    use std::collections::BTreeMap;

    fn make_tcp_ipv4(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[33] = 0x02; // SYN
        pkt
    }

    #[test]
    fn acl_enforces_rules_conntrack_and_anti_spoofing() {
        let (ca_sec, ca_pub) = generate_ed25519_keypair();
        let mut groups = BTreeMap::new();
        groups.insert("admin".into(), vec!["mac".into()]);
        groups.insert("guest".into(), vec!["friend".into()]);

        let policy = AclPolicy {
            default_action: AclAction::Deny,
            groups,
            rules: vec![
                AclRule {
                    action: AclAction::Allow,
                    src: vec!["group:admin".into()],
                    dst: vec!["*:*".into()],
                },
                AclRule {
                    action: AclAction::Allow,
                    src: vec!["group:guest".into()],
                    dst: vec!["unraid:443,8096".into()],
                },
            ],
        };
        let mut signed = SignedAclPolicy {
            seq: 1,
            issued_at: 100,
            mode: AclMode::Enforce,
            policy,
            ca_signature: vec![],
        };
        sign_acl_policy(&ca_sec, &mut signed);

        // Engine running on `mac` (100.64.0.2)
        let mac_acl = AclEngine::new(2, "mac".into(), Ipv4Addr::new(100, 64, 0, 2));
        mac_acl.update_peers(vec![
            PeerAclIdentity {
                node_id: 3,
                name: "unraid".into(),
                virtual_ip: Ipv4Addr::new(100, 64, 0, 3),
                advertised_cidrs: vec![],
                is_exit_node: false,
            },
            PeerAclIdentity {
                node_id: 4,
                name: "friend".into(),
                virtual_ip: Ipv4Addr::new(100, 64, 0, 4),
                advertised_cidrs: vec![],
                is_exit_node: false,
            },
        ]);
        assert!(mac_acl
            .ingest_signed_policy(signed.clone(), &ca_pub, None)
            .unwrap());

        // 1. Unsolicited `unraid -> mac:22` must be DENIED
        let unsolicited = make_tcp_ipv4(
            Ipv4Addr::new(100, 64, 0, 3),
            50000,
            Ipv4Addr::new(100, 64, 0, 2),
            22,
        );
        assert!(!mac_acl.check_ingress(3, &unsolicited));

        // 2. `mac -> unraid:22` is ALLOWED (admin -> *:*) and installs Conntrack state
        let outbound_ssh = make_tcp_ipv4(
            Ipv4Addr::new(100, 64, 0, 2),
            54321,
            Ipv4Addr::new(100, 64, 0, 3),
            22,
        );
        assert!(mac_acl.check_egress(&outbound_ssh, 3, false));

        // 3. Now `unraid:22 -> mac:54321` return packet MUST be ALLOWED by Stateful Conntrack!
        let return_ssh = make_tcp_ipv4(
            Ipv4Addr::new(100, 64, 0, 3),
            22,
            Ipv4Addr::new(100, 64, 0, 2),
            54321,
        );
        assert!(mac_acl.check_ingress(3, &return_ssh));

        // 4. Anti-spoofing: `friend` (id=4) pretending to have `unraid`'s IP (100.64.0.3) is DROPPED
        let spoofed = make_tcp_ipv4(
            Ipv4Addr::new(100, 64, 0, 3),
            22,
            Ipv4Addr::new(100, 64, 0, 2),
            54321,
        );
        assert!(!mac_acl.check_ingress(4, &spoofed));
        assert_eq!(mac_acl.status_snapshot().spoof_dropped, 1);

        // 5. Guest accessing `unraid` on 8096 vs 22 (on `unraid`'s engine)
        let unraid_acl = AclEngine::new(3, "unraid".into(), Ipv4Addr::new(100, 64, 0, 3));
        unraid_acl.update_peers(vec![PeerAclIdentity {
            node_id: 4,
            name: "friend".into(),
            virtual_ip: Ipv4Addr::new(100, 64, 0, 4),
            advertised_cidrs: vec![],
            is_exit_node: false,
        }]);
        unraid_acl
            .ingest_signed_policy(signed, &ca_pub, None)
            .unwrap();

        let guest_jellyfin = make_tcp_ipv4(
            Ipv4Addr::new(100, 64, 0, 4),
            40000,
            Ipv4Addr::new(100, 64, 0, 3),
            8096,
        );
        let guest_ssh = make_tcp_ipv4(
            Ipv4Addr::new(100, 64, 0, 4),
            40001,
            Ipv4Addr::new(100, 64, 0, 3),
            22,
        );
        assert!(unraid_acl.check_ingress(4, &guest_jellyfin));
        // The reverse flow is tracked, but Conntrack cannot authorize public exit use.
        let guest_reply = make_tcp_ipv4(
            Ipv4Addr::new(100, 64, 0, 3),
            8096,
            Ipv4Addr::new(100, 64, 0, 4),
            40000,
        );
        assert!(unraid_acl.check_egress(&guest_reply, 4, false));
        assert!(!unraid_acl.check_egress(&guest_reply, 4, true));
        assert!(!unraid_acl.check_ingress(4, &guest_ssh));
    }
}
