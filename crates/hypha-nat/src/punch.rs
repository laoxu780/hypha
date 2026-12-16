use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use hypha_protocol::NodeId;
use rand::Rng;

const DEFAULT_PUNCH_COOLDOWN: Duration = Duration::from_secs(5);

/// Manages UDP hole-punching state and rate-limiting for "Relay-first, Upgrade-to-Direct".
pub struct HolePuncher {
    cooldown: Duration,
    last_attempt: HashMap<NodeId, Instant>,
    observed_external: Option<SocketAddr>,
}

impl Default for HolePuncher {
    fn default() -> Self {
        Self::new(DEFAULT_PUNCH_COOLDOWN)
    }
}

impl HolePuncher {
    pub fn new(cooldown: Duration) -> Self {
        Self {
            cooldown,
            last_attempt: HashMap::new(),
            observed_external: None,
        }
    }

    pub fn reset_network(&mut self) {
        self.last_attempt.clear();
        self.observed_external = None;
    }

    pub fn update_external_addr(&mut self, addr: SocketAddr) -> bool {
        if addr.ip().is_unspecified() || addr.port() == 0 {
            return false;
        }
        let changed = self.observed_external != Some(addr);
        self.observed_external = Some(addr);
        changed
    }

    pub fn external_addr(&self) -> Option<SocketAddr> {
        self.observed_external
    }

    pub fn should_initiate(&self, peer_id: NodeId) -> bool {
        match self.last_attempt.get(&peer_id) {
            None => true,
            Some(t) => t.elapsed() >= self.cooldown,
        }
    }

    pub fn record_attempt(&mut self, peer_id: NodeId) -> u64 {
        self.last_attempt.insert(peer_id, Instant::now());
        rand::thread_rng().gen()
    }

    /// Collects deduplicated candidate UDP endpoints to advertise during hole-punching.
    pub fn gather_candidates(
        &self,
        configured_public: &[SocketAddr],
        local_addr: SocketAddr,
    ) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        if let Some(ext) = self.observed_external {
            out.push(ext);
        }
        for &ep in configured_public {
            if !ep.ip().is_unspecified() && ep.port() != 0 && !out.contains(&ep) {
                out.push(ep);
            }
        }
        if !local_addr.ip().is_unspecified() && local_addr.port() != 0 && !out.contains(&local_addr)
        {
            out.push(local_addr);
        }
        out
    }
}
