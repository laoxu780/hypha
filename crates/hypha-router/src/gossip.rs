use hypha_crypto::{sign_peer_adv, sign_subnet_adv, verify_peer_adv, verify_subnet_adv};
use hypha_protocol::{
    GossipDigestPayload, GossipFetchPayload, GossipMessage, LinkMetric, PeerAdvertisement,
    SubnetAdvertisement,
};
use std::time::Instant;

use crate::MeshRouter;

impl MeshRouter {
    /// Builds a signed PeerAdvertisement representing this node's current endpoints and direct links.
    pub fn build_local_advertisement(&mut self, now_secs: u64) -> PeerAdvertisement {
        self.refresh_local_advertisement(now_secs).clone()
    }

    fn refresh_local_advertisement(&mut self, now_secs: u64) -> &PeerAdvertisement {
        let refresh = self.local_advertisement.as_ref().is_none_or(|cached| {
            cached.neighbors.len() != self.direct_links.len()
                || cached.neighbors.iter().any(|old| {
                    self.direct_links.get(&old.peer_id).is_none_or(|link| {
                        crate::rtt_changed_significantly(old.rtt_ms, link.rtt_ms)
                    })
                })
        });
        if refresh {
            let mut neighbors: Vec<_> = self
                .direct_links
                .iter()
                .map(|(&peer_id, link)| LinkMetric {
                    peer_id,
                    rtt_ms: link.rtt_ms,
                    direct: true,
                })
                .collect();
            neighbors.sort_unstable_by_key(|link| link.peer_id);
            self.local_seq = self.local_seq.saturating_add(1);
            let mut adv = PeerAdvertisement {
                cert: self.local_cert.clone(),
                seq: self.local_seq,
                endpoints: self.local_endpoints.clone(),
                neighbors,
                timestamp: now_secs,
                signature: Vec::new(),
            };
            sign_peer_adv(&self.local_ed25519_secret, &mut adv);
            self.local_advertisement = Some(adv);
        }
        self.local_advertisement
            .as_ref()
            .expect("local advertisement is initialized")
    }

    /// Builds a GossipMessage containing our own signed advertisement, all verified peer advertisements,
    /// the latest CA-signed CRL, and all signed Subnet Router advertisements.
    pub fn build_gossip_message(&mut self, now_secs: u64) -> GossipMessage {
        let mut advs = Vec::with_capacity(self.peers.len() + 1);
        advs.push(self.build_local_advertisement(now_secs));
        for adv in self.peers.values() {
            if !adv.signature.is_empty() && !self.revoked_ids.contains(&adv.cert.node_id) {
                advs.push(adv.clone());
            }
        }

        let mut subnets = Vec::new();
        if !self.local_advertised_routes.is_empty() || self.local_subnet_published {
            let mut local_sub = SubnetAdvertisement {
                node_id: self.local_cert.node_id,
                seq: self.local_subnet_seq.max(1),
                routes: self.local_advertised_routes.clone(),
                signature: Vec::new(),
            };
            sign_subnet_adv(&self.local_ed25519_secret, &mut local_sub);
            subnets.push(local_sub);
        }
        for sub in self.peer_subnets.values() {
            if !self.revoked_ids.contains(&sub.node_id) {
                subnets.push(sub.clone());
            }
        }

        GossipMessage {
            advertisements: advs,
            crl: self.crl.clone(),
            subnets,
        }
    }

    /// Splits a full Gossip snapshot into MTU-safe `GossipMessage` chunks (`<= max_payload_bytes`,
    /// e.g. 1050 bytes) so Gossip UDP datagrams NEVER fragment across PPPoE / CGNAT / IPv6 links,
    /// even in large meshes with dozens of nodes!
    pub fn build_gossip_chunks(
        &mut self,
        now_secs: u64,
        max_payload_bytes: usize,
    ) -> Vec<GossipMessage> {
        let full = self.build_gossip_message(now_secs);
        split_gossip_into_chunks(full, max_payload_bytes)
    }

    /// Builds a compact Gossip Digest containing only `(NodeId, seq)` pairs, CRL seq, and ACL seq.
    /// Allows large meshes to stay silent during steady state instead of broadcasting full snapshots.
    pub fn build_gossip_digest(&mut self, acl_seq: u64) -> GossipDigestPayload {
        self.refresh_local_advertisement(hypha_protocol::now_unix_secs());
        let mut peer_seqs = Vec::with_capacity(self.peers.len() + 1);
        peer_seqs.push((self.local_cert.node_id, self.local_seq));
        for (&id, adv) in &self.peers {
            if !adv.signature.is_empty() && !self.revoked_ids.contains(&id) {
                peer_seqs.push((id, adv.seq));
            }
        }
        let mut subnet_seqs = Vec::with_capacity(self.peer_subnets.len() + 1);
        if !self.local_advertised_routes.is_empty() || self.local_subnet_published {
            subnet_seqs.push((self.local_cert.node_id, self.local_subnet_seq.max(1)));
        }
        for (&id, sub) in &self.peer_subnets {
            if !self.revoked_ids.contains(&id) {
                subnet_seqs.push((id, sub.seq));
            }
        }
        GossipDigestPayload {
            peer_seqs,
            subnet_seqs,
            crl_seq: self.crl.as_ref().map(|c| c.seq).unwrap_or(0),
            acl_seq,
        }
    }

    /// Compares a remote peer's `GossipDigestPayload` against local state and returns a
    /// `GossipFetchPayload` requesting ONLY strictly newer or missing entries.
    pub fn diff_gossip_digest(
        &self,
        remote: &GossipDigestPayload,
        local_acl_seq: u64,
    ) -> GossipFetchPayload {
        let mut want_peers = Vec::new();
        for &(id, remote_seq) in &remote.peer_seqs {
            if id == self.local_cert.node_id || self.revoked_ids.contains(&id) {
                continue;
            }
            let local_seq = self
                .peers
                .get(&id)
                .filter(|p| !p.signature.is_empty())
                .map(|p| p.seq)
                .unwrap_or(0);
            if remote_seq > local_seq {
                want_peers.push(id);
            }
        }
        let mut want_subnets = Vec::new();
        for &(id, remote_seq) in &remote.subnet_seqs {
            if id == self.local_cert.node_id || self.revoked_ids.contains(&id) {
                continue;
            }
            let local_seq = self.peer_subnets.get(&id).map(|s| s.seq).unwrap_or(0);
            if remote_seq > local_seq {
                want_subnets.push(id);
            }
        }
        let local_crl_seq = self.crl.as_ref().map(|c| c.seq).unwrap_or(0);
        GossipFetchPayload {
            want_peers,
            want_subnets,
            want_crl: remote.crl_seq > local_crl_seq,
            want_acl: remote.acl_seq > local_acl_seq,
        }
    }

    /// Builds MTU-safe `GossipMessage` chunks containing ONLY the entries requested by `GossipFetchPayload`.
    pub fn build_gossip_chunks_for_fetch(
        &mut self,
        req: &GossipFetchPayload,
        now_secs: u64,
        max_payload_bytes: usize,
    ) -> Vec<GossipMessage> {
        let mut advs = Vec::new();
        for &id in &req.want_peers {
            if id == self.local_cert.node_id {
                advs.push(self.build_local_advertisement(now_secs));
            } else if let Some(adv) = self.peers.get(&id) {
                if !adv.signature.is_empty() && !self.revoked_ids.contains(&id) {
                    advs.push(adv.clone());
                }
            }
        }
        let mut subnets = Vec::new();
        for &id in &req.want_subnets {
            if id == self.local_cert.node_id
                && (!self.local_advertised_routes.is_empty() || self.local_subnet_published)
            {
                let mut local_sub = SubnetAdvertisement {
                    node_id: self.local_cert.node_id,
                    seq: self.local_subnet_seq.max(1),
                    routes: self.local_advertised_routes.clone(),
                    signature: Vec::new(),
                };
                sign_subnet_adv(&self.local_ed25519_secret, &mut local_sub);
                subnets.push(local_sub);
            } else if let Some(sub) = self.peer_subnets.get(&id) {
                if !self.revoked_ids.contains(&id) {
                    subnets.push(sub.clone());
                }
            }
        }
        let crl = if req.want_crl { self.crl.clone() } else { None };
        if advs.is_empty() && subnets.is_empty() && crl.is_none() {
            return Vec::new();
        }
        split_gossip_into_chunks(
            GossipMessage {
                advertisements: advs,
                crl,
                subnets,
            },
            max_payload_bytes,
        )
    }

    /// Verifies and applies a CA-signed CRL, immediately evicting revoked nodes from the mesh.
    /// Verifies and merges incoming Gossip peer advertisements, CRLs, and Subnet advertisements.
    pub fn ingest_gossip(&mut self, msg: GossipMessage, now_secs: u64) -> usize {
        let mut updated = 0usize;
        if let Some(crl) = msg.crl {
            if self.ingest_crl(crl) {
                updated += 1;
            }
        }
        for adv in msg.advertisements {
            let id = adv.cert.node_id;
            if id == self.local_cert.node_id || self.revoked_ids.contains(&id) {
                continue;
            }
            if self
                .peers
                .get(&id)
                .is_some_and(|existing| !existing.signature.is_empty() && adv.seq <= existing.seq)
            {
                continue;
            }
            if verify_peer_adv(&self.ca_pub, &adv, now_secs).is_err() {
                tracing::warn!(peer_id = id, "rejected unverified peer advertisement");
                continue;
            }
            if self.reconcile_virtual_ip(&adv.cert) {
                self.ip_to_node.insert(adv.cert.virtual_ip, id);
                self.name_to_node.insert(adv.cert.name.to_lowercase(), id);
                self.peers.insert(id, adv);
                self.peer_last_heard.insert(id, Instant::now());
                updated += 1;
            }
        }
        for sub in msg.subnets {
            let id = sub.node_id;
            if id == self.local_cert.node_id || self.revoked_ids.contains(&id) {
                continue;
            }
            let Some(ed_pub) = self.peers.get(&id).map(|p| p.cert.ed25519_pub) else {
                continue;
            };
            if self
                .peer_subnets
                .get(&id)
                .is_some_and(|existing| sub.seq <= existing.seq)
            {
                continue;
            }
            if verify_subnet_adv(&ed_pub, &sub).is_err() {
                tracing::warn!(peer_id = id, "rejected unverified subnet advertisement");
                continue;
            }
            self.peer_subnets.insert(id, sub);
            updated += 1;
        }
        if updated > 0 {
            self.recompute_routes();
        }
        updated
    }
}

fn split_gossip_into_chunks(full: GossipMessage, max_payload_bytes: usize) -> Vec<GossipMessage> {
    if bincode::serialized_size(&full).unwrap_or(u64::MAX) as usize <= max_payload_bytes {
        return vec![full];
    }

    let mut chunks: Vec<GossipMessage> = Vec::new();
    let mut cur = GossipMessage {
        advertisements: Vec::new(),
        crl: full.crl,
        subnets: Vec::new(),
    };

    for adv in full.advertisements {
        cur.advertisements.push(adv);
        let sz = bincode::serialized_size(&cur).unwrap_or(u64::MAX) as usize;
        if sz > max_payload_bytes && cur.advertisements.len() > 1 {
            let overflow = cur.advertisements.pop().unwrap();
            chunks.push(cur);
            cur = GossipMessage {
                advertisements: vec![overflow],
                crl: None,
                subnets: Vec::new(),
            };
        }
    }

    for sub in full.subnets {
        cur.subnets.push(sub);
        let sz = bincode::serialized_size(&cur).unwrap_or(u64::MAX) as usize;
        if sz > max_payload_bytes
            && (!cur.advertisements.is_empty() || cur.crl.is_some() || cur.subnets.len() > 1)
        {
            let overflow = cur.subnets.pop().unwrap();
            chunks.push(cur);
            cur = GossipMessage {
                advertisements: Vec::new(),
                crl: None,
                subnets: vec![overflow],
            };
        }
    }

    if !cur.advertisements.is_empty() || cur.crl.is_some() || !cur.subnets.is_empty() {
        chunks.push(cur);
    }
    chunks
}
