use hypha_crypto::verify_crl;
use hypha_protocol::{NodeId, RevocationList};

use crate::MeshRouter;

#[derive(Debug)]
pub enum CrlRejection {
    Signature,
    Stale { current_seq: u64 },
}

impl MeshRouter {
    pub fn ingest_crl(&mut self, crl: RevocationList) -> bool {
        match self.ingest_crl_checked(crl) {
            Ok(()) => true,
            Err(CrlRejection::Signature) => {
                tracing::warn!("rejected unverified CRL");
                false
            }
            Err(CrlRejection::Stale { .. }) => false,
        }
    }

    pub fn ingest_crl_checked(&mut self, crl: RevocationList) -> Result<(), CrlRejection> {
        verify_crl(&self.ca_pub, &crl).map_err(|_| CrlRejection::Signature)?;
        if let Some(existing) = &self.crl {
            if crl.seq <= existing.seq {
                return Err(CrlRejection::Stale {
                    current_seq: existing.seq,
                });
            }
        }
        let mut evicted = false;
        for &id in &crl.revoked_ids {
            self.revoked_ids.insert(id);
            if let Some(adv) = self.peers.remove(&id) {
                if self.ip_to_node.get(&adv.cert.virtual_ip) == Some(&id) {
                    self.ip_to_node.remove(&adv.cert.virtual_ip);
                }
                let lower = adv.cert.name.to_lowercase();
                if self.name_to_node.get(&lower) == Some(&id) {
                    self.name_to_node.remove(&lower);
                }
                evicted = true;
            }
            if self.direct_links.remove(&id).is_some() {
                evicted = true;
            }
            if self.peer_subnets.remove(&id).is_some() {
                evicted = true;
            }
            self.peer_last_heard.remove(&id);
        }
        self.crl = Some(crl);
        if evicted {
            tracing::info!("evicted revoked peer(s) from mesh routing table");
            self.recompute_routes();
        }
        Ok(())
    }

    pub fn is_revoked(&self, id: NodeId) -> bool {
        self.revoked_ids.contains(&id)
    }

    pub fn crl(&self) -> Option<&RevocationList> {
        self.crl.as_ref()
    }

    pub fn revoked_ids(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.revoked_ids.iter().copied()
    }
}
