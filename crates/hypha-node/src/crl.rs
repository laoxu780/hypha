use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Result};
use hypha_crypto::verify_crl;
use hypha_protocol::RevocationList;
use hypha_router::MeshRouter;

pub(crate) fn store_path(config: Option<&PathBuf>, ca_pub: &[u8; 32]) -> Option<PathBuf> {
    config?
        .parent()
        .map(|dir| dir.join(format!("crl.{}.bin", hex::encode(ca_pub))))
}

pub(crate) fn load(path: &Path, router: &mut MeshRouter) {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return,
        Err(error) => {
            tracing::warn!(?path, %error, "could not read saved Mesh CRL");
            return;
        }
    };
    match bincode::deserialize(&bytes) {
        Ok(crl) => {
            router.ingest_crl(crl);
        }
        Err(error) => tracing::warn!(?path, %error, "could not decode saved Mesh CRL"),
    }
}

pub(crate) fn apply(
    router: &mut MeshRouter,
    ca_pub: &[u8; 32],
    path: Option<&Path>,
    crl: RevocationList,
) -> Result<()> {
    verify_crl(ca_pub, &crl).map_err(|_| anyhow!("CRL signature verification failed"))?;
    if let Some(existing) = router.crl() {
        anyhow::ensure!(
            crl.seq > existing.seq,
            "stale CRL sequence: must exceed {}",
            existing.seq
        );
    }
    let incoming: std::collections::HashSet<_> = crl.revoked_ids.iter().copied().collect();
    anyhow::ensure!(
        router.revoked_ids().all(|id| incoming.contains(&id)),
        "CRL must include all previously revoked node IDs"
    );
    if let Some(path) = path {
        persist(path, &crl)?;
    }
    router
        .ingest_crl_checked(crl)
        .map_err(|error| anyhow!("could not install verified CRL: {error:?}"))
}

fn persist(path: &Path, crl: &RevocationList) -> Result<()> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(&bincode::serialize(crl)?)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypha_config::{NodeConfig, DEFAULT_CIDR};

    #[test]
    fn memory_only_crl_rejects_an_incomplete_replacement() {
        let config = NodeConfig::init_network(
            "test".into(),
            "node".into(),
            DEFAULT_CIDR.into(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
            false,
            None,
        )
        .unwrap();
        let public = config.ca_pub().unwrap();
        let secret = config.ca_secret().unwrap().unwrap();
        let mut router = MeshRouter::new(
            config.cert().unwrap(),
            public,
            config.ed25519_secret().unwrap(),
            Vec::new(),
        );
        let signed = |seq, revoked_ids| {
            let mut crl = RevocationList {
                seq,
                revoked_ids,
                updated_at: 0,
                ca_signature: Vec::new(),
            };
            hypha_crypto::sign_crl(&secret, &mut crl);
            crl
        };
        apply(&mut router, &public, None, signed(1, vec![10])).unwrap();
        assert!(apply(&mut router, &public, None, signed(2, vec![11]))
            .unwrap_err()
            .to_string()
            .contains("previously revoked"));
        assert_eq!(router.crl().unwrap().seq, 1);
        apply(&mut router, &public, None, signed(2, vec![10, 11])).unwrap();
        assert_eq!(router.crl().unwrap().revoked_ids, [10, 11]);
    }
}
