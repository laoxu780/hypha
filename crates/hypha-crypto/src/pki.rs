use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hypha_protocol::{
    InviteToken, NatReport, NodeCert, NodeId, NodeInfoReport, PeerAdvertisement, RevocationList,
    SessionResetPayload, SignedAclPolicy, SubnetAdvertisement,
};
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::error::CryptoError;

pub fn ed25519_public_key(secret: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(secret).verifying_key().to_bytes()
}

pub fn generate_ed25519_keypair() -> ([u8; 32], [u8; 32]) {
    let signing = SigningKey::generate(&mut OsRng);
    let verifying = signing.verifying_key();
    (signing.to_bytes(), verifying.to_bytes())
}

pub fn generate_x25519_keypair() -> ([u8; 32], [u8; 32]) {
    let secret = X25519StaticSecret::random_from_rng(OsRng);
    let public = X25519PublicKey::from(&secret);
    (secret.to_bytes(), public.to_bytes())
}

/// Deterministically derives a non-zero 32-bit NodeId from a node's X25519 public key.
pub fn derive_node_id(x25519_pub: &[u8; 32]) -> NodeId {
    // FNV-1a 32-bit hash over the public key bytes, ensuring non-zero ID.
    let mut hash: u32 = 0x811c9dc5;
    for &b in x25519_pub {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x01000193);
    }
    if hash == 0 {
        1
    } else {
        hash
    }
}

pub fn sign_node_cert(ca_secret: &[u8; 32], cert: &mut NodeCert) {
    let signing = SigningKey::from_bytes(ca_secret);
    let msg = cert.signing_bytes();
    let sig: Signature = signing.sign(&msg);
    cert.ca_signature = sig.to_bytes().to_vec();
}

pub fn verify_node_cert(
    ca_pub: &[u8; 32],
    cert: &NodeCert,
    now_secs: u64,
) -> Result<(), CryptoError> {
    if cert.expires_at > 0 && now_secs > cert.expires_at {
        return Err(CryptoError::Expired);
    }
    let verifying = VerifyingKey::from_bytes(ca_pub).map_err(|_| CryptoError::InvalidKeyLength)?;
    let sig_bytes: [u8; 64] = cert
        .ca_signature
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    verifying
        .verify(&cert.signing_bytes(), &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

pub fn verify_node_keys(
    cert: &NodeCert,
    ed25519_secret: &[u8; 32],
    x25519_secret: &[u8; 32],
) -> bool {
    let ed = SigningKey::from_bytes(ed25519_secret).verifying_key();
    let x = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*x25519_secret));
    ed.as_bytes() == &cert.ed25519_pub && x.as_bytes() == &cert.x25519_pub
}

pub fn sign_invite_token(ca_secret: &[u8; 32], token: &mut InviteToken) {
    let signing = SigningKey::from_bytes(ca_secret);
    let msg = token.signing_bytes();
    let sig: Signature = signing.sign(&msg);
    token.signature = sig.to_bytes().to_vec();
}

pub fn verify_invite_token(token: &InviteToken, now_secs: u64) -> Result<(), CryptoError> {
    if token.expires_at > 0 && now_secs > token.expires_at {
        return Err(CryptoError::Expired);
    }
    verify_node_cert(&token.ca_pub, &token.inviter_cert, now_secs)?;
    let verifying =
        VerifyingKey::from_bytes(&token.ca_pub).map_err(|_| CryptoError::InvalidKeyLength)?;
    let sig_bytes: [u8; 64] = token
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    verifying
        .verify(&token.signing_bytes(), &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

pub fn sign_peer_adv(node_ed25519_secret: &[u8; 32], adv: &mut PeerAdvertisement) {
    let signing = SigningKey::from_bytes(node_ed25519_secret);
    let msg = adv.signing_bytes();
    let sig: Signature = signing.sign(&msg);
    adv.signature = sig.to_bytes().to_vec();
}

pub fn verify_peer_adv(
    ca_pub: &[u8; 32],
    adv: &PeerAdvertisement,
    now_secs: u64,
) -> Result<(), CryptoError> {
    verify_node_cert(ca_pub, &adv.cert, now_secs)?;
    let verifying = VerifyingKey::from_bytes(&adv.cert.ed25519_pub)
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    let sig_bytes: [u8; 64] = adv
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    verifying
        .verify(&adv.signing_bytes(), &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

pub fn sign_crl(ca_secret: &[u8; 32], crl: &mut RevocationList) {
    let signing = SigningKey::from_bytes(ca_secret);
    let sig: Signature = signing.sign(&crl.signing_bytes());
    crl.ca_signature = sig.to_bytes().to_vec();
}

pub fn verify_crl(ca_pub: &[u8; 32], crl: &RevocationList) -> Result<(), CryptoError> {
    let verifying = VerifyingKey::from_bytes(ca_pub).map_err(|_| CryptoError::InvalidKeyLength)?;
    let sig_bytes: [u8; 64] = crl
        .ca_signature
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    verifying
        .verify(&crl.signing_bytes(), &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

pub fn sign_subnet_adv(node_ed25519_secret: &[u8; 32], adv: &mut SubnetAdvertisement) {
    let signing = SigningKey::from_bytes(node_ed25519_secret);
    let sig: Signature = signing.sign(&adv.signing_bytes());
    adv.signature = sig.to_bytes().to_vec();
}

pub fn verify_subnet_adv(
    node_ed25519_pub: &[u8; 32],
    adv: &SubnetAdvertisement,
) -> Result<(), CryptoError> {
    let verifying =
        VerifyingKey::from_bytes(node_ed25519_pub).map_err(|_| CryptoError::InvalidKeyLength)?;
    let sig_bytes: [u8; 64] = adv
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    verifying
        .verify(&adv.signing_bytes(), &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

pub fn sign_acl_policy(ca_secret: &[u8; 32], policy: &mut SignedAclPolicy) {
    let signing = SigningKey::from_bytes(ca_secret);
    let sig: Signature = signing.sign(&policy.signing_bytes());
    policy.ca_signature = sig.to_bytes().to_vec();
}

pub fn verify_acl_policy(ca_pub: &[u8; 32], policy: &SignedAclPolicy) -> Result<(), CryptoError> {
    let verifying = VerifyingKey::from_bytes(ca_pub).map_err(|_| CryptoError::InvalidKeyLength)?;
    let sig_bytes: [u8; 64] = policy
        .ca_signature
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    verifying
        .verify(&policy.signing_bytes(), &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

pub fn sign_session_reset(node_ed25519_secret: &[u8; 32], reset: &mut SessionResetPayload) {
    let signing = SigningKey::from_bytes(node_ed25519_secret);
    let sig: Signature = signing.sign(&reset.signing_bytes());
    reset.signature = sig.to_bytes().to_vec();
}

pub fn sign_nat_report(node_secret: &[u8; 32], report: &mut NatReport) {
    let signing = SigningKey::from_bytes(node_secret);
    report.signature = signing.sign(&report.signing_bytes()).to_bytes().to_vec();
}

pub fn sign_node_info(node_secret: &[u8; 32], report: &mut NodeInfoReport) {
    report.signature = SigningKey::from_bytes(node_secret)
        .sign(&report.signing_bytes())
        .to_bytes()
        .to_vec();
}

pub fn verify_node_info(
    node_public: &[u8; 32],
    report: &NodeInfoReport,
) -> Result<(), CryptoError> {
    if !report.valid_fields() {
        return Err(CryptoError::InvalidSignature);
    }
    let key = VerifyingKey::from_bytes(node_public).map_err(|_| CryptoError::InvalidKeyLength)?;
    let signature = Signature::try_from(report.signature.as_slice())
        .map_err(|_| CryptoError::InvalidSignature)?;
    key.verify_strict(&report.signing_bytes(), &signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

pub fn verify_nat_report(node_public: &[u8; 32], report: &NatReport) -> Result<(), CryptoError> {
    let verifying =
        VerifyingKey::from_bytes(node_public).map_err(|_| CryptoError::InvalidKeyLength)?;
    let signature = Signature::try_from(report.signature.as_slice())
        .map_err(|_| CryptoError::InvalidSignature)?;
    verifying
        .verify_strict(&report.signing_bytes(), &signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

pub fn verify_session_reset(
    node_ed25519_pub: &[u8; 32],
    reset: &SessionResetPayload,
) -> Result<(), CryptoError> {
    let verifying =
        VerifyingKey::from_bytes(node_ed25519_pub).map_err(|_| CryptoError::InvalidKeyLength)?;
    let sig_bytes: [u8; 64] = reset
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    verifying
        .verify(&reset.signing_bytes(), &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn cert_sign_and_verify() {
        let (ca_sec, ca_pub) = generate_ed25519_keypair();
        let (_, x_pub) = generate_x25519_keypair();
        let (_, e_pub) = generate_ed25519_keypair();

        let mut cert = NodeCert {
            node_id: derive_node_id(&x_pub),
            name: "alpha".into(),
            virtual_ip: Ipv4Addr::new(100, 64, 0, 1),
            cidr_prefix: 10,
            x25519_pub: x_pub,
            ed25519_pub: e_pub,
            is_relay: true,
            issued_at: 100,
            expires_at: 200,
            ca_signature: vec![],
        };
        sign_node_cert(&ca_sec, &mut cert);
        assert!(verify_node_cert(&ca_pub, &cert, 150).is_ok());
        assert!(verify_node_cert(&ca_pub, &cert, 250).is_err());

        cert.name = "tampered".into();
        assert!(verify_node_cert(&ca_pub, &cert, 150).is_err());
    }
}

#[cfg(test)]
mod node_info_tests {
    use super::*;

    #[test]
    fn node_info_signature_covers_its_domain_and_every_field() {
        let secret = [42; 32];
        let public = ed25519_public_key(&secret);
        let mut report = NodeInfoReport {
            node_id: 3,
            timestamp: 500,
            version: "0.2.3-beta.1+build".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            platform_hint: Some("unraid".into()),
            signature: Vec::new(),
        };
        sign_node_info(&secret, &mut report);
        assert!(report.signing_bytes().starts_with(b"hypha:node-info:v1"));
        assert!(verify_node_info(&public, &report).is_ok());
        let bytes = bincode::serialize(&report).unwrap();
        assert_eq!(
            bincode::deserialize::<NodeInfoReport>(&bytes).unwrap(),
            report
        );
        for mutate in [
            (|r: &mut NodeInfoReport| r.timestamp += 1) as fn(&mut NodeInfoReport),
            |r| r.node_id += 1,
            |r| r.version.push('3'),
            |r| r.os = "windows".into(),
            |r| r.arch = "aarch64".into(),
            |r| r.platform_hint = None,
        ] {
            let mut tampered = report.clone();
            mutate(&mut tampered);
            assert!(verify_node_info(&public, &tampered).is_err());
        }
        for invalid in ["<svg>".into(), "a".repeat(25), "".into(), "é".into()] {
            let mut invalid_report = report.clone();
            invalid_report.platform_hint = Some(invalid);
            sign_node_info(&secret, &mut invalid_report);
            assert!(verify_node_info(&public, &invalid_report).is_err());
        }
        report.version = "1".repeat(33);
        sign_node_info(&secret, &mut report);
        assert!(verify_node_info(&public, &report).is_err());
    }
}
