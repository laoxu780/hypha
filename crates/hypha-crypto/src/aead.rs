use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::RngCore;

use crate::error::CryptoError;

const NONCE_LEN: usize = 12;

/// Encrypts plaintext using ChaCha20-Poly1305 with a fresh random 12-byte nonce prepended.
pub fn encrypt_with_secret(secret: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(secret.into());
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| CryptoError::AeadFailed)?;

    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts ciphertext produced by `encrypt_with_secret`.
pub fn decrypt_with_secret(secret: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if data.len() < NONCE_LEN + 16 {
        return Err(CryptoError::PayloadTooShort);
    }
    let cipher = ChaCha20Poly1305::new(secret.into());
    let nonce = Nonce::from_slice(&data[..NONCE_LEN]);
    cipher
        .decrypt(nonce, &data[NONCE_LEN..])
        .map_err(|_| CryptoError::AeadFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_roundtrip() {
        let key = [7u8; 32];
        let ct = encrypt_with_secret(&key, b"secret join payload").unwrap();
        let pt = decrypt_with_secret(&key, &ct).unwrap();
        assert_eq!(pt, b"secret join payload");
    }
}
