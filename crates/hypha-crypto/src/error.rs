use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid signature")]
    InvalidSignature,

    #[error("invalid key length")]
    InvalidKeyLength,

    #[error("certificate or token expired")]
    Expired,

    #[error("peer public key mismatch")]
    PeerKeyMismatch,

    #[error("aead encryption/decryption failed")]
    AeadFailed,

    #[error("noise protocol error: {0}")]
    Noise(String),

    #[error("a simultaneous local handshake takes precedence")]
    SimultaneousHandshake,

    #[error("no active session for peer {0}")]
    NoSession(u32),

    #[error("session id mismatch: expected {expected}, got {actual}")]
    SessionMismatch { expected: u32, actual: u32 },

    #[error("replayed or too-old packet nonce: {0}")]
    ReplayDetected(u64),

    #[error("packet payload too short")]
    PayloadTooShort,

    #[error("invalid Noise packet buffer length")]
    InvalidBufferLength,

    #[error("Noise session send nonce exhausted")]
    NonceExhausted,
}
