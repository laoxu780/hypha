use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("packet too short: expected at least {expected} bytes, got {actual}")]
    PacketTooShort { expected: usize, actual: usize },

    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),

    #[error("unknown message type: {0}")]
    UnknownMsgType(u8),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("invalid invite token format: {0}")]
    InvalidInviteToken(String),
}
