use thiserror::Error;

#[derive(Debug, Error)]
pub enum NatError {
    #[error("invalid STUN packet: {0}")]
    InvalidStun(&'static str),

    #[error("STUN transaction ID mismatch")]
    TransactionMismatch,

    #[error("no mapped address attribute found in STUN response")]
    MissingMappedAddress,

    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("STUN request timed out")]
    Timeout,
}
