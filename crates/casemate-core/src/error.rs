use thiserror::Error;

pub type Result<T> = std::result::Result<T, CasemateError>;

#[derive(Debug, Error)]
pub enum CasemateError {
    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("canonicalization failed: {0}")]
    CanonicalizationFailed(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("destination pin violation: {0}")]
    DestinationPinRequired(String),

    #[error("replay detected: {0}")]
    ReplayDetected(String),

    #[error("approval invalid: {0}")]
    ApprovalInvalid(String),

    #[error("approval expired: {0}")]
    ApprovalExpired(String),

    #[error("kill switch active: {0}")]
    KillSwitchActive(String),

    #[error("quota or spend limit exceeded: {0}")]
    QuotaExceeded(String),

    #[error("egress blocked: {0}")]
    EgressBlocked(String),

    #[error("crypto error: {0}")]
    CryptoError(String),

    #[error("storage error: {0}")]
    StorageError(String),

    #[error("adapter error: {0}")]
    AdapterError(String),

    #[error("audit ledger corrupt: {0}")]
    AuditCorrupt(String),

    #[error("internal error: {0}")]
    Internal(String),
}
