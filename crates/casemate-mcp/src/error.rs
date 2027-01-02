use casemate_lease::LeaseError;
use casemate_packs::PackError;
use std::io;

#[derive(Debug, thiserror::Error)]
pub enum McpError {
    #[error(transparent)]
    Lease(#[from] LeaseError),
    #[error(transparent)]
    Pack(#[from] PackError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("step-up approval required for {digest_sha256}")]
    StepUpRequired { digest_sha256: String },
    #[error("operation denied: {0}")]
    OperationDenied(String),
    #[error("interpreter blocked: {0}")]
    InterpreterBlocked(String),
    #[error("explicit RootDisclosed opt-in required")]
    RootDisclosedOptInRequired,
    #[error("kill switch active")]
    KillSwitchActive,
    #[error("quota or spend limit exceeded: {0}")]
    QuotaExceeded(String),
    #[error("Canary token tripped; lease revoked")]
    CanaryRevoked,
    #[error("invalid request: {0}")]
    InvalidRequest(String),
}
