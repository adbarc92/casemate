use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustodyContract {
    Brokered,
    DerivedDisclosed,
    RootDisclosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskClass {
    ReadOnly,
    Mutating,
    ExternalVisible,
    Destructive,
    MintsCredential,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowLabel {
    Untrusted(String),
    Private(String),
    Pii,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationRule {
    pub operation: String,
    pub resources: Vec<String>,
    pub max_calls: u32,
    pub step_up: bool,
    pub risk_class: RiskClass,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseSpec {
    pub lease_id: String,
    pub principal: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub policy_version: String,
    pub contract: CustodyContract,
    pub delegable: bool,
    pub max_delegation_depth: u8,
    pub rules: Vec<OperationRule>,
}

#[derive(Debug, Error)]
pub enum LeaseError {
    #[error("invalid lease: {0}")]
    InvalidLease(&'static str),
    #[error("invalid signing key or signature")]
    InvalidSignature,
    #[error("delegation disabled or depth limit reached")]
    DelegationDenied,
    #[error("delegation widens {0}")]
    Widening(&'static str),
    #[error("lease is not valid yet")]
    NotYetValid,
    #[error("lease expired")]
    Expired,
    #[error("operation or resource denied")]
    Denied,
    #[error("operation budget exhausted")]
    BudgetExhausted,
    #[error("broken receipt chain at sequence {0}")]
    BrokenChain(u64),
    #[error("receipt checkpoint does not match the journal")]
    CheckpointMismatch,
    #[error("custody operation failed")]
    Custody,
}
