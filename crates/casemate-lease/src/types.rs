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

pub const MAX_WINDOW_SECS: u64 = 365 * 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallWindowQuota {
    pub limit: u32,
    pub window_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationRule {
    pub operation: String,
    pub resources: Vec<String>,
    pub max_calls: u32,
    pub step_up: bool,
    pub risk_class: RiskClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_calls_per_window: Option<CallWindowQuota>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_spend_cents: Option<u64>,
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

impl LeaseSpec {
    pub fn rule(&self, operation: &str) -> Option<&OperationRule> {
        self.rules.iter().find(|r| r.operation == operation)
    }
}

#[derive(Debug, Error)]
pub enum LeaseError {
    #[error("invalid canary key, lease ID or prefix")]
    InvalidCanary,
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
