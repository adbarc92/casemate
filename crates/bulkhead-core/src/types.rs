use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const APPROVAL_DOMAIN_V1: &str = "bulkhead.approval.v1";
pub const KILLSWITCH_DOMAIN_V1: &str = "bulkhead.killswitch.v1";
pub const MAX_APPROVAL_TTL_SECS: i64 = 168 * 3600; // 7 days
pub const MAX_KILLSWITCH_HEARTBEAT_AGE_SECS: i64 = 168 * 3600; // 7 days
pub const MAX_CLOCK_FUTURE_SKEW_SECS: i64 = 300; // 5 minutes

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    Approver,
    Agent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    SecretWrite,
    SecretList,
    SecretDelete,
    TokenManage,
    SyncPlan,
    SyncExecute,
    CapabilityCallRead,
    CapabilityCallWrite,
    AuditRead,
    KillSwitchUpdate,
}

impl Action {
    /// Minimum kill-switch level (1..=4) that blocks this action.
    /// Returns 5 only for AuditRead / KillSwitchUpdate so operators can inspect & recover.
    pub fn block_level(self) -> u8 {
        match self {
            Action::SyncExecute | Action::CapabilityCallWrite => 1,
            Action::CapabilityCallRead | Action::SyncPlan => 2,
            Action::SecretWrite | Action::SecretDelete | Action::TokenManage => 3,
            Action::SecretList => 4,
            Action::AuditRead | Action::KillSwitchUpdate => 5,
        }
    }

    pub fn requires_owner_approval(self) -> bool {
        matches!(self, Action::SyncExecute | Action::CapabilityCallWrite)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Action::SecretWrite => "secret_write",
            Action::SecretList => "secret_list",
            Action::SecretDelete => "secret_delete",
            Action::TokenManage => "token_manage",
            Action::SyncPlan => "sync_plan",
            Action::SyncExecute => "sync_execute",
            Action::CapabilityCallRead => "capability_call_read",
            Action::CapabilityCallWrite => "capability_call_write",
            Action::AuditRead => "audit_read",
            Action::KillSwitchUpdate => "kill_switch_update",
        }
    }
}

/// Public metadata for a stored secret — structurally NEVER contains plaintext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMeta {
    pub tenant: String,
    pub vault: String,
    pub name: String,
    pub version: u64,
    pub fingerprint: String,
    pub allowed_targets: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub rotated_at: DateTime<Utc>,
}

/// Internal storage record for an encrypted secret row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSecretRecord {
    pub meta: SecretMeta,
    pub ciphertext: String,
    pub destination_pin_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenMeta {
    pub token_id: String,
    pub role: Role,
    pub tenant: String,
    pub vault: String,
    pub allowed_actions: Vec<Action>,
    pub allowed_targets: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Canonical payload signed by the owner's Ed25519 private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalPayload {
    pub domain: String,
    pub jti: String,
    pub tenant: String,
    pub vault: String,
    pub action: Action,
    pub target: String,
    pub secret_names: Vec<String>,
    pub payload_sha256: String,
    pub max_spend_cents: u64,
    pub issued_at: String,
    pub expires_at: String,
    pub approver_key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalSeal {
    pub payload: ApprovalPayload,
    pub signature_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchPayload {
    pub domain: String,
    pub version: u32,
    pub level: u8,
    pub seq: u64,
    pub reason: String,
    pub heartbeat_at: String,
    pub signer_key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedKillSwitch {
    pub payload: KillSwitchPayload,
    pub signature_b64: String,
}

/// Structurally value-free hash-chained audit ledger entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub timestamp: String,
    pub actor_id: String,
    pub tenant: String,
    pub action: String,
    pub target: String,
    pub secret_names: Vec<String>,
    pub secret_fingerprints: Vec<String>,
    pub jti: Option<String>,
    pub outcome: String,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAuditEvent {
    pub actor_id: String,
    pub tenant: String,
    pub action: String,
    pub target: String,
    pub secret_names: Vec<String>,
    pub secret_fingerprints: Vec<String>,
    pub jti: Option<String>,
    pub outcome: String,
    pub detail: String,
}

/// Declarative multi-target deployment manifest (zero secret values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncManifest {
    pub version: u32,
    pub tenant: String,
    pub vault: String,
    pub targets: Vec<SyncTargetSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncTargetSpec {
    /// e.g., `cf-pages:cutcard`, `cf-worker:openbarclay-gateway`, `fly:my-app`
    pub target: String,
    /// Optional explicit environment/scope (e.g., `production`, `preview`)
    #[serde(default = "default_env")]
    pub environment: String,
    /// Vault secret names used to authenticate to this target API (e.g., CLOUDFLARE_API_TOKEN)
    #[serde(default)]
    pub auth_secrets: BTreeMap<String, String>,
    /// Secret bindings pushed as encrypted secret_text: env_var_name -> vault_secret_name
    #[serde(default)]
    pub secrets: BTreeMap<String, String>,
    /// Non-secret plaintext env vars (e.g., APP_ORIGIN, ALLOWED_ORIGINS)
    #[serde(default)]
    pub plain_vars: BTreeMap<String, String>,
}

fn default_env() -> String {
    "production".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPlanSummary {
    pub tenant: String,
    pub vault: String,
    pub payload_sha256: String,
    pub targets: Vec<SyncTargetPlan>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncTargetPlan {
    pub target: String,
    pub environment: String,
    pub secret_keys: Vec<String>,
    pub secret_fingerprints: BTreeMap<String, String>,
    pub plain_var_keys: Vec<String>,
    pub missing_secrets: Vec<String>,
    pub unpinned_secrets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncTargetResult {
    pub target: String,
    pub environment: String,
    pub synced_secret_keys: Vec<String>,
    pub secret_fingerprints: BTreeMap<String, String>,
    pub synced_plain_keys: Vec<String>,
    pub dry_run: bool,
    pub ok: bool,
    pub status_code: Option<u16>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthInjection {
    BearerHeader,
    BasicHeader { username: String },
    CustomHeader { header_name: String },
    JsonBodyField { field_name: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityRequest {
    pub target: String,
    pub method: String,
    pub host: String,
    pub path: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    pub secret_name: String,
    pub auth_injection: AuthInjection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub redactions_applied: usize,
}
