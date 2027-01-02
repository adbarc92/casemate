#![forbid(unsafe_code)]

//! Broker storage for encrypted records, replay protection, and value-free audit events.

mod audit;
mod sqlite;

pub use audit::AuditVerificationReport;
pub use casemate_core::CasemateError as StoreError;
pub use sqlite::{LeaseQuotaClaim, LeaseQuotaUsage, SqliteStore};

use casemate_core::{
    Action, AuditEntry, NewAuditEvent, Result, SecretMeta, SignedKillSwitch, StoredSecretRecord,
    TokenMeta,
};
use chrono::{DateTime, Utc};

// Keep the object-safe backend interface and forwarding to the inherent methods in sync.
macro_rules! storage_backend {
    ($( $(#[$doc:meta])* fn $method:ident(&self $(, $arg:ident: $ty:ty)* $(,)?) -> $result:ty; )*) => {
        /// Trusted broker operations. Only metadata may cross the public API boundary.
        pub trait StorageBackend: Send + Sync {
            $(
                $(#[$doc])*
                fn $method(&self, $($arg: $ty),*) -> $result;
            )*
        }

        impl StorageBackend for SqliteStore {
            $(
                fn $method(&self, $($arg: $ty),*) -> $result {
                    SqliteStore::$method(self, $($arg),*)
                }
            )*
        }
    };
}

storage_backend! {
    /// Changes to destination bindings require fresh secret material.
    fn upsert_secret(&self, record: &StoredSecretRecord, resupplied_secret: bool) -> Result<SecretMeta>;
    /// Internal broker use only.
    fn get_secret_record(&self, tenant: &str, vault: &str, name: &str) -> Result<StoredSecretRecord>;
    fn list_secrets(&self, tenant: &str, vault: &str) -> Result<Vec<SecretMeta>>;
    fn delete_secret(&self, tenant: &str, vault: &str, name: &str) -> Result<bool>;
    /// Internal key rotation only.
    fn list_all_secret_records(&self) -> Result<Vec<StoredSecretRecord>>;

    fn insert_token(&self, meta: &TokenMeta, token_hash: &str) -> Result<()>;
    fn get_token_with_hash(&self, token_id: &str) -> Result<Option<(TokenMeta, String)>>;
    fn update_token_hash(&self, token_id: &str, new_hash: &str) -> Result<()>;
    fn revoke_token(&self, token_id: &str, now: DateTime<Utc>) -> Result<bool>;
    fn list_tokens(&self, tenant: &str) -> Result<Vec<TokenMeta>>;

    /// Atomically claim a globally unique approval ID before executing the action.
    fn consume_jti(
        &self, jti: &str, tenant: &str, action: Action, target: &str,
        now: DateTime<Utc>, expires_at: DateTime<Utc>,
    ) -> Result<()>;
    fn prune_expired_jtis(&self, now: DateTime<Utc>) -> Result<usize>;

    fn append_audit(&self, event: &NewAuditEvent, now: DateTime<Utc>) -> Result<AuditEntry>;
    fn list_audit(&self, tenant: Option<&str>, limit: usize) -> Result<Vec<AuditEntry>>;
    fn verify_audit_chain(&self) -> Result<AuditVerificationReport>;
    fn assert_audit_chain_valid(&self) -> Result<AuditVerificationReport>;

    fn get_killswitch(&self) -> Result<Option<SignedKillSwitch>>;
    /// Persist an already verified signature, rejecting sequence rollback.
    fn save_killswitch(&self, state: &SignedKillSwitch, now: DateTime<Utc>) -> Result<()>;

    /// Atomically enforce durable lifetime calls, rolling-window rate limit, and cumulative spend
    /// for a lease operation before upstream execution.
    fn claim_lease_quota(&self, claim: &LeaseQuotaClaim<'_>) -> Result<LeaseQuotaUsage>;
}

#[cfg(test)]
mod tests;
