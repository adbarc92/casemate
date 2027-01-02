//! Canary scanning and per-server revocation state for MCP tool calls.
use crate::McpError;
use casemate_core::canonical_json_bytes;
use casemate_lease::{lease_fingerprint_hex, CanaryIssuer, VerifiedCanary};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::Mutex;

pub trait CanaryGuard {
    /// Read-only, including when called during preflight.
    fn check_revoked(&self, lease_id: &str) -> Result<bool, McpError>;

    /// Revoke the active lease and all token owners atomically before returning hits.
    fn inspect_and_revoke(
        &self,
        active_lease_id: &str,
        params: &Value,
        now: DateTime<Utc>,
    ) -> Result<Vec<VerifiedCanary>, McpError>;
}

/// Scan keys in the canonical envelope and unescaped strings in nested containers.
/// Both representations share the issuer's byte and candidate budgets.
pub fn inspect_canaries(issuer: &CanaryIssuer, params: &Value) -> Vec<VerifiedCanary> {
    let canonical = canonical_json_bytes(params).unwrap_or_default();
    let envelope = std::str::from_utf8(&canonical).unwrap_or_default();
    let mut parts = vec![envelope];
    if envelope.len() < 64 * 1024 {
        collect_strings(params, &mut parts);
    }
    issuer.scan_stray_parts(parts)
}

// The JSON-RPC parser bounds nesting and the canonical envelope bounds total size.
fn collect_strings<'a>(value: &'a Value, parts: &mut Vec<&'a str>) {
    match value {
        Value::Array(items) => {
            for item in items {
                collect_strings(item, parts);
            }
        }
        Value::Object(items) => {
            for item in items.values() {
                collect_strings(item, parts);
            }
        }
        Value::String(text) if !text.is_empty() => parts.push(text),
        _ => {}
    }
}

pub struct InMemoryCanaryGuard {
    issuer: CanaryIssuer,
    revoked: Mutex<BTreeSet<String>>,
}

impl InMemoryCanaryGuard {
    pub fn new(issuer: CanaryIssuer) -> Self {
        Self {
            issuer,
            revoked: Mutex::new(BTreeSet::new()),
        }
    }
}

impl CanaryGuard for InMemoryCanaryGuard {
    fn check_revoked(&self, lease_id: &str) -> Result<bool, McpError> {
        let fingerprint = lease_fingerprint_hex(lease_id);
        let revoked = self.revoked.lock().map_err(|_| McpError::CanaryRevoked)?;
        // UUID canaries encode only the first 48 bits of a lease fingerprint.
        Ok(revoked.contains(&fingerprint) || revoked.contains(&fingerprint[..12]))
    }

    fn inspect_and_revoke(
        &self,
        active_lease_id: &str,
        params: &Value,
        _now: DateTime<Utc>,
    ) -> Result<Vec<VerifiedCanary>, McpError> {
        let hits = inspect_canaries(&self.issuer, params);
        if !hits.is_empty() {
            let mut revoked = self.revoked.lock().map_err(|_| McpError::CanaryRevoked)?;
            revoked.insert(lease_fingerprint_hex(active_lease_id));
            revoked.extend(hits.iter().map(|hit| hit.lease_fingerprint_hex.clone()));
        }
        Ok(hits)
    }
}
