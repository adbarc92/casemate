use crate::{cli::{CanaryCmd, CanaryEncoding}, keys, print_json};
use anyhow::{bail, Context, Result};
use casemate_lease::{lease_fingerprint_hex, CanaryIssuer, CanaryKey, CanaryStyle, VerifiedCanary, CANARY_MAX_LEN};
use casemate_mcp::{inspect_canaries, CanaryGuard, InMemoryCanaryGuard, McpError};
use casemate_store::SqliteStore;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::{fs::File, io::{self, Read}, path::Path, sync::Arc};
use zeroize::Zeroizing;

pub fn load_issuer(path: &Path) -> Result<CanaryIssuer> {
    keys::verify_private_acl(path)?;
    // Allow one trailing CRLF for hex files. Raw keys are never trimmed.
    let mut data = Zeroizing::new(Vec::with_capacity(67));
    File::open(path)?.take(67).read_to_end(&mut data)?;
    let key = if let Ok(raw) = data.as_slice().try_into() {
        CanaryKey::from_bytes(raw)
    } else {
        let text = std::str::from_utf8(&data).context("invalid canary key")?;
        let text = text.strip_suffix("\r\n").or_else(|| text.strip_suffix('\n')).unwrap_or(text);
        CanaryKey::from_hex(text)?
    };
    Ok(CanaryIssuer::new(key))
}

pub fn run(cmd: CanaryCmd) -> Result<()> {
    match cmd {
        CanaryCmd::Keygen { out } => {
            let staged = keys::stage(&out, false)?;
            let key = CanaryKey::generate();
            let encoded = Zeroizing::new(hex::encode(key.as_bytes()));
            keys::publish(staged, &out, encoded.as_bytes(), false)
        }
        CanaryCmd::Mint { key, lease_id, style, prefix } => {
            let style = match (style, prefix) {
                (CanaryEncoding::Hex, None) => CanaryStyle::Hex,
                (CanaryEncoding::Base64Url, None) => CanaryStyle::Base64Url,
                (CanaryEncoding::Uuid, None) => CanaryStyle::Uuid,
                (CanaryEncoding::Prefixed, Some(prefix)) => CanaryStyle::Prefixed { prefix },
                _ => bail!("use --prefix only with --style prefixed, where it is required"),
            };
            print_json(&load_issuer(&key)?.mint(&lease_id, style)?)
        }
        CanaryCmd::Verify { key, lease_id } => {
            let issuer = load_issuer(&key)?;
            let mut input = Zeroizing::new(String::with_capacity(CANARY_MAX_LEN + 3));
            io::stdin().lock().take((CANARY_MAX_LEN + 3) as u64).read_to_string(&mut input)?;
            let candidate = input.strip_suffix("\r\n").or_else(|| input.strip_suffix('\n')).unwrap_or(&input);
            let hit = issuer.verify(candidate)
                .filter(|_| lease_id.is_none_or(|id| issuer.verify_for_lease(candidate, &id)))
                .context("invalid canary or mismatched lease")?;
            print_json(&json!({
                "valid": true,
                "lease_fingerprint_hex": hit.lease_fingerprint_hex,
                "nonce_hex": hit.nonce_hex,
                "style": hit.style,
            }))
        }
    }
}

pub fn guard(issuer: CanaryIssuer, vault: Option<&Arc<SqliteStore>>) -> Box<dyn CanaryGuard> {
    match vault {
        Some(store) => Box::new(SqliteCanaryGuard { issuer, store: store.clone() }),
        None => Box::new(InMemoryCanaryGuard::new(issuer)),
    }
}

struct SqliteCanaryGuard {
    issuer: CanaryIssuer,
    store: Arc<SqliteStore>,
}

impl CanaryGuard for SqliteCanaryGuard {
    fn check_revoked(&self, lease_id: &str) -> Result<bool, McpError> {
        let fp = lease_fingerprint_hex(lease_id);
        // Compact UUID tokens carry only the first 48 fingerprint bits.
        let revoked = |fp: &str| self.store.is_canary_revoked(fp).map_err(|_| McpError::CanaryRevoked);
        Ok(revoked(&fp)? || revoked(&fp[..12])?)
    }

    fn inspect_and_revoke(&self, active_lease_id: &str, params: &Value, now: DateTime<Utc>) -> Result<Vec<VerifiedCanary>, McpError> {
        let hits = inspect_canaries(&self.issuer, params);
        if !hits.is_empty() {
            let active = lease_fingerprint_hex(active_lease_id);
            let mut entries = vec![(active.as_str(), Some(active_lease_id))];
            entries.extend(hits.iter().map(|hit| (hit.lease_fingerprint_hex.as_str(), None)));
            self.store.record_canary_revocations(&entries, "canary_stray_in", now.timestamp_millis())
                .map_err(|_| McpError::CanaryRevoked)?;
        }
        Ok(hits)
    }
}
