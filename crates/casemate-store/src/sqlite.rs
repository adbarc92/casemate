use casemate_core::{
    canonical_json_bytes, validate_slug, Action, CasemateError, Result, Role, SecretMeta,
    SecretName, SignedKillSwitch, StoredSecretRecord, TargetRef, TokenMeta,
};
use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{params, types::Type, Connection, OptionalExtension, Row, TransactionBehavior};
use serde::de::DeserializeOwned;
use std::{
    collections::BTreeSet,
    path::Path,
    sync::{Mutex, MutexGuard},
};

/// One serialized connection. SQLite transactions also coordinate independent stores.
pub struct SqliteStore {
    connection: Mutex<Connection>,
}

pub(crate) fn storage_error(e: impl std::fmt::Display) -> CasemateError {
    CasemateError::StorageError(e.to_string())
}

pub(crate) fn timestamp(time: DateTime<Utc>) -> String {
    // Fixed precision and one timezone allow indexed text comparisons at expiry.
    time.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

fn parse_time(value: &str, index: usize) -> rusqlite::Result<DateTime<Utc>> {
    value
        .parse()
        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(e)))
}

fn time_column(row: &Row<'_>, index: usize) -> rusqlite::Result<DateTime<Utc>> {
    parse_time(&row.get::<_, String>(index)?, index)
}

pub(crate) fn json_column<T: DeserializeOwned>(row: &Row<'_>, index: usize) -> rusqlite::Result<T> {
    serde_json::from_str(&row.get::<_, String>(index)?)
        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(e)))
}

pub(crate) fn collect_rows<T>(
    conn: &Connection,
    sql: &str,
    bindings: impl rusqlite::Params,
    decode: fn(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    conn.prepare(sql)
        .map_err(storage_error)?
        .query_map(bindings, decode)
        .map_err(storage_error)?
        .collect::<rusqlite::Result<_>>()
        .map_err(storage_error)
}

impl SqliteStore {
    pub fn open(path: &Path) -> Result<Self> {
        Self::configure(Connection::open(path).map_err(storage_error)?)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::configure(Connection::open_in_memory().map_err(storage_error)?)
    }

    fn configure(mut conn: Connection) -> Result<Self> {
        let mut last_err = None;
        for attempt in 0..10 {
            let setup = conn
                .execute_batch(
                    "PRAGMA busy_timeout = 5000;
                     PRAGMA journal_mode = WAL;
                     PRAGMA synchronous = FULL;
                     PRAGMA foreign_keys = ON;
                     PRAGMA temp_store = MEMORY;",
                )
                .and_then(|()| {
                    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    tx.execute_batch(include_str!("schema.sql"))?;
                    tx.commit()
                });
            match setup {
                Ok(()) => {
                    return Ok(Self {
                        connection: Mutex::new(conn),
                    });
                }
                Err(rusqlite::Error::SqliteFailure(code, _))
                    if matches!(
                        code.code,
                        rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                    ) && attempt < 9 =>
                {
                    last_err = Some(rusqlite::Error::SqliteFailure(code, None));
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(err) => return Err(storage_error(err)),
            }
        }
        Err(storage_error(
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "database busy during open".into()),
        ))
    }

    pub(crate) fn lock(&self) -> Result<MutexGuard<'_, Connection>> {
        self.connection
            .lock()
            .map_err(|_| storage_error("store mutex poisoned"))
    }

    pub fn consume_jti(
        &self,
        jti: &str,
        tenant: &str,
        action: Action,
        target: &str,
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        if expires_at <= now {
            return Err(CasemateError::ApprovalExpired(
                "jti expires_at must be strictly after now".into(),
            ));
        }
        self.lock()?
            .execute(
                "INSERT INTO consumed_jti (jti, tenant, action, target, consumed_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    jti,
                    tenant,
                    action.as_str(),
                    target,
                    timestamp(now),
                    timestamp(expires_at)
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(code, _)
                    if code.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY =>
                {
                    CasemateError::ReplayDetected(jti.into())
                }
                _ => storage_error(e),
            })?;
        Ok(())
    }

    pub fn prune_expired_jtis(&self, now: DateTime<Utc>) -> Result<usize> {
        self.lock()?
            .execute(
                "DELETE FROM consumed_jti WHERE expires_at <= ?1",
                [timestamp(now)],
            )
            .map_err(storage_error)
    }

    pub fn get_killswitch(&self) -> Result<Option<SignedKillSwitch>> {
        self.lock()?
            .query_row(
                "SELECT signed_json FROM killswitch_state WHERE id = 1",
                [],
                |row| json_column(row, 0),
            )
            .optional()
            .map_err(storage_error)
    }

    pub fn save_killswitch(&self, state: &SignedKillSwitch, now: DateTime<Utc>) -> Result<()> {
        let value = serde_json::to_value(state).map_err(storage_error)?;
        let signed = String::from_utf8(canonical_json_bytes(&value)?).map_err(storage_error)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        // SQLite INTEGER is signed. Preserve all 64 bits and compare as unsigned in Rust.
        let existing = tx
            .query_row(
                "SELECT seq, signed_json FROM killswitch_state WHERE id = 1",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()
            .map_err(storage_error)?;
        if let Some((seq, existing_signed)) = existing {
            let existing_seq = seq as u64;
            if state.payload.seq < existing_seq {
                return Err(CasemateError::KillSwitchActive(
                    "kill switch sequence rollback rejected".into(),
                ));
            }
            if state.payload.seq == existing_seq && existing_signed != signed {
                return Err(CasemateError::KillSwitchActive(
                    "kill switch conflicting same-seq overwrite rejected".into(),
                ));
            }
        }
        tx.execute(
            "INSERT INTO killswitch_state (id, seq, signed_json, updated_at) VALUES (1, ?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET seq=excluded.seq, signed_json=excluded.signed_json,
                 updated_at=excluded.updated_at",
            params![state.payload.seq as i64, signed, timestamp(now)],
        )
        .map_err(storage_error)?;
        tx.commit().map_err(storage_error)
    }
}

fn secret_meta(row: &Row<'_>) -> rusqlite::Result<SecretMeta> {
    Ok(SecretMeta {
        tenant: row.get(0)?,
        vault: row.get(1)?,
        name: row.get(2)?,
        version: row.get(3)?,
        fingerprint: row.get(4)?,
        allowed_targets: json_column(row, 5)?,
        created_at: time_column(row, 6)?,
        rotated_at: time_column(row, 7)?,
    })
}

fn secret_record(row: &Row<'_>) -> rusqlite::Result<StoredSecretRecord> {
    Ok(StoredSecretRecord {
        meta: secret_meta(row)?,
        ciphertext: row.get(8)?,
        destination_pin_hash: row.get(9)?,
    })
}

impl SqliteStore {
    pub fn upsert_secret(
        &self,
        record: &StoredSecretRecord,
        resupplied_secret: bool,
    ) -> Result<SecretMeta> {
        let mut meta = record.meta.clone();
        validate_slug(&meta.tenant, "tenant")?;
        validate_slug(&meta.vault, "vault")?;
        SecretName::parse(&meta.name)?;
        for target in &meta.allowed_targets {
            TargetRef::parse(target)?;
        }
        let targets = serde_json::to_string(&meta.allowed_targets).map_err(storage_error)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        let existing = tx
            .query_row(
                "SELECT version, created_at, destination_pin_hash, allowed_targets_json
             FROM secrets WHERE tenant=?1 AND vault=?2 AND name=?3",
                params![meta.tenant, meta.vault, meta.name],
                |row| {
                    Ok((
                        row.get::<_, u64>(0)?,
                        time_column(row, 1)?,
                        row.get::<_, String>(2)?,
                        json_column::<BTreeSet<String>>(row, 3)?,
                    ))
                },
            )
            .optional()
            .map_err(storage_error)?;
        let expected_version = if let Some((version, created, pin, previous_targets)) = existing {
            // Compare actual bindings too, in case the caller passed a stale pin.
            if !resupplied_secret
                && (pin != record.destination_pin_hash
                    || previous_targets != meta.allowed_targets.iter().cloned().collect())
            {
                return Err(CasemateError::DestinationPinRequired(meta.name));
            }
            meta.created_at = created;
            version + 1
        } else {
            1
        };
        if resupplied_secret && record.meta.version > 0 && record.meta.version != expected_version {
            return Err(CasemateError::StorageError(format!(
                "concurrent secret version conflict: expected version {expected_version}, got {}",
                record.meta.version
            )));
        }
        meta.version = expected_version;
        tx.execute(
            "INSERT INTO secrets (tenant, vault, name, version, ciphertext, fingerprint,
                allowed_targets_json, destination_pin_hash, created_at, rotated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(tenant, vault, name) DO UPDATE SET
                version=excluded.version, ciphertext=excluded.ciphertext, fingerprint=excluded.fingerprint,
                allowed_targets_json=excluded.allowed_targets_json,
                destination_pin_hash=excluded.destination_pin_hash, rotated_at=excluded.rotated_at",
            params![meta.tenant, meta.vault, meta.name, meta.version, record.ciphertext,
                meta.fingerprint, targets, record.destination_pin_hash, timestamp(meta.created_at),
                timestamp(meta.rotated_at)],
        ).map_err(storage_error)?;
        tx.commit().map_err(storage_error)?;
        Ok(meta)
    }

    /// Broker-only lookup of an encrypted record.
    pub fn get_secret_record(
        &self,
        tenant: &str,
        vault: &str,
        name: &str,
    ) -> Result<StoredSecretRecord> {
        self.lock()?.query_row(
            "SELECT tenant, vault, name, version, fingerprint, allowed_targets_json, created_at,
                rotated_at, ciphertext, destination_pin_hash
             FROM secrets WHERE tenant=?1 AND vault=?2 AND name=?3",
            [tenant, vault, name], secret_record,
        ).optional().map_err(storage_error)?.ok_or_else(|| CasemateError::NotFound(name.into()))
    }

    pub fn list_secrets(&self, tenant: &str, vault: &str) -> Result<Vec<SecretMeta>> {
        collect_rows(&*self.lock()?,
            "SELECT tenant, vault, name, version, fingerprint, allowed_targets_json, created_at, rotated_at
             FROM secrets WHERE tenant=?1 AND vault=?2 ORDER BY name",
            [tenant, vault], secret_meta)
    }

    pub fn delete_secret(&self, tenant: &str, vault: &str, name: &str) -> Result<bool> {
        self.lock()?
            .execute(
                "DELETE FROM secrets WHERE tenant=?1 AND vault=?2 AND name=?3",
                [tenant, vault, name],
            )
            .map(|n| n > 0)
            .map_err(storage_error)
    }

    /// Internal maintenance only. These records contain ciphertext and destination pins.
    pub fn list_all_secret_records(&self) -> Result<Vec<StoredSecretRecord>> {
        collect_rows(
            &*self.lock()?,
            "SELECT tenant, vault, name, version, fingerprint, allowed_targets_json, created_at,
                rotated_at, ciphertext, destination_pin_hash
             FROM secrets ORDER BY tenant, vault, name",
            [],
            secret_record,
        )
    }
}

fn token_meta(row: &Row<'_>) -> rusqlite::Result<TokenMeta> {
    let role: String = row.get(1)?;
    Ok(TokenMeta {
        token_id: row.get(0)?,
        role: match role.as_str() {
            "admin" => Role::Admin,
            "agent" => Role::Agent,
            "approver" => Role::Approver,
            _ => return Err(rusqlite::Error::InvalidQuery),
        },
        tenant: row.get(2)?,
        vault: row.get(3)?,
        allowed_actions: json_column(row, 4)?,
        allowed_targets: json_column(row, 5)?,
        created_at: time_column(row, 6)?,
        expires_at: time_column(row, 7)?,
        revoked_at: row
            .get::<_, Option<String>>(8)?
            .map(|s| parse_time(&s, 8))
            .transpose()?,
    })
}

impl SqliteStore {
    pub fn insert_token(&self, meta: &TokenMeta, token_hash: &str) -> Result<()> {
        let role = match meta.role {
            Role::Admin => "admin",
            Role::Agent => "agent",
            Role::Approver => "approver",
        };
        self.lock()?.execute(
            "INSERT INTO tokens (token_id, token_hash, role, tenant, vault, allowed_actions_json,
                allowed_targets_json, created_at, expires_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![meta.token_id, token_hash, role, meta.tenant, meta.vault,
                serde_json::to_string(&meta.allowed_actions).map_err(storage_error)?,
                serde_json::to_string(&meta.allowed_targets).map_err(storage_error)?,
                timestamp(meta.created_at), timestamp(meta.expires_at), meta.revoked_at.map(timestamp)],
        ).map_err(storage_error)?;
        Ok(())
    }

    pub fn get_token_with_hash(&self, token_id: &str) -> Result<Option<(TokenMeta, String)>> {
        self.lock()?
            .query_row(
                "SELECT token_id, role, tenant, vault, allowed_actions_json, allowed_targets_json,
                created_at, expires_at, revoked_at, token_hash FROM tokens WHERE token_id=?1",
                [token_id],
                |row| Ok((token_meta(row)?, row.get(9)?)),
            )
            .optional()
            .map_err(storage_error)
    }

    pub fn update_token_hash(&self, token_id: &str, new_hash: &str) -> Result<()> {
        let changed = self
            .lock()?
            .execute(
                "UPDATE tokens SET token_hash=?1 WHERE token_id=?2",
                [new_hash, token_id],
            )
            .map_err(storage_error)?;
        if changed == 0 {
            return Err(CasemateError::NotFound(token_id.into()));
        }
        Ok(())
    }

    pub fn revoke_token(&self, token_id: &str, now: DateTime<Utc>) -> Result<bool> {
        self.lock()?
            .execute(
                "UPDATE tokens SET revoked_at=?1 WHERE token_id=?2 AND revoked_at IS NULL",
                params![timestamp(now), token_id],
            )
            .map(|n| n > 0)
            .map_err(storage_error)
    }
}

impl SqliteStore {
    /// Persist the first trip for a lease fingerprint. Supply only value-free metadata.
    pub fn record_canary_revocation(
        &self,
        lease_fingerprint_hex: &str,
        lease_id: Option<&str>,
        reason: &str,
        now_ms: i64,
    ) -> Result<()> {
        self.record_canary_revocations(&[(lease_fingerprint_hex, lease_id)], reason, now_ms)
    }

    /// Revoke all affected fingerprints atomically, preserving prior trip metadata.
    pub fn record_canary_revocations(
        &self,
        entries: &[(&str, Option<&str>)],
        reason: &str,
        now_ms: i64,
    ) -> Result<()> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        {
            let mut insert = tx
                .prepare(
                    "INSERT INTO canary_revocations
                        (lease_fingerprint_hex, lease_id, reason, tripped_at_ms)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(lease_fingerprint_hex) DO NOTHING",
                )
                .map_err(storage_error)?;
            for &(fingerprint, lease_id) in entries {
                insert
                    .execute(params![fingerprint, lease_id, reason, now_ms])
                    .map_err(storage_error)?;
            }
        }
        tx.commit().map_err(storage_error)
    }

    pub fn is_canary_revoked(&self, lease_fingerprint_hex: &str) -> Result<bool> {
        self.lock()?
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM canary_revocations WHERE lease_fingerprint_hex = ?1)",
                [lease_fingerprint_hex],
                |row| row.get(0),
            )
            .map_err(storage_error)
    }
}

/// Parameters for atomically claiming one durable lease invocation (call count, rolling window,
/// and cumulative spend ceiling) before upstream execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseQuotaClaim<'a> {
    pub lease_id: &'a str,
    pub operation: &'a str,
    pub resource: &'a str,
    pub max_calls: u32,
    pub window: Option<(u32, u64)>,
    pub max_spend_cents: Option<u64>,
    pub spend_cents: u64,
    pub now: DateTime<Utc>,
}

/// Durable quota totals immediately after a successful `claim_lease_quota` commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseQuotaUsage {
    pub lifetime_calls: u64,
    pub window_calls: Option<u64>,
    pub lifetime_spend_cents: u64,
}

const MAX_QUOTA_WINDOW_SECS: u64 = 365 * 24 * 3600;

fn validate_quota_claim(claim: &LeaseQuotaClaim<'_>) -> Result<()> {
    if claim.lease_id.trim().is_empty()
        || claim.operation.trim().is_empty()
        || claim.resource.trim().is_empty()
    {
        return Err(CasemateError::InvalidInput(
            "lease quota claim identifiers must not be empty".into(),
        ));
    }
    if claim.max_calls == 0 {
        return Err(CasemateError::InvalidInput("max_calls must be > 0".into()));
    }
    if claim.spend_cents > i64::MAX as u64 {
        return Err(CasemateError::QuotaExceeded(
            "spend_cents exceeds maximum representable bound".into(),
        ));
    }
    if let Some(max_spend) = claim.max_spend_cents {
        if max_spend == 0 || max_spend > i64::MAX as u64 {
            return Err(CasemateError::InvalidInput(
                "max_spend_cents must be in 1..=i64::MAX".into(),
            ));
        }
    }
    if let Some((limit, secs)) = claim.window {
        if limit == 0 || secs == 0 || secs > MAX_QUOTA_WINDOW_SECS {
            return Err(CasemateError::InvalidInput(
                "rolling quota window limit and window_secs must be valid non-zero values".into(),
            ));
        }
    }
    Ok(())
}

impl SqliteStore {
    /// Non-mutating read-only check of whether a quota/spend claim would currently succeed.
    /// Reads totals and rolling events inside one SQLite snapshot transaction.
    pub fn check_lease_quota(&self, claim: &LeaseQuotaClaim<'_>) -> Result<()> {
        validate_quota_claim(claim)?;
        let now_ms = claim.now.timestamp_millis();
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_error)?;

        let existing_totals: Option<(i64, i64, i64)> = tx
            .query_row(
                "SELECT total_calls, total_spend_cents, max_used_at_ms
                 FROM lease_usage_totals
                 WHERE lease_id = ?1 AND operation = ?2",
                params![claim.lease_id, claim.operation],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(storage_error)?;
        let (total_calls, total_spend, max_used_ms) = match existing_totals {
            Some((c, s, m)) => (
                u64::try_from(c).map_err(storage_error)?,
                u64::try_from(s).map_err(storage_error)?,
                Some(m),
            ),
            None => (0, 0, None),
        };
        let effective_now_ms = max_used_ms.map_or(now_ms, |m| now_ms.max(m));

        if total_calls >= u64::from(claim.max_calls) {
            return Err(CasemateError::QuotaExceeded(format!(
                "lifetime call quota exhausted for '{}' ({}/{})",
                claim.operation, total_calls, claim.max_calls
            )));
        }
        if let Some((win_limit, win_secs)) = claim.window {
            let win_ms = i64::try_from(win_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
            let cutoff_ms = effective_now_ms.saturating_sub(win_ms);
            let win_count_i64: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM lease_usage_events
                     WHERE lease_id = ?1 AND operation = ?2 AND used_at_ms > ?3",
                    params![claim.lease_id, claim.operation, cutoff_ms],
                    |row| row.get(0),
                )
                .map_err(storage_error)?;
            let win_count = u64::try_from(win_count_i64).map_err(storage_error)?;
            if win_count >= u64::from(win_limit) {
                return Err(CasemateError::QuotaExceeded(format!(
                    "rolling window quota exhausted for '{}' ({}/{} in {}s)",
                    claim.operation, win_count, win_limit, win_secs
                )));
            }
        }
        let next_spend = total_spend
            .checked_add(claim.spend_cents)
            .ok_or_else(|| CasemateError::QuotaExceeded("cumulative spend overflow".into()))?;
        if next_spend > i64::MAX as u64 {
            return Err(CasemateError::QuotaExceeded(
                "cumulative spend exceeds storage limit".into(),
            ));
        }
        if let Some(max_spend) = claim.max_spend_cents {
            if next_spend > max_spend {
                return Err(CasemateError::QuotaExceeded(format!(
                    "cumulative spend ceiling exceeded for '{}' ({} > {} cents)",
                    claim.operation, next_spend, max_spend
                )));
            }
        }
        Ok(())
    }

    pub fn claim_lease_quota(&self, claim: &LeaseQuotaClaim<'_>) -> Result<LeaseQuotaUsage> {
        validate_quota_claim(claim)?;

        let now_ms = claim.now.timestamp_millis();
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;

        let existing_totals: Option<(i64, i64, i64)> = tx
            .query_row(
                "SELECT total_calls, total_spend_cents, max_used_at_ms
                 FROM lease_usage_totals
                 WHERE lease_id = ?1 AND operation = ?2",
                params![claim.lease_id, claim.operation],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(storage_error)?;
        let (total_calls, total_spend, max_used_ms) = match existing_totals {
            Some((c, s, m)) => (
                u64::try_from(c).map_err(storage_error)?,
                u64::try_from(s).map_err(storage_error)?,
                Some(m),
            ),
            None => (0, 0, None),
        };
        // Monotonic per-(lease_id, operation) millisecond high-water mark so backward wall-clock
        // adjustments can never age recorded claims out of the rolling window prematurely.
        let effective_now_ms = max_used_ms.map_or(now_ms, |m| now_ms.max(m));

        if total_calls >= u64::from(claim.max_calls) {
            return Err(CasemateError::QuotaExceeded(format!(
                "lifetime call quota exhausted for '{}' ({}/{})",
                claim.operation, total_calls, claim.max_calls
            )));
        }

        let window_calls_after = if let Some((win_limit, win_secs)) = claim.window {
            let win_ms = i64::try_from(win_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
            let cutoff_ms = effective_now_ms.saturating_sub(win_ms);
            let win_count_i64: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM lease_usage_events
                     WHERE lease_id = ?1 AND operation = ?2 AND used_at_ms > ?3",
                    params![claim.lease_id, claim.operation, cutoff_ms],
                    |row| row.get(0),
                )
                .map_err(storage_error)?;
            let win_count = u64::try_from(win_count_i64).map_err(storage_error)?;
            if win_count >= u64::from(win_limit) {
                return Err(CasemateError::QuotaExceeded(format!(
                    "rolling window quota exhausted for '{}' ({}/{} in {}s)",
                    claim.operation, win_count, win_limit, win_secs
                )));
            }
            Some(win_count + 1)
        } else {
            None
        };

        let next_calls = total_calls + 1;
        let next_spend = total_spend
            .checked_add(claim.spend_cents)
            .ok_or_else(|| CasemateError::QuotaExceeded("cumulative spend overflow".into()))?;
        if next_spend > i64::MAX as u64 {
            return Err(CasemateError::QuotaExceeded(
                "cumulative spend exceeds storage limit".into(),
            ));
        }
        if let Some(max_spend) = claim.max_spend_cents {
            if next_spend > max_spend {
                return Err(CasemateError::QuotaExceeded(format!(
                    "cumulative spend ceiling exceeded for '{}' ({} > {} cents)",
                    claim.operation, next_spend, max_spend
                )));
            }
        }

        tx.execute(
            "INSERT INTO lease_usage_totals (lease_id, operation, total_calls, total_spend_cents, max_used_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(lease_id, operation) DO UPDATE SET
                total_calls = excluded.total_calls,
                total_spend_cents = excluded.total_spend_cents,
                max_used_at_ms = excluded.max_used_at_ms",
            params![
                claim.lease_id,
                claim.operation,
                next_calls as i64,
                next_spend as i64,
                effective_now_ms,
            ],
        )
        .map_err(storage_error)?;

        tx.execute(
            "INSERT INTO lease_usage_events (lease_id, operation, resource, spend_cents, used_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                claim.lease_id,
                claim.operation,
                claim.resource,
                claim.spend_cents as i64,
                effective_now_ms,
            ],
        )
        .map_err(storage_error)?;
        tx.commit().map_err(storage_error)?;

        Ok(LeaseQuotaUsage {
            lifetime_calls: next_calls,
            window_calls: window_calls_after,
            lifetime_spend_cents: next_spend,
        })
    }

    pub fn list_tokens(&self, tenant: &str) -> Result<Vec<TokenMeta>> {
        collect_rows(
            &*self.lock()?,
            "SELECT token_id, role, tenant, vault, allowed_actions_json, allowed_targets_json,
                created_at, expires_at, revoked_at FROM tokens WHERE tenant=?1 ORDER BY token_id",
            [tenant],
            token_meta,
        )
    }
}
