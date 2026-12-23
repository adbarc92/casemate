use crate::sqlite::{collect_rows, json_column, storage_error, timestamp};
use crate::SqliteStore;
use bulkhead_core::{canonical_sha256_hex, AuditEntry, BulkheadError, NewAuditEvent, Result};
use chrono::{DateTime, Utc};
use rusqlite::{params, OptionalExtension, Row, TransactionBehavior};
use serde::{Deserialize, Serialize};

const SELECT_ENTRIES: &str =
    "SELECT id, timestamp, actor_id, tenant, action, target, secret_names_json,
            secret_fingerprints_json, jti, outcome, detail, prev_hash, entry_hash FROM audit_log";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerificationReport {
    pub valid: bool,
    /// Length of the verified prefix.
    pub entries_checked: usize,
    /// Last verified entry hash, or the genesis hash for an empty prefix.
    pub head_hash: String,
    pub first_corrupt_id: Option<i64>,
}

impl AuditVerificationReport {
    fn corrupt(mut self, id: i64) -> Self {
        self.valid = false;
        self.first_corrupt_id = Some(id);
        self
    }
}

fn genesis() -> String {
    "0".repeat(64)
}

fn entry_hash(entry: &AuditEntry) -> Result<String> {
    canonical_sha256_hex(&serde_json::json!({
        "prev_hash": entry.prev_hash,
        "timestamp": entry.timestamp,
        "actor_id": entry.actor_id,
        "tenant": entry.tenant,
        "action": entry.action,
        "target": entry.target,
        "secret_names": entry.secret_names,
        "secret_fingerprints": entry.secret_fingerprints,
        "jti": entry.jti,
        "outcome": entry.outcome,
        "detail": entry.detail,
    }))
}

fn audit_entry(row: &Row<'_>) -> rusqlite::Result<AuditEntry> {
    Ok(AuditEntry {
        id: row.get(0)?,
        timestamp: row.get(1)?,
        actor_id: row.get(2)?,
        tenant: row.get(3)?,
        action: row.get(4)?,
        target: row.get(5)?,
        secret_names: json_column(row, 6)?,
        secret_fingerprints: json_column(row, 7)?,
        jti: row.get(8)?,
        outcome: row.get(9)?,
        detail: row.get(10)?,
        prev_hash: row.get(11)?,
        entry_hash: row.get(12)?,
    })
}

impl SqliteStore {
    pub fn append_audit(&self, event: &NewAuditEvent, now: DateTime<Utc>) -> Result<AuditEntry> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        let prev_hash = tx
            .query_row(
                "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage_error)?
            .unwrap_or_else(genesis);
        let mut entry = AuditEntry {
            id: 0,
            timestamp: timestamp(now),
            actor_id: event.actor_id.clone(),
            tenant: event.tenant.clone(),
            action: event.action.clone(),
            target: event.target.clone(),
            secret_names: event.secret_names.clone(),
            secret_fingerprints: event.secret_fingerprints.clone(),
            jti: event.jti.clone(),
            outcome: event.outcome.clone(),
            detail: event.detail.clone(),
            prev_hash,
            entry_hash: String::new(),
        };
        entry.entry_hash = entry_hash(&entry)?;
        tx.execute(
            "INSERT INTO audit_log (timestamp, actor_id, tenant, action, target, secret_names_json,
                secret_fingerprints_json, jti, outcome, detail, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                entry.timestamp,
                entry.actor_id,
                entry.tenant,
                entry.action,
                entry.target,
                serde_json::to_string(&entry.secret_names).map_err(storage_error)?,
                serde_json::to_string(&entry.secret_fingerprints).map_err(storage_error)?,
                entry.jti,
                entry.outcome,
                entry.detail,
                entry.prev_hash,
                entry.entry_hash
            ],
        )
        .map_err(storage_error)?;
        entry.id = tx.last_insert_rowid();
        tx.commit().map_err(storage_error)?;
        Ok(entry)
    }

    pub fn list_audit(&self, tenant: Option<&str>, limit: usize) -> Result<Vec<AuditEntry>> {
        let conn = self.lock()?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        match tenant {
            Some(tenant) => collect_rows(
                &conn,
                &format!("{SELECT_ENTRIES} WHERE tenant=?1 ORDER BY id DESC LIMIT ?2"),
                params![tenant, limit],
                audit_entry,
            ),
            None => collect_rows(
                &conn,
                &format!("{SELECT_ENTRIES} ORDER BY id DESC LIMIT ?1"),
                [limit],
                audit_entry,
            ),
        }
    }

    /// Verify a single snapshot, including the AUTOINCREMENT high-water mark so
    /// deleting the tail (even the entire ledger) leaves a detectable gap.
    pub fn verify_audit_chain(&self) -> Result<AuditVerificationReport> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_error)?;
        let last_id: i64 = tx
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name='audit_log'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage_error)?
            .unwrap_or(0);
        let mut report = AuditVerificationReport {
            valid: true,
            entries_checked: 0,
            head_hash: genesis(),
            first_corrupt_id: None,
        };
        let mut stmt = tx
            .prepare(&format!("{SELECT_ENTRIES} ORDER BY id"))
            .map_err(storage_error)?;
        let mut rows = stmt.query([]).map_err(storage_error)?;
        let mut expected_id = 1;
        while let Some(row) = rows.next().map_err(storage_error)? {
            let Ok(entry) = audit_entry(row) else {
                return Ok(report.corrupt(expected_id));
            };
            if entry.id != expected_id
                || entry.prev_hash != report.head_hash
                || entry.entry_hash != entry_hash(&entry)?
            {
                return Ok(report.corrupt(expected_id));
            }
            report.entries_checked += 1;
            report.head_hash = entry.entry_hash;
            expected_id += 1;
        }
        if expected_id - 1 != last_id {
            return Ok(report.corrupt(expected_id));
        }
        Ok(report)
    }

    pub fn assert_audit_chain_valid(&self) -> Result<AuditVerificationReport> {
        let report = self.verify_audit_chain()?;
        if let Some(id) = report.first_corrupt_id {
            return Err(BulkheadError::AuditCorrupt(format!(
                "invalid or missing audit entry {id}"
            )));
        }
        Ok(report)
    }
}
