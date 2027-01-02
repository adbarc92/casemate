use super::*;
use casemate_core::{canonical_sha256_hex, CasemateError, NewAuditEvent};
use chrono::{DateTime, Utc};
use rusqlite::Connection;
use tempfile::tempdir;

fn now() -> DateTime<Utc> {
    "2026-10-14T14:00:00Z".parse().unwrap()
}

fn event(tenant: &str) -> NewAuditEvent {
    NewAuditEvent {
        actor_id: "worker".into(),
        tenant: tenant.into(),
        action: "sync_execute".into(),
        target: "fly:app".into(),
        secret_names: vec!["API_KEY".into()],
        secret_fingerprints: vec!["fp_v1_1234567890abcdef".into()],
        jti: Some("ticket".into()),
        outcome: "ok".into(),
        detail: "deployed".into(),
    }
}

#[test]
fn canonical_audit_entries_share_one_chain_across_tenants() {
    let store = SqliteStore::open_in_memory().unwrap();
    let db: &dyn StorageBackend = &store;
    let empty = db.assert_audit_chain_valid().unwrap();
    assert_eq!(empty.entries_checked, 0);
    assert_eq!(empty.head_hash, "0".repeat(64));
    let input = event("one");
    let first = db.append_audit(&input, now()).unwrap();
    assert_eq!(first.id, 1);
    assert_eq!(first.prev_hash, empty.head_hash);
    assert_eq!(first.timestamp.parse::<DateTime<Utc>>().unwrap(), now());
    let mut payload = serde_json::to_value(&input).unwrap();
    payload["timestamp"] = first.timestamp.clone().into();
    payload["prev_hash"] = empty.head_hash.into();
    assert_eq!(first.entry_hash, canonical_sha256_hex(&payload).unwrap());
    let mut other = event("two");
    other.jti = None;
    let second = db.append_audit(&other, now()).unwrap();
    assert_eq!(second.prev_hash, first.entry_hash);
    let report = db.assert_audit_chain_valid().unwrap();
    assert_eq!(report.head_hash, second.entry_hash);
    assert_eq!(report.entries_checked, 2);
    assert_eq!(report.first_corrupt_id, None);
    assert_eq!(db.list_audit(Some("one"), 2).unwrap(), [first]);
    assert_eq!(db.list_audit(None, 1).unwrap(), [second]);
    assert!(db.list_audit(None, 0).unwrap().is_empty());
}

#[test]
fn audit_detects_edits_and_missing_rows_including_truncation() {
    for (change, first_bad) in [
        ("UPDATE audit_log SET detail='changed' WHERE id=2", 2),
        ("UPDATE audit_log SET prev_hash='wrong' WHERE id=3", 3),
        ("UPDATE audit_log SET entry_hash='wrong' WHERE id=1", 1),
        ("UPDATE audit_log SET secret_names_json='{' WHERE id=2", 2),
        ("DELETE FROM audit_log WHERE id=2", 2),
        ("DELETE FROM audit_log WHERE id=3", 3),
        ("DELETE FROM audit_log", 1),
    ] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("audit.db");
        let db = SqliteStore::open(&path).unwrap();
        for _ in 0..3 {
            db.append_audit(&event("one"), now()).unwrap();
        }
        Connection::open(path).unwrap().execute(change, []).unwrap();
        let report = db.verify_audit_chain().unwrap();
        assert!(!report.valid, "{change}");
        assert_eq!(report.first_corrupt_id, Some(first_bad), "{change}");
        assert!(matches!(
            db.assert_audit_chain_valid(),
            Err(CasemateError::AuditCorrupt(_))
        ));
    }
}

fn secret() -> StoredSecretRecord {
    StoredSecretRecord {
        meta: SecretMeta {
            tenant: "one".into(),
            vault: "prod".into(),
            name: "API_KEY".into(),
            version: 1,
            fingerprint: "fp_v1_1234567890abcdef".into(),
            allowed_targets: vec!["fly:app".into()],
            created_at: now(),
            rotated_at: now(),
        },
        ciphertext: "encrypted".into(),
        destination_pin_hash: "pin1".into(),
    }
}

#[test]
fn secret_lifecycle_enforces_destination_pins_and_isolation() {
    let db = SqliteStore::open_in_memory().unwrap();
    let mut record = secret();
    record.meta = db.upsert_secret(&record, true).unwrap();
    assert_eq!(record.meta.version, 1);
    assert_eq!(
        db.get_secret_record("one", "prod", "API_KEY").unwrap(),
        record
    );
    let public = db.list_secrets("one", "prod").unwrap();
    assert_eq!(public, [record.meta.clone()]);
    assert!(!serde_json::to_string(&public)
        .unwrap()
        .contains("encrypted"));
    assert!(db.list_secrets("two", "prod").unwrap().is_empty());
    assert!(db.list_secrets("one", "dev").unwrap().is_empty());

    let mut update = record.clone();
    update.meta.created_at += chrono::Duration::hours(1);
    update.meta.rotated_at = update.meta.created_at;
    update.meta.version = 100;
    update.ciphertext = "rotated".into();
    update.meta = db.upsert_secret(&update, false).unwrap();
    assert_eq!(update.meta.version, 2);
    assert_eq!(update.meta.created_at, now());
    assert_eq!(update.meta.rotated_at, now() + chrono::Duration::hours(1));
    let mut moved = update.clone();
    moved.destination_pin_hash = "pin2".into();
    assert!(matches!(
        db.upsert_secret(&moved, false),
        Err(CasemateError::DestinationPinRequired(_))
    ));
    moved.meta.allowed_targets = vec!["http:other".into()];
    for pin in ["pin1", "pin2"] {
        moved.destination_pin_hash = pin.into();
        assert!(matches!(
            db.upsert_secret(&moved, false),
            Err(CasemateError::DestinationPinRequired(_))
        ));
    }
    assert_eq!(db.list_all_secret_records().unwrap(), [update]);
    let mut stale = moved.clone();
    stale.meta.version = 999;
    assert!(matches!(
        db.upsert_secret(&stale, true),
        Err(CasemateError::StorageError(_))
    ));
    moved.meta.version = 3;
    moved.ciphertext = "fresh".into();
    moved.meta = db.upsert_secret(&moved, true).unwrap();
    assert_eq!(moved.meta.version, 3);
    let mut other = secret();
    other.meta.tenant = "two".into();
    other.meta = db.upsert_secret(&other, true).unwrap();
    assert_eq!(
        db.list_all_secret_records().unwrap(),
        [moved, other.clone()]
    );
    assert!(db.delete_secret("one", "prod", "API_KEY").unwrap());
    assert!(!db.delete_secret("one", "prod", "API_KEY").unwrap());
    assert!(matches!(
        db.get_secret_record("one", "prod", "API_KEY"),
        Err(CasemateError::NotFound(_))
    ));
    assert_eq!(db.list_all_secret_records().unwrap(), [other]);
}

#[test]
fn invalid_inputs_never_reach_storage() {
    let db = SqliteStore::open_in_memory().unwrap();
    for field in ["tenant", "vault", "name", "reserved", "target"] {
        let mut record = secret();
        match field {
            "tenant" => record.meta.tenant = "BAD".into(),
            "vault" => record.meta.vault = "../dev".into(),
            "name" => record.meta.name = "key".into(),
            "reserved" => record.meta.name = "KILLSWITCH_KEY".into(),
            _ => record.meta.allowed_targets.push("fly:../app".into()),
        }
        assert!(
            matches!(
                db.upsert_secret(&record, true),
                Err(CasemateError::InvalidInput(_) | CasemateError::Forbidden(_))
            ),
            "{field}"
        );
    }
    assert!(db.list_all_secret_records().unwrap().is_empty());
}

#[test]
fn token_insert_rehash_and_revocation_preserve_metadata() {
    use casemate_core::Role;
    let db = SqliteStore::open_in_memory().unwrap();
    assert_eq!(db.get_token_with_hash("missing").unwrap(), None);
    assert!(!db.revoke_token("missing", now()).unwrap());
    assert!(matches!(
        db.update_token_hash("missing", "hash"),
        Err(CasemateError::NotFound(_))
    ));
    for (id, role) in [
        ("agent", Role::Agent),
        ("owner", Role::Admin),
        ("signer", Role::Approver),
    ] {
        let mut meta = TokenMeta {
            token_id: id.into(),
            role,
            tenant: id.into(),
            vault: "app".into(),
            allowed_actions: vec![Action::SyncPlan, Action::AuditRead],
            allowed_targets: vec!["fly:app".into()],
            created_at: now(),
            expires_at: now() + chrono::Duration::days(1),
            revoked_at: None,
        };
        db.insert_token(&meta, "original").unwrap();
        assert!(db.insert_token(&meta, "duplicate").is_err());
        assert_eq!(
            db.get_token_with_hash(id).unwrap(),
            Some((meta.clone(), "original".into()))
        );
        db.update_token_hash(id, "new").unwrap();
        assert_eq!(
            db.get_token_with_hash(id).unwrap(),
            Some((meta.clone(), "new".into()))
        );
        assert!(db.revoke_token(id, now()).unwrap());
        assert!(!db
            .revoke_token(id, now() + chrono::Duration::hours(1))
            .unwrap());
        meta.revoked_at = Some(now());
        assert_eq!(db.list_tokens(id).unwrap(), [meta.clone()]);
        assert_eq!(
            db.get_token_with_hash(id).unwrap(),
            Some((meta, "new".into()))
        );
    }
}

#[test]
fn kill_switch_survives_reopen_and_rejects_rollback() {
    use casemate_core::{canonical_json_bytes, KillSwitchPayload, KILLSWITCH_DOMAIN_V1};
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.db");
    let mut state = SignedKillSwitch {
        payload: KillSwitchPayload {
            domain: KILLSWITCH_DOMAIN_V1.into(),
            version: 1,
            level: 2,
            seq: 5,
            reason: "maintenance".into(),
            heartbeat_at: now().to_rfc3339(),
            signer_key_id: "owner".into(),
        },
        signature_b64: "signature".into(),
    };
    let db = SqliteStore::open(&path).unwrap();
    assert_eq!(db.get_killswitch().unwrap(), None);
    db.save_killswitch(&state, now()).unwrap();
    drop(db);
    let db = SqliteStore::open(&path).unwrap();
    assert_eq!(db.get_killswitch().unwrap(), Some(state.clone()));
    for seq in [5, 6, u64::MAX] {
        state.payload.seq = seq;
        db.save_killswitch(&state, now()).unwrap();
        let mut old = state.clone();
        old.payload.seq -= 1;
        assert!(matches!(db.save_killswitch(&old, now()),
            Err(CasemateError::KillSwitchActive(msg)) if msg == "kill switch sequence rollback rejected"));
        assert_eq!(db.get_killswitch().unwrap(), Some(state.clone()));
    }
    let stored: String = db
        .lock()
        .unwrap()
        .query_row("SELECT signed_json FROM killswitch_state", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        stored.as_bytes(),
        canonical_json_bytes(&serde_json::to_value(state).unwrap()).unwrap()
    );
}

#[test]
fn canary_revocations_survive_reopen_and_keep_first_trip_metadata() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("canary.db");
    let db = SqliteStore::open(&path).unwrap();
    let reader = SqliteStore::open(&path).unwrap();
    assert!(!reader.is_canary_revoked("aa").unwrap());
    db.record_canary_revocation("aa", Some("lease-1"), "first", 10)
        .unwrap();
    assert!(reader.is_canary_revoked("aa").unwrap());
    reader
        .record_canary_revocations(&[("aa", None), ("bb", None)], "second", 20)
        .unwrap();
    drop(db);
    drop(reader);

    let db = SqliteStore::open(&path).unwrap();
    assert!(db.is_canary_revoked("aa").unwrap());
    assert!(db.is_canary_revoked("bb").unwrap());
    assert!(!db.is_canary_revoked("cc").unwrap());
    let first: (String, String, i64) = db
        .lock()
        .unwrap()
        .query_row(
            "SELECT lease_id, reason, tripped_at_ms FROM canary_revocations
             WHERE lease_fingerprint_hex = 'aa'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(first, ("lease-1".into(), "first".into(), 10));
}

#[test]
fn canary_revocations_roll_back_entire_batch_on_write_failure() {
    let db = SqliteStore::open_in_memory().unwrap();
    db.lock()
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER fail_second BEFORE INSERT ON canary_revocations
             WHEN NEW.lease_fingerprint_hex = 'bb'
             BEGIN SELECT RAISE(ABORT, 'simulated write failure'); END;",
        )
        .unwrap();
    let err = db
        .record_canary_revocations(&[("aa", None), ("bb", None)], "trip", 10)
        .unwrap_err();
    assert!(matches!(err, CasemateError::StorageError(_)));
    assert!(!db.is_canary_revoked("aa").unwrap());
    assert!(!db.is_canary_revoked("bb").unwrap());
}

#[test]
fn persistent_schema_and_connection_settings() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("store.db");
    for _ in 0..2 {
        let db = SqliteStore::open(&path).unwrap();
        let conn = db.lock().unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        for (pragma, expected) in [
            ("synchronous", 2),
            ("foreign_keys", 1),
            ("busy_timeout", 5000),
            ("temp_store", 2),
        ] {
            let actual: i64 = conn
                .pragma_query_value(None, pragma, |row| row.get(0))
                .unwrap();
            assert_eq!(actual, expected, "{pragma}");
        }
        let columns: String = conn
            .query_row(
                "SELECT group_concat(name) FROM pragma_table_info('audit_log')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(columns, "id,timestamp,actor_id,tenant,action,target,secret_names_json,secret_fingerprints_json,jti,outcome,detail,prev_hash,entry_hash");
    }
}

#[test]
fn jti_is_global_and_pruning_respects_exact_expiry() {
    let db = SqliteStore::open_in_memory().unwrap();
    let expires = now() + chrono::Duration::nanoseconds(1);
    let claim = |tenant| {
        db.consume_jti(
            "ticket",
            tenant,
            Action::SyncExecute,
            "fly:app",
            now(),
            expires,
        )
    };
    claim("one").unwrap();
    assert_eq!(db.prune_expired_jtis(now()).unwrap(), 0);
    assert!(matches!(
        claim("two"),
        Err(CasemateError::ReplayDetected(_))
    ));
    db.consume_jti(
        "later",
        "one",
        Action::SyncExecute,
        "fly:app",
        now(),
        now() + chrono::Duration::minutes(1),
    )
    .unwrap();
    assert_eq!(db.prune_expired_jtis(expires).unwrap(), 1);
    assert_eq!(db.prune_expired_jtis(expires).unwrap(), 0);
    claim("one").unwrap();
}

#[test]
fn competing_connections_claim_each_jti_once_and_append_without_forks() {
    use std::sync::{Arc, Barrier};
    const THREADS: usize = 12;
    const TICKETS: usize = 16;
    let dir = tempdir().unwrap();
    let path = dir.path().join("race.db");
    let stores: Vec<_> = (0..4)
        .map(|_| Arc::new(SqliteStore::open(&path).unwrap()))
        .collect();
    let start = Arc::new(Barrier::new(THREADS));
    let mut workers = Vec::new();
    for index in 0..THREADS {
        let db = Arc::clone(&stores[index % stores.len()]);
        let start = Arc::clone(&start);
        workers.push(std::thread::spawn(move || {
            start.wait();
            let mut won = Vec::new();
            for i in 0..TICKETS {
                let jti = format!("ticket-{i}");
                match db.consume_jti(
                    &jti,
                    "one",
                    Action::SyncExecute,
                    "fly:app",
                    now(),
                    now() + chrono::Duration::minutes(1),
                ) {
                    Ok(()) => won.push(i),
                    Err(CasemateError::ReplayDetected(_)) => (),
                    Err(e) => panic!("unexpected claim error: {e}"),
                }
            }
            db.append_audit(&event("one"), now()).unwrap();
            won
        }));
    }
    let mut wins = [0; TICKETS];
    for worker in workers {
        for i in worker.join().unwrap() {
            wins[i] += 1;
        }
    }
    assert_eq!(wins, [1; TICKETS]);
    drop(stores);
    let reopened = SqliteStore::open(&path).unwrap();
    assert_eq!(
        reopened.assert_audit_chain_valid().unwrap().entries_checked,
        THREADS
    );
    assert_eq!(
        reopened
            .prune_expired_jtis(now() + chrono::Duration::minutes(2))
            .unwrap(),
        TICKETS
    );
}

#[test]
fn durable_lease_quota_persists_across_reopen_enforces_rolling_window_and_spend_ceiling() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("quota.db");
    let t0 = now();

    {
        let db = SqliteStore::open(&path).unwrap();
        // Rolling window: 2 calls per 3600s, lifetime max 4 calls, cumulative max 500 cents.
        let u1 = db
            .claim_lease_quota(&LeaseQuotaClaim {
                lease_id: "lease-mail-1",
                operation: "email.send",
                resource: "domain:mail.example.com",
                max_calls: 4,
                window: Some((2, 3_600)),
                max_spend_cents: Some(500),
                spend_cents: 200,
                now: t0,
            })
            .unwrap();
        assert_eq!(u1.lifetime_calls, 1);
        assert_eq!(u1.window_calls, Some(1));
        assert_eq!(u1.lifetime_spend_cents, 200);
    }

    // Simulate process respawn by reopening SQLite from disk: prior usage MUST persist.
    let db = SqliteStore::open(&path).unwrap();
    let u2 = db
        .claim_lease_quota(&LeaseQuotaClaim {
            lease_id: "lease-mail-1",
            operation: "email.send",
            resource: "domain:mail.example.com",
            max_calls: 4,
            window: Some((2, 3_600)),
            max_spend_cents: Some(500),
            spend_cents: 200,
            now: t0 + chrono::Duration::seconds(10),
        })
        .unwrap();
    assert_eq!(u2.lifetime_calls, 2);
    assert_eq!(u2.window_calls, Some(2));
    assert_eq!(u2.lifetime_spend_cents, 400);

    // 3rd call inside the 3600s rolling window MUST be rejected (even with backward clock skew!).
    for probe_time in [
        t0 + chrono::Duration::seconds(20),
        t0 - chrono::Duration::seconds(60),
    ] {
        assert!(matches!(
            db.claim_lease_quota(&LeaseQuotaClaim {
                lease_id: "lease-mail-1",
                operation: "email.send",
                resource: "domain:mail.example.com",
                max_calls: 4,
                window: Some((2, 3_600)),
                max_spend_cents: Some(500),
                spend_cents: 50,
                now: probe_time,
            }),
            Err(CasemateError::QuotaExceeded(_))
        ));
    }

    // After 3600s elapses, rolling window frees up, but cumulative spend ceiling (500c) still blocks 101c!
    let t_after = t0 + chrono::Duration::seconds(3_601);
    assert!(matches!(
        db.claim_lease_quota(&LeaseQuotaClaim {
            lease_id: "lease-mail-1",
            operation: "email.send",
            resource: "domain:mail.example.com",
            max_calls: 4,
            window: Some((2, 3_600)),
            max_spend_cents: Some(500),
            spend_cents: 101,
            now: t_after,
        }),
        Err(CasemateError::QuotaExceeded(_))
    ));

    // Exact remaining 100c succeeds (total 500c, lifetime 3/4).
    let u3 = db
        .claim_lease_quota(&LeaseQuotaClaim {
            lease_id: "lease-mail-1",
            operation: "email.send",
            resource: "domain:mail.example.com",
            max_calls: 4,
            window: Some((2, 3_600)),
            max_spend_cents: Some(500),
            spend_cents: 100,
            now: t_after,
        })
        .unwrap();
    assert_eq!(u3.lifetime_calls, 3);
    assert_eq!(u3.lifetime_spend_cents, 500);

    // At t0+3602s, event #2 (at t0+10s) and event #3 (at t0+3601s) are BOTH still inside the
    // 3600s rolling window -> must stay blocked!
    assert!(matches!(
        db.claim_lease_quota(&LeaseQuotaClaim {
            lease_id: "lease-mail-1",
            operation: "email.send",
            resource: "domain:mail.example.com",
            max_calls: 4,
            window: Some((2, 3_600)),
            max_spend_cents: Some(500),
            spend_cents: 0,
            now: t0 + chrono::Duration::seconds(3_602),
        }),
        Err(CasemateError::QuotaExceeded(_))
    ));

    // Once event #2 ages out at t0+3611s, 4th call with 0 spend succeeds (lifetime 4/4),
    // and 5th call fails lifetime max_calls!
    db.claim_lease_quota(&LeaseQuotaClaim {
        lease_id: "lease-mail-1",
        operation: "email.send",
        resource: "domain:mail.example.com",
        max_calls: 4,
        window: Some((2, 3_600)),
        max_spend_cents: Some(500),
        spend_cents: 0,
        now: t0 + chrono::Duration::seconds(3_611),
    })
    .unwrap();
    assert!(matches!(
        db.claim_lease_quota(&LeaseQuotaClaim {
            lease_id: "lease-mail-1",
            operation: "email.send",
            resource: "domain:mail.example.com",
            max_calls: 4,
            window: Some((10, 3_600)),
            max_spend_cents: Some(1_000),
            spend_cents: 0,
            now: t_after + chrono::Duration::seconds(7_200),
        }),
        Err(CasemateError::QuotaExceeded(_))
    ));
}

#[test]
fn competing_connections_enforce_exact_durable_quota_without_overadmission() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Barrier,
    };
    const THREADS: usize = 16;
    const LIMIT: u32 = 5;
    let dir = tempdir().unwrap();
    let path = dir.path().join("quota_race.db");
    let stores: Vec<_> = (0..4)
        .map(|_| Arc::new(SqliteStore::open(&path).unwrap()))
        .collect();
    let start = Arc::new(Barrier::new(THREADS));
    let allowed = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for idx in 0..THREADS {
        let db = Arc::clone(&stores[idx % stores.len()]);
        let b = Arc::clone(&start);
        let a = Arc::clone(&allowed);
        handles.push(std::thread::spawn(move || {
            b.wait();
            match db.claim_lease_quota(&LeaseQuotaClaim {
                lease_id: "race-lease",
                operation: "ads.create",
                resource: "ad-account:123",
                max_calls: 100,
                window: Some((LIMIT, 86_400)),
                max_spend_cents: Some(10_000),
                spend_cents: 1_000,
                now: now(),
            }) {
                Ok(_) => {
                    a.fetch_add(1, Ordering::SeqCst);
                }
                Err(CasemateError::QuotaExceeded(_)) => {}
                Err(err) => panic!("unexpected quota error: {err}"),
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(allowed.load(Ordering::SeqCst), LIMIT as usize);
}

#[test]
fn rolling_window_enforces_millisecond_precision_and_monotonic_clock_high_water_mark() {
    let db = SqliteStore::open_in_memory().unwrap();

    // 1. Subsecond precision: 1 call per 1s at T+999ms MUST block a retry at T+1001ms (2ms later),
    //    and admit only once >=1000ms has elapsed (T+1999ms).
    let base = DateTime::from_timestamp(1_800_000_000, 999_000_000).unwrap();
    db.claim_lease_quota(&LeaseQuotaClaim {
        lease_id: "subsec-lease",
        operation: "op.fast",
        resource: "res:1",
        max_calls: 10,
        window: Some((1, 1)),
        max_spend_cents: None,
        spend_cents: 0,
        now: base,
    })
    .unwrap();
    assert!(matches!(
        db.claim_lease_quota(&LeaseQuotaClaim {
            lease_id: "subsec-lease",
            operation: "op.fast",
            resource: "res:1",
            max_calls: 10,
            window: Some((1, 1)),
            max_spend_cents: None,
            spend_cents: 0,
            now: base + chrono::Duration::milliseconds(2),
        }),
        Err(CasemateError::QuotaExceeded(_))
    ));
    db.claim_lease_quota(&LeaseQuotaClaim {
        lease_id: "subsec-lease",
        operation: "op.fast",
        resource: "res:1",
        max_calls: 10,
        window: Some((1, 1)),
        max_spend_cents: None,
        spend_cents: 0,
        now: base + chrono::Duration::milliseconds(1_000),
    })
    .unwrap();

    // 2. Backward clock jump: 2 calls per 60s. Claim #1 at T, Claim #2 at T-120s (wall clock regressed),
    //    then clock returns to T -> Claim #3 MUST still be blocked because Claim #2 was stamped at the
    //    monotonic high-water mark T, not T-120s!
    let t = now();
    db.claim_lease_quota(&LeaseQuotaClaim {
        lease_id: "clock-lease",
        operation: "email.send",
        resource: "domain:mail.example.com",
        max_calls: 10,
        window: Some((2, 60)),
        max_spend_cents: None,
        spend_cents: 0,
        now: t,
    })
    .unwrap();
    db.claim_lease_quota(&LeaseQuotaClaim {
        lease_id: "clock-lease",
        operation: "email.send",
        resource: "domain:mail.example.com",
        max_calls: 10,
        window: Some((2, 60)),
        max_spend_cents: None,
        spend_cents: 0,
        now: t - chrono::Duration::seconds(120),
    })
    .unwrap();
    assert!(matches!(
        db.claim_lease_quota(&LeaseQuotaClaim {
            lease_id: "clock-lease",
            operation: "email.send",
            resource: "domain:mail.example.com",
            max_calls: 10,
            window: Some((2, 60)),
            max_spend_cents: None,
            spend_cents: 0,
            now: t,
        }),
        Err(CasemateError::QuotaExceeded(_))
    ));
}
