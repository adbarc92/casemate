//! Frozen Performance & Throughput Benchmark Oracle (run with `--release -- --nocapture`).
//! Measures 10x-100x production load across Bulkhead's hot paths:
//! 1. Streaming multi-encoding redactor (50 active secrets, 10 MiB payload in 4 KiB chunks)
//! 2. Vault v2 AES-256-GCM encrypt + decrypt (5,000 ops)
//! 3. Ed25519 approval seal verification (2,000 ops)
//! 4. SQLite WAL hash-chained audit append + full chain verification (500 entries)

use std::time::Instant;

use bulkhead_core::{
    Action, ApprovalPayload, NewAuditEvent, SecretBytes, SecretString, APPROVAL_DOMAIN_V1,
};
use bulkhead_crypto::{
    key_id_for_verifying_key, sign_approval, ApproverVerifyingRing, ExpectedApproval, SecretOwner,
    VaultKeyring,
};
use bulkhead_guard::Redactor;
use bulkhead_store::SqliteStore;
use chrono::{SecondsFormat, TimeDelta, Utc};
use ed25519_dalek::SigningKey;

#[test]
fn perf_oracle_hotpaths() {
    // 1. Streaming multi-encoding redactor: 50 secrets, 10 MiB payload streamed in 4 KiB chunks
    let secrets: Vec<SecretString> = (0..50)
        .map(|i| SecretString::new(format!("sk_live_BenchmarkSecretKey_{i:04}_XyZ987654321")))
        .collect();
    let secret_refs: Vec<&SecretString> = secrets.iter().collect();

    let t_build = Instant::now();
    let redactor = Redactor::from_secrets(&secret_refs);
    let build_ms = t_build.elapsed().as_secs_f64() * 1000.0;

    let mut payload = Vec::with_capacity(10 * 1024 * 1024);
    let line = format!(
        "{{\"status\":\"ok\",\"request_id\":\"req_001\",\"debug\":\"{}\",\"pad\":\"{}\"}}\n",
        secrets[17].expose(),
        "x".repeat(400)
    );
    while payload.len() < 10 * 1024 * 1024 {
        payload.extend_from_slice(line.as_bytes());
    }
    let payload_mb = payload.len() as f64 / (1024.0 * 1024.0);

    let t_stream = Instant::now();
    let mut sr = redactor.stream();
    let mut redacted_out = Vec::with_capacity(payload.len());
    let mut total_replacements = 0usize;
    for chunk in payload.chunks(4096) {
        let (out, n) = sr.push(chunk);
        redacted_out.extend_from_slice(&out);
        total_replacements += n;
    }
    let (tail, n) = sr.finish();
    redacted_out.extend_from_slice(&tail);
    total_replacements += n;
    let stream_secs = t_stream.elapsed().as_secs_f64();
    let stream_mb_s = payload_mb / stream_secs.max(1e-9);

    let out_str = String::from_utf8(redacted_out).expect("valid UTF-8");
    assert!(!out_str.contains(secrets[17].expose()));
    assert!(total_replacements > 10_000);

    // 2. Vault v2 AEAD encrypt + decrypt (5,000 round-trips)
    let keyring = VaultKeyring::new([7u8; 32], vec![]).unwrap();
    let owner = SecretOwner {
        tenant: "openbarclay",
        vault: "eleuteria-prod",
        name: "STRIPE_SECRET_KEY",
        version: 1,
    };
    let pt = SecretBytes::from_slice(secrets[0].as_bytes());
    let t_aead = Instant::now();
    for _ in 0..5_000 {
        let ct = keyring.encrypt(&owner, &pt).unwrap();
        let dec = keyring.decrypt(&owner, &ct).unwrap();
        assert_eq!(dec.expose_bytes().len(), pt.len());
    }
    let aead_secs = t_aead.elapsed().as_secs_f64();
    let aead_ops_s = 5_000.0 / aead_secs.max(1e-9);

    // 3. Ed25519 approval seal verify (2,000 ops)
    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let ring = ApproverVerifyingRing::from_public_keys(vec![sk.verifying_key().to_bytes()]).unwrap();
    let now = Utc::now();
    let names = vec!["STRIPE_SECRET_KEY".to_string(), "GEMINI_API_KEY".to_string()];
    let seal = sign_approval(
        &sk,
        ApprovalPayload {
            domain: APPROVAL_DOMAIN_V1.into(),
            jti: "jti-perf-bench-000001".into(),
            tenant: "openbarclay".into(),
            vault: "eleuteria-prod".into(),
            action: Action::SyncExecute,
            target: "cf-pages:cutcard".into(),
            secret_names: names.clone(),
            payload_sha256: "a".repeat(64),
            max_spend_cents: 0,
            issued_at: now.to_rfc3339_opts(SecondsFormat::Secs, true),
            expires_at: (now + TimeDelta::hours(1)).to_rfc3339_opts(SecondsFormat::Secs, true),
            approver_key_id: key_id_for_verifying_key(&sk.verifying_key()),
        },
    )
    .unwrap();
    let expected = ExpectedApproval {
        tenant: "openbarclay",
        vault: "eleuteria-prod",
        action: Action::SyncExecute,
        target: "cf-pages:cutcard",
        secret_names: &names,
        payload_sha256: &"a".repeat(64),
        max_spend_cents: 0,
    };
    let t_ed = Instant::now();
    for _ in 0..2_000 {
        ring.verify_seal(&seal, &expected, now).unwrap();
    }
    let ed_secs = t_ed.elapsed().as_secs_f64();
    let ed_ops_s = 2_000.0 / ed_secs.max(1e-9);

    // 4. SQLite WAL hash-chained audit append + full verify (500 entries)
    let store = SqliteStore::open_in_memory().unwrap();
    let event = NewAuditEvent {
        actor_id: "tok_bench".into(),
        tenant: "openbarclay".into(),
        action: "sync_execute".into(),
        target: "cf-pages:cutcard".into(),
        secret_names: names,
        secret_fingerprints: vec!["fp_v1_0123456789abcdef".into()],
        jti: Some("jti-perf-0001".into()),
        outcome: "ok".into(),
        detail: "synced".into(),
    };
    let t_audit = Instant::now();
    for _ in 0..500 {
        store.append_audit(&event, now).unwrap();
    }
    let report = store.assert_audit_chain_valid().unwrap();
    let audit_secs = t_audit.elapsed().as_secs_f64();
    assert!(report.valid);
    assert_eq!(report.entries_checked, 500);

    println!(
        "PERF_ORACLE: redactor_build_ms={build_ms:.2} stream_mb_s={stream_mb_s:.2} (stream_ms={:.2}, repl={total_replacements}) aead_rt_ops_s={aead_ops_s:.0} ed25519_verify_ops_s={ed_ops_s:.0} audit_500_ms={:.2}",
        stream_secs * 1000.0,
        audit_secs * 1000.0
    );
}
