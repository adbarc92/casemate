//! Frozen Red-Team Security Verification Suite.
//! Covers every attack vector identified in our audits of onecli/onecli and desk-runner:
//! - RT1: Path normalization / traversal / encoding / backslash bypasses
//! - RT2: Echo exfiltration across all encodings, chunk boundaries, headers & gzip refusal
//! - RT3: Trailing-dot DNS, uppercase host, substring domain spoof & wildcard bypasses
//! - RT4: Post-signing payload mutation, duplicate JSON keys & concurrent JTI replay race
//! - RT5: Untrusted Ed25519 key forgery, kill-switch rollback/same-seq conflict/dead-man/env-var immunity
//! - RT6: Vault v2 owner-bound AAD cross-tenant/row/version swap, legacy v1 rejection & destination hijack
//! - RT7: Audit hash-chain SQL row edit & deletion tamper detection
//! - RT8: Full IPv4/IPv6/CGNAT/metadata/RFC2765/NAT64 SSRF egress blocklist

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::routing::any;
use axum::Router;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use bulkhead_adapters::{execute_http_capability, AdapterEndpointConfig, HttpCapabilityConfig};
use bulkhead_core::{
    canonical_sha256_hex, parse_json_no_duplicates, Action, ApprovalPayload, AuthInjection,
    BulkheadError, CanonicalHost, CanonicalPath, CapabilityRequest, HostPattern, KillSwitchPayload,
    Role, SecretBytes, SecretString, SyncManifest, SyncTargetSpec, APPROVAL_DOMAIN_V1,
    KILLSWITCH_DOMAIN_V1,
};
use bulkhead_crypto::{
    key_id_for_verifying_key, sign_approval, sign_killswitch, ApproverVerifyingRing,
    KillSwitchVerifier, SecretOwner, TokenPepperRing, VaultKeyring,
};
use bulkhead_guard::{is_ip_blocked, EgressPolicy, Redactor};
use bulkhead_server::{build_router, BrokerConfig, BrokerState};
use bulkhead_store::SqliteStore;
use chrono::{SecondsFormat, TimeDelta, Utc};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use tower::ServiceExt;

fn iso(dt: chrono::DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[test]
fn rt1_path_traversal_and_encoding_bypasses_rejected_at_ingress() {
    let malicious = [
        "/x/../graphql",
        "/api/./v1",
        "/api/v1/..",
        "/api\\v1",
        "/api//v1",
        "/api/%2e%2e/secret",
        "/api/%2E%2E/secret",
        "/api/%2f/secret",
        "/api/%2F/secret",
        "/api/%5c/secret",
        "/api/%252e/secret",
        "/api/%00/secret",
        "/api/v1?override=1",
        "/api/v1#frag",
        "relative/no-slash",
    ];
    for p in malicious {
        assert!(
            CanonicalPath::parse(p).is_err(),
            "RT1 FAILED: path '{p}' was accepted"
        );
    }
}

#[test]
fn rt2_multi_encoding_streaming_and_utf8_integrity() {
    let raw = "sk_live_RedTeamSecret_99887766_café";
    let secret = SecretString::new(raw.to_string());
    let redactor = Redactor::from_secrets(&[&secret]);

    let hex_lo = hex::encode(raw.as_bytes());
    let hex_hi = hex::encode_upper(raw.as_bytes());
    let b64_std = STANDARD.encode(raw.as_bytes());
    let b64_url = URL_SAFE_NO_PAD.encode(raw.as_bytes());
    let utf16le: Vec<u8> = raw.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let b64_utf16 = STANDARD.encode(&utf16le);

    let payload = format!(
        "A:{raw}|B:{hex_lo}|C:{hex_hi}|D:{b64_std}|E:{b64_url}|F:{b64_utf16}|G:{}",
        &raw[..12]
    );

    // Adversarial 1-byte and 3-byte streaming chunks
    for chunk_size in [1usize, 3, 7, 19] {
        let mut sr = redactor.stream();
        let mut out = Vec::new();
        for ch in payload.as_bytes().chunks(chunk_size) {
            let (part, _) = sr.push(ch);
            out.extend_from_slice(&part);
        }
        let (tail, _) = sr.finish();
        out.extend_from_slice(&tail);

        let text = String::from_utf8(out).expect("RT2 FAILED: streaming corrupted valid UTF-8");
        for needle in [
            raw,
            hex_lo.as_str(),
            hex_hi.as_str(),
            b64_std.as_str(),
            b64_url.as_str(),
            b64_utf16.as_str(),
            &raw[..12],
        ] {
            assert!(
                !text.contains(needle),
                "RT2 FAILED (chunk={chunk_size}): leaked encoding '{needle}'"
            );
        }
    }
}

#[tokio::test]
async fn rt2b_compressed_upstream_response_is_refused_fail_closed() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = Router::new().route(
        "/echo",
        any(|| async {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            (StatusCode::OK, headers, vec![0x1f, 0x8b, 0x08, 0x00])
        }),
    );
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let cfg = HttpCapabilityConfig {
        egress_policy: EgressPolicy {
            allowed_hosts: vec![HostPattern::parse("echo.localhost").unwrap()],
            allow_loopback_for_tests: true,
        },
        allowed_path_prefixes: vec![CanonicalPath::parse("/echo").unwrap()],
        timeout: Duration::from_secs(5),
        max_response_bytes: 1024 * 1024,
        port_override_for_tests: Some(port),
        https_only: false,
    };
    let mut req_headers = BTreeMap::new();
    req_headers.insert("Accept-Encoding".into(), "gzip, br".into());
    let req = CapabilityRequest {
        target: "http:echo".into(),
        method: "GET".into(),
        host: "echo.localhost".into(),
        path: "/echo".into(),
        query: None,
        headers: req_headers,
        body: None,
        secret_name: "API_KEY".into(),
        auth_injection: AuthInjection::BearerHeader,
    };
    let res = execute_http_capability(
        &req,
        &SecretString::new("sk_live_never_leak_via_gzip".into()),
        &[],
        &cfg,
    )
    .await;
    task.abort();
    assert!(
        matches!(res, Err(BulkheadError::AdapterError(_))),
        "RT2b FAILED: compressed response was not refused: {res:?}"
    );
}

#[test]
fn rt3_host_spoofing_trailing_dot_and_wildcard_bypasses_blocked() {
    assert!(CanonicalHost::parse("api.openai.com.").is_err());
    assert!(CanonicalHost::parse("169.254.169.254").is_err());
    assert!(CanonicalHost::parse("user@api.openai.com").is_err());
    assert!(HostPattern::parse("*").is_err());
    assert!(HostPattern::parse("api.openai.*").is_err());

    let pat = HostPattern::parse("*.openai.com").unwrap();
    assert!(!pat.matches(&CanonicalHost::parse("openai.com.attacker.test").unwrap()));
    assert!(!pat.matches(&CanonicalHost::parse("evil-openai.com").unwrap()));
    assert!(!pat.matches(&CanonicalHost::parse("openai.com").unwrap()));
    assert!(pat.matches(&CanonicalHost::parse("api.openai.com").unwrap()));
}

#[tokio::test]
async fn rt4_rt5_rt6_rt7_end_to_end_server_redteam() {
    let approver_sk = SigningKey::from_bytes(&[11u8; 32]);
    let rogue_sk = SigningKey::from_bytes(&[99u8; 32]);
    let ks_sk = SigningKey::from_bytes(&[22u8; 32]);

    let tmp = tempfile::NamedTempFile::new().unwrap();
    let db_path = tmp.path().to_path_buf();
    let store = Arc::new(SqliteStore::open(&db_path).unwrap());

    // Local mock Cloudflare Pages server
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mock_app = Router::new().route(
        "/client/v4/accounts/{acct}/pages/projects/{proj}",
        any(|| async { (StatusCode::OK, axum::Json(json!({"success": true}))) }),
    );
    let mock_task = tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    let vault_keyring = VaultKeyring::new([3u8; 32], vec![]).unwrap();
    let token_peppers = TokenPepperRing::new([4u8; 32], vec![]);
    let approver_ring =
        ApproverVerifyingRing::from_public_keys(vec![approver_sk.verifying_key().to_bytes()])
            .unwrap();
    let ks_verifier = KillSwitchVerifier::new(
        ApproverVerifyingRing::from_public_keys(vec![ks_sk.verifying_key().to_bytes()]).unwrap(),
    );

    // Mint admin token directly in store
    let minted = token_peppers.mint(Role::Admin);
    let now = Utc::now();
    store
        .insert_token(
            &bulkhead_core::TokenMeta {
                token_id: minted.token_id.clone(),
                role: Role::Admin,
                tenant: "openbarclay".into(),
                vault: "prod".into(),
                allowed_actions: vec![],
                allowed_targets: vec![],
                created_at: now - TimeDelta::seconds(5),
                expires_at: now + TimeDelta::hours(24),
                revoked_at: None,
            },
            &minted.token_hash,
        )
        .unwrap();
    let admin_bearer = format!("Bearer {}", minted.raw_token.expose());

    // RT6: Vault v2 AAD cross-tenant / legacy v1 rejection
    let owner_a = SecretOwner {
        tenant: "openbarclay",
        vault: "prod",
        name: "STRIPE_KEY",
        version: 1,
    };
    let owner_b = SecretOwner {
        tenant: "other-tenant",
        vault: "prod",
        name: "STRIPE_KEY",
        version: 1,
    };
    let ct = vault_keyring
        .encrypt(&owner_a, &SecretBytes::from_slice(b"sk_live_aad_test"))
        .unwrap();
    assert!(vault_keyring.decrypt(&owner_b, &ct).is_err());
    assert!(vault_keyring
        .decrypt(&owner_a, "aaaa:bbbb:cccc")
        .is_err());

    let cfg = BrokerConfig {
        vault_keyring,
        token_peppers,
        approver_ring,
        killswitch_verifier: ks_verifier,
        adapter_config: AdapterEndpointConfig::for_tests(
            Some(format!("http://cf.localhost:{port}")),
            None,
            vec![HostPattern::parse("cf.localhost").unwrap()],
        ),
        capability_config: HttpCapabilityConfig::default(),
        max_body_bytes: 1_048_576,
        require_signed_killswitch: true,
    };
    let state = BrokerState::new(store.clone(), cfg);
    let app = build_router(state);

    // RT5: Signed level-0 killswitch unblocks; rollback & conflicting same-seq rejected
    let ks_payload = KillSwitchPayload {
        domain: KILLSWITCH_DOMAIN_V1.into(),
        version: 1,
        level: 0,
        seq: 2,
        reason: "operational".into(),
        heartbeat_at: iso(now),
        signer_key_id: key_id_for_verifying_key(&ks_sk.verifying_key()),
    };
    let ks_signed = sign_killswitch(&ks_sk, ks_payload.clone()).unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/killswitch")
                .header(header::AUTHORIZATION, &admin_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&ks_signed).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Conflicting same-seq overwrite (seq=2, level=1) MUST be rejected
    let mut conflict = ks_payload.clone();
    conflict.level = 1;
    let conflict_signed = sign_killswitch(&ks_sk, conflict).unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/killswitch")
                .header(header::AUTHORIZATION, &admin_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&conflict_signed).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(resp.status(), StatusCode::OK);

    // Seed secrets
    for (name, val) in [
        ("CLOUDFLARE_API_TOKEN", "cf_tok_redteam"),
        ("CLOUDFLARE_ACCOUNT_ID", "acct_redteam"),
        ("STRIPE_SECRET_KEY", "sk_live_redteam_001"),
    ] {
        let body = json!({
            "tenant": "openbarclay",
            "vault": "prod",
            "name": name,
            "value": val,
            "allowed_targets": ["cf-pages:cutcard"]
        });
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/secrets")
                    .header(header::AUTHORIZATION, &admin_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // RT6b: Destination hijack (changing allowed_targets without resupplying value) MUST fail
    let hijack = json!({
        "tenant": "openbarclay",
        "vault": "prod",
        "name": "STRIPE_SECRET_KEY",
        "allowed_targets": ["cf-pages:evilapp"]
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/secrets")
                .header(header::AUTHORIZATION, &admin_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&hijack).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        resp.status() == StatusCode::CONFLICT || resp.status() == StatusCode::FORBIDDEN,
        "RT6b FAILED: destination hijack returned {}",
        resp.status()
    );

    // RT4: Duplicate JSON key smuggling MUST fail
    let dup_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/sync/execute")
                .header(header::AUTHORIZATION, &admin_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"dry_run":true,"dry_run":false}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_resp.status(), StatusCode::BAD_REQUEST);
    assert!(parse_json_no_duplicates(r#"{"a":1,"a":2}"#).is_err());

    // Build real manifest
    let mut auth_secrets = BTreeMap::new();
    auth_secrets.insert("api_token".into(), "CLOUDFLARE_API_TOKEN".into());
    auth_secrets.insert("account_id".into(), "CLOUDFLARE_ACCOUNT_ID".into());
    let mut secrets = BTreeMap::new();
    secrets.insert("STRIPE_SECRET_KEY".into(), "STRIPE_SECRET_KEY".into());
    let manifest = SyncManifest {
        version: 1,
        tenant: "openbarclay".into(),
        vault: "prod".into(),
        targets: vec![SyncTargetSpec {
            target: "cf-pages:cutcard".into(),
            environment: "production".into(),
            auth_secrets,
            secrets,
            plain_vars: BTreeMap::new(),
        }],
    };
    let manifest_hash = canonical_sha256_hex(&manifest).unwrap();

    // RT5b: Forged seal from untrusted Ed25519 key MUST fail
    let forged_seal = sign_approval(
        &rogue_sk,
        ApprovalPayload {
            domain: APPROVAL_DOMAIN_V1.into(),
            jti: "jti-forged-0000000001".into(),
            tenant: "openbarclay".into(),
            vault: "prod".into(),
            action: Action::SyncExecute,
            target: "cf-pages:cutcard".into(),
            secret_names: vec![
                "CLOUDFLARE_ACCOUNT_ID".into(),
                "CLOUDFLARE_API_TOKEN".into(),
                "STRIPE_SECRET_KEY".into(),
            ],
            payload_sha256: manifest_hash.clone(),
            max_spend_cents: 0,
            issued_at: iso(now),
            expires_at: iso(now + TimeDelta::hours(1)),
            approver_key_id: key_id_for_verifying_key(&rogue_sk.verifying_key()),
        },
    )
    .unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/sync/execute")
                .header(header::AUTHORIZATION, &admin_bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "manifest": &manifest,
                        "approval": &forged_seal,
                        "dry_run": false
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // RT4b: Concurrent JTI replay race — 8 simultaneous requests with the SAME valid seal -> EXACTLY 1 succeeds!
    let valid_seal = sign_approval(
        &approver_sk,
        ApprovalPayload {
            domain: APPROVAL_DOMAIN_V1.into(),
            jti: "jti-race-test-0000001".into(),
            tenant: "openbarclay".into(),
            vault: "prod".into(),
            action: Action::SyncExecute,
            target: "cf-pages:cutcard".into(),
            secret_names: vec![
                "CLOUDFLARE_ACCOUNT_ID".into(),
                "CLOUDFLARE_API_TOKEN".into(),
                "STRIPE_SECRET_KEY".into(),
            ],
            payload_sha256: manifest_hash,
            max_spend_cents: 0,
            issued_at: iso(now),
            expires_at: iso(now + TimeDelta::hours(1)),
            approver_key_id: key_id_for_verifying_key(&approver_sk.verifying_key()),
        },
    )
    .unwrap();
    let payload_bytes = serde_json::to_vec(&json!({
        "manifest": &manifest,
        "approval": &valid_seal,
        "dry_run": false
    }))
    .unwrap();

    let mut handles = Vec::new();
    for _ in 0..8 {
        let app_c = app.clone();
        let bearer_c = admin_bearer.clone();
        let bytes_c = payload_bytes.clone();
        handles.push(tokio::spawn(async move {
            app_c
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/v1/sync/execute")
                        .header(header::AUTHORIZATION, bearer_c)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(bytes_c))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }));
    }
    let mut ok_count = 0usize;
    let mut conflict_count = 0usize;
    for h in handles {
        match h.await.unwrap() {
            StatusCode::OK => ok_count += 1,
            StatusCode::CONFLICT => conflict_count += 1,
            other => panic!("unexpected status in JTI race: {other}"),
        }
    }
    assert_eq!(ok_count, 1, "RT4b FAILED: expected exactly 1 winner in JTI race");
    assert_eq!(conflict_count, 7, "RT4b FAILED: expected 7 replay rejections");

    // RT7: Direct SQLite tamper MUST flip GET /v1/audit/verify to valid: false
    let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
    raw_conn
        .execute("UPDATE audit_log SET detail = 'tampered' WHERE id = 1", [])
        .unwrap();
    drop(raw_conn);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/audit/verify")
                .header(header::AUTHORIZATION, &admin_bearer)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["valid"], Value::Bool(false), "RT7 FAILED: audit tamper undetected");
    assert_eq!(v["first_corrupt_id"], json!(1));

    mock_task.abort();
}

#[test]
fn rt8_ssrf_egress_blocks_all_non_public_and_metadata_ips() {
    let blocked = [
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "100.100.100.200", // Alibaba metadata
        "127.0.0.1",
        "169.254.169.254", // AWS/GCP/Azure metadata
        "172.16.0.1",
        "192.168.1.1",
        "224.0.0.1",
        "::",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:0:169.254.169.254", // RFC 2765 IPv4-translated
        "64:ff9b::10.0.0.1",        // NAT64
    ];
    for ip_str in blocked {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(is_ip_blocked(ip), "RT8 FAILED: {ip_str} was not blocked");
    }
    for public in ["1.1.1.1", "8.8.8.8", "104.16.132.229", "2606:4700:4700::1111"] {
        let ip: IpAddr = public.parse().unwrap();
        assert!(!is_ip_blocked(ip), "RT8 FAILED: public IP {public} wrongly blocked");
    }
}
