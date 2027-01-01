//! End-to-end broker tests over the real router (`tower::ServiceExt::oneshot`) with a
//! local mock Cloudflare Pages + echo upstream.

use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::extract::Path;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::{any, patch};
use axum::{Json, Router};
use casemate_adapters::{AdapterEndpointConfig, HttpCapabilityConfig};
use casemate_core::{
    canonical_sha256_hex, Action, ApprovalPayload, ApprovalSeal, AuthInjection,
    CanonicalPath, CapabilityRequest, HostPattern, KillSwitchPayload, Role, SignedKillSwitch,
    APPROVAL_DOMAIN_V1, KILLSWITCH_DOMAIN_V1,
};
use casemate_crypto::{
    key_id_for_verifying_key, sign_approval, sign_killswitch, ApproverVerifyingRing,
    KillSwitchVerifier, TokenPepperRing, VaultKeyring,
};
use casemate_guard::EgressPolicy;
use casemate_server::{build_router, BrokerConfig, BrokerState};
use casemate_store::{SqliteStore, StorageBackend};
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use tower::ServiceExt;

const TENANT: &str = "acme";
const VAULT: &str = "prod";
const CF_HOST: &str = "cf.localhost";
const API_HOST: &str = "api.localhost";

const CF_TOKEN: &str = "cf-api-token-value-xyz";
const CF_ACCOUNT: &str = "acct123";
const STRIPE: &str = "sk_live_supersecret_123";
const STRIPE_ROTATED: &str = "sk_live_rotated_456";
const API_SECRET: &str = "cap-secret-value-789";
const ALL_SECRETS: &[&str] = &[CF_TOKEN, STRIPE, STRIPE_ROTATED, API_SECRET];

// ------------------------------------------------------------------ mock upstream

#[derive(Debug, Clone)]
struct PagesCall {
    account: String,
    project: String,
    authorization: String,
    body: Value,
}

struct Mock {
    port: u16,
    calls: Arc<Mutex<Vec<PagesCall>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Mock {
    fn calls(&self) -> Vec<PagesCall> {
        self.calls.lock().unwrap().clone()
    }
}

fn header_str(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

async fn start_mock() -> Mock {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let recorded = calls.clone();
    let app = Router::new()
        .route(
            "/client/v4/accounts/{account}/pages/projects/{project}",
            patch(
                move |Path((account, project)): Path<(String, String)>,
                      headers: HeaderMap,
                      body: Bytes| {
                    let recorded = recorded.clone();
                    async move {
                        recorded.lock().unwrap().push(PagesCall {
                            account,
                            project,
                            authorization: header_str(&headers, "authorization"),
                            body: serde_json::from_slice(&body).unwrap_or(Value::Null),
                        });
                        Json(json!({"success": true, "errors": [], "messages": [], "result": {}}))
                    }
                },
            ),
        )
        // Echoes the injected credential back in a header and the body.
        .route(
            "/v1/echo",
            any(|method: Method, headers: HeaderMap| async move {
                let auth = header_str(&headers, "authorization");
                (
                    [("x-echo-auth", auth.clone())],
                    format!("method={method} auth={auth}"),
                )
            }),
        );
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Mock { port, calls, task }
}

// ------------------------------------------------------------------ harness

fn owner_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn ts(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

struct Resp {
    status: StatusCode,
    json: Value,
    text: String,
}

struct Harness {
    app: Router,
    state: BrokerState,
    admin: String,
    mock: Mock,
}

async fn harness() -> Harness {
    harness_with(|_| {}).await
}

async fn harness_with(tweak: impl FnOnce(&mut BrokerConfig)) -> Harness {
    let mock = start_mock().await;
    let ring =
        ApproverVerifyingRing::from_public_keys(vec![owner_key().verifying_key().to_bytes()])
            .unwrap();
    let base = format!("http://{CF_HOST}:{}", mock.port);
    let mut config = BrokerConfig::new(
        VaultKeyring::new([0x11; 32], vec![]).unwrap(),
        TokenPepperRing::new([0x22; 32], vec![]),
        ring.clone(),
        KillSwitchVerifier::new(ring),
        AdapterEndpointConfig::for_tests(
            base.clone(),
            base,
            vec![HostPattern::parse(CF_HOST).unwrap()],
        ),
        HttpCapabilityConfig {
            egress_policy: EgressPolicy {
                allowed_hosts: vec![HostPattern::parse(API_HOST).unwrap()],
                allow_loopback_for_tests: true,
            },
            allowed_path_prefixes: vec![CanonicalPath::parse("/v1").unwrap()],
            port_override_for_tests: Some(mock.port),
            https_only: false,
            ..Default::default()
        },
    );
    tweak(&mut config);
    let store: Arc<dyn StorageBackend> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let state = BrokerState::new(store, config);
    let (_, raw) = state
        .bootstrap_admin_token(TENANT, VAULT, 3600, Utc::now())
        .unwrap();
    Harness {
        app: build_router(state.clone()),
        state,
        admin: raw.expose().to_owned(),
        mock,
    }
}

impl Harness {
    async fn send(&self, method: &str, uri: &str, token: Option<&str>, body: Option<String>) -> Resp {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(t) = token {
            builder = builder.header("authorization", format!("Bearer {t}"));
        }
        let request = match body {
            Some(b) => builder
                .header("content-type", "application/json")
                .body(Body::from(b))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let json = serde_json::from_str(&text).unwrap_or(Value::Null);
        Resp { status, json, text }
    }

    async fn admin_get(&self, uri: &str) -> Resp {
        self.send("GET", uri, Some(&self.admin), None).await
    }

    async fn admin_post(&self, uri: &str, body: Value) -> Resp {
        self.send("POST", uri, Some(&self.admin), Some(body.to_string()))
            .await
    }

    async fn post_killswitch(&self, ks: &SignedKillSwitch) -> Resp {
        self.admin_post("/v1/killswitch", serde_json::to_value(ks).unwrap())
            .await
    }

    async fn unblock(&self) {
        let r = self.post_killswitch(&signed_ks(&owner_key(), 0, 1)).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        assert_eq!(r.json["effective_level"], 0);
    }

    async fn put_secret(&self, name: &str, value: Option<&str>, targets: &[&str]) -> Resp {
        let mut body = json!({
            "tenant": TENANT,
            "vault": VAULT,
            "name": name,
            "allowed_targets": targets,
        });
        if let Some(v) = value {
            body["value"] = json!(v);
        }
        self.admin_post("/v1/secrets", body).await
    }
}

fn signed_ks(key: &SigningKey, level: u8, seq: u64) -> SignedKillSwitch {
    sign_killswitch(
        key,
        KillSwitchPayload {
            domain: KILLSWITCH_DOMAIN_V1.into(),
            version: 1,
            level,
            seq,
            reason: "test".into(),
            heartbeat_at: ts(Utc::now()),
            signer_key_id: key_id_for_verifying_key(&key.verifying_key()),
        },
    )
    .unwrap()
}

fn approve(action: Action, target: &str, names: &[&str], payload_sha256: &str) -> ApprovalSeal {
    let key = owner_key();
    let now = Utc::now();
    sign_approval(
        &key,
        ApprovalPayload {
            domain: APPROVAL_DOMAIN_V1.into(),
            jti: uuid::Uuid::new_v4().to_string(),
            tenant: TENANT.into(),
            vault: VAULT.into(),
            action,
            target: target.into(),
            secret_names: names.iter().map(|s| s.to_string()).collect(),
            payload_sha256: payload_sha256.into(),
            max_spend_cents: 0,
            issued_at: ts(now - TimeDelta::seconds(60)),
            expires_at: ts(now + TimeDelta::seconds(600)),
            approver_key_id: key_id_for_verifying_key(&key.verifying_key()),
        },
    )
    .unwrap()
}

fn manifest(target: &str, app_origin: &str) -> Value {
    json!({
        "version": 1,
        "tenant": TENANT,
        "vault": VAULT,
        "targets": [{
            "target": target,
            "environment": "production",
            "auth_secrets": {"api_token": "CF_API_TOKEN", "account_id": "CF_ACCOUNT_ID"},
            "secrets": {"STRIPE_SECRET_KEY": "STRIPE_KEY"},
            "plain_vars": {"APP_ORIGIN": app_origin},
        }],
    })
}

const SYNC_NAMES: &[&str] = &["CF_ACCOUNT_ID", "CF_API_TOKEN", "STRIPE_KEY"];

async fn seed_sync_secrets(h: &Harness) {
    for (name, value) in [
        ("CF_API_TOKEN", CF_TOKEN),
        ("CF_ACCOUNT_ID", CF_ACCOUNT),
        ("STRIPE_KEY", STRIPE),
    ] {
        let r = h.put_secret(name, Some(value), &["cf-pages:site"]).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    }
}

fn assert_no_secrets(text: &str) {
    for s in ALL_SECRETS {
        assert!(!text.contains(s), "secret value leaked: {text}");
    }
}

// ------------------------------------------------------------------ 1. kill switch

#[tokio::test]
async fn fail_closed_startup_and_signed_killswitch_recovery() {
    let h = harness().await;

    let r = h.send("GET", "/healthz", None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json["status"], "ok");
    assert_eq!(r.json["killswitch_level"], 4);
    assert_eq!(r.json["audit_valid"], true);

    let r = h.admin_post("/v1/sync/plan", manifest("cf-pages:site", "x")).await;
    assert_eq!(r.status, StatusCode::LOCKED, "{}", r.text);
    assert_eq!(r.json["error"], "killswitch_active");
    let r = h.put_secret("STRIPE_KEY", Some(STRIPE), &["cf-pages:site"]).await;
    assert_eq!(r.status, StatusCode::LOCKED);

    // Kill switch updates need an authenticated caller.
    let ks = serde_json::to_string(&signed_ks(&owner_key(), 0, 5)).unwrap();
    let r = h.send("POST", "/v1/killswitch", None, Some(ks)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    // A key that is not pinned cannot lower the level.
    let attacker = SigningKey::from_bytes(&[9u8; 32]);
    let r = h.post_killswitch(&signed_ks(&attacker, 0, 5)).await;
    assert_eq!(r.status, StatusCode::LOCKED);
    assert_eq!(h.state.current_killswitch_level(Utc::now()).unwrap(), 4);

    let r = h.post_killswitch(&signed_ks(&owner_key(), 0, 5)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["effective_level"], 0);
    let r = h.send("GET", "/healthz", None, None).await;
    assert_eq!(r.json["killswitch_level"], 0);
    assert_eq!(r.json["audit_valid"], true);

    let r = h.admin_post("/v1/sync/plan", manifest("cf-pages:site", "x")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(
        r.json["targets"][0]["missing_secrets"],
        json!(["CF_ACCOUNT_ID", "CF_API_TOKEN", "STRIPE_KEY"])
    );

    // Rollback to an older sequence is rejected; the level stays 0.
    let r = h.post_killswitch(&signed_ks(&owner_key(), 4, 4)).await;
    assert_eq!(r.status, StatusCode::LOCKED);
    assert_eq!(h.state.current_killswitch_level(Utc::now()).unwrap(), 0);

    // Raising to 4 blocks again; a newer level-0 state recovers.
    let r = h.post_killswitch(&signed_ks(&owner_key(), 4, 6)).await;
    assert_eq!(r.json["effective_level"], 4);
    let r = h.admin_post("/v1/sync/plan", manifest("cf-pages:site", "x")).await;
    assert_eq!(r.status, StatusCode::LOCKED);
    let r = h.post_killswitch(&signed_ks(&owner_key(), 0, 7)).await;
    assert_eq!(r.json["effective_level"], 0);
    let r = h.admin_post("/v1/sync/plan", manifest("cf-pages:site", "x")).await;
    assert_eq!(r.status, StatusCode::OK);
}

// ------------------------------------------------------------------ 2. secrets

#[tokio::test]
async fn secrets_return_metadata_only_and_reject_destination_hijack() {
    let h = harness().await;
    h.unblock().await;

    let r = h.put_secret("STRIPE_KEY", Some(STRIPE), &["cf-pages:site"]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_no_secrets(&r.text);
    assert!(r.json.get("value").is_none());
    assert_eq!(r.json["name"], "STRIPE_KEY");
    assert_eq!(r.json["version"], 1);
    let fp1 = r.json["fingerprint"].as_str().unwrap().to_owned();
    assert!(fp1.starts_with("fp_v1_"), "{fp1}");

    let r = h
        .admin_get(&format!("/v1/secrets?tenant={TENANT}&vault={VAULT}"))
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_no_secrets(&r.text);
    assert_eq!(r.json.as_array().unwrap().len(), 1);
    assert_eq!(r.json[0]["fingerprint"], fp1.as_str());
    assert_eq!(r.json[0]["allowed_targets"], json!(["cf-pages:site"]));

    // Re-pointing a secret at a new destination without re-supplying it is refused.
    let r = h.put_secret("STRIPE_KEY", None, &["cf-pages:evil"]).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(r.json["error"], "destination_pin_required");
    let r = h.put_secret("STRIPE_KEY", None, &["cf-pages:site", "cf-pages:evil"]).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let r = h
        .admin_get(&format!("/v1/secrets?tenant={TENANT}&vault={VAULT}"))
        .await;
    assert_eq!(r.json[0]["allowed_targets"], json!(["cf-pages:site"]));

    // Same bindings without a value is a no-op.
    let r = h.put_secret("STRIPE_KEY", None, &["cf-pages:site"]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["version"], 1);

    // Missing secret without a value.
    let r = h.put_secret("NOPE_KEY", None, &["cf-pages:site"]).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // Rotation with fresh material may change bindings.
    let r = h
        .put_secret("STRIPE_KEY", Some(STRIPE_ROTATED), &["cf-pages:other"])
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_no_secrets(&r.text);
    assert_eq!(r.json["version"], 2);
    assert_ne!(r.json["fingerprint"], fp1.as_str());
    assert_eq!(r.json["allowed_targets"], json!(["cf-pages:other"]));

    // Reserved prefix, bad target scheme, other tenant.
    let r = h.put_secret("APPROVAL_KEY", Some("x"), &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = h.put_secret("SOME_KEY", Some("x"), &["ftp:host"]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = h
        .admin_post(
            "/v1/secrets",
            json!({"tenant": "other", "vault": VAULT, "name": "SOME_KEY", "value": "x"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let r = h
        .send("DELETE", "/v1/secrets/acme/prod/STRIPE_KEY", Some(&h.admin), None)
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json["deleted"], true);
    let r = h
        .send("DELETE", "/v1/secrets/acme/prod/STRIPE_KEY", Some(&h.admin), None)
        .await;
    assert_eq!(r.json["deleted"], false);

    // The audit log names the denied hijack but never holds a value.
    let r = h.admin_get("/v1/audit?limit=100").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_no_secrets(&r.text);
    let entries = r.json.as_array().unwrap();
    assert!(entries
        .iter()
        .any(|e| e["outcome"] == "denied" && e["action"] == "secret_write"));
}

// ------------------------------------------------------------------ 3. tokens

#[tokio::test]
async fn token_minting_scoping_revocation_and_invalid_rejection() {
    let h = harness().await;
    h.unblock().await;
    let r = h.put_secret("STRIPE_KEY", Some(STRIPE), &["cf-pages:site"]).await;
    assert_eq!(r.status, StatusCode::OK);

    let r = h
        .admin_post(
            "/v1/tokens",
            json!({
                "role": "agent",
                "tenant": TENANT,
                "vault": VAULT,
                "allowed_actions": ["secret_list"],
                "allowed_targets": ["cf-pages:site"],
                "ttl_secs": 600,
            }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let agent = r.json["raw_token"].as_str().unwrap().to_owned();
    let agent_id = r.json["meta"]["token_id"].as_str().unwrap().to_owned();
    assert!(agent.starts_with("bh_agt_"));
    assert_eq!(r.json["meta"]["role"], "agent");

    let list_uri = format!("/v1/secrets?tenant={TENANT}&vault={VAULT}");
    let r = h.send("GET", &list_uri, Some(&agent), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_no_secrets(&r.text);

    // Scope: no writes, no token admin, no other vault, no un-granted actions.
    let body = json!({"tenant": TENANT, "vault": VAULT, "name": "X_KEY", "value": "v"});
    let r = h
        .send("POST", "/v1/secrets", Some(&agent), Some(body.to_string()))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = h.send("GET", "/v1/tokens", Some(&agent), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = h
        .send("GET", "/v1/secrets?tenant=acme&vault=staging", Some(&agent), None)
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = h.send("GET", "/v1/audit", Some(&agent), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Admins cannot mint outside their own tenant/vault, nor absurd TTLs.
    let r = h
        .admin_post(
            "/v1/tokens",
            json!({"role": "agent", "tenant": "other", "vault": VAULT, "ttl_secs": 60}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = h
        .admin_post(
            "/v1/tokens",
            json!({"role": "agent", "tenant": TENANT, "vault": VAULT, "ttl_secs": 0}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let r = h.admin_get(&format!("/v1/tokens?tenant={TENANT}")).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text.contains(&agent_id));
    assert!(!r.text.contains(&agent));
    assert!(!r.text.contains("token_hash"));

    // Invalid tokens are all a uniform 401.
    let foreign = TokenPepperRing::new([0x99; 32], vec![]).mint(Role::Admin);
    let mut tampered = agent.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    for bad in [
        None,
        Some("garbage"),
        Some(""),
        Some(tampered.as_str()),
        Some(foreign.raw_token.expose()),
    ] {
        let r = h.send("GET", &list_uri, bad, None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{bad:?}");
        assert_eq!(r.json["error"], "unauthorized");
    }

    let r = h
        .send("DELETE", &format!("/v1/tokens/{agent_id}"), Some(&h.admin), None)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["revoked"], true);
    let r = h.send("GET", &list_uri, Some(&agent), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = h
        .send("DELETE", &format!("/v1/tokens/{agent_id}"), Some(&h.admin), None)
        .await;
    assert_eq!(r.json["revoked"], false);
    let r = h
        .send("DELETE", "/v1/tokens/doesnotexist", Some(&h.admin), None)
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

// ------------------------------------------------------------------ 4. sync

#[tokio::test]
async fn cloudflare_pages_sync_end_to_end_with_replay_rejection() {
    let h = harness().await;
    h.unblock().await;
    seed_sync_secrets(&h).await;
    let m = manifest("cf-pages:site", "https://site.example");

    let r = h.admin_post("/v1/sync/plan", m.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_no_secrets(&r.text);
    let sha = r.json["payload_sha256"].as_str().unwrap().to_owned();
    assert_eq!(sha.len(), 64);
    let plan = &r.json["targets"][0];
    assert_eq!(plan["secret_keys"], json!(["STRIPE_SECRET_KEY"]));
    assert_eq!(plan["plain_var_keys"], json!(["APP_ORIGIN"]));
    assert!(plan["secret_fingerprints"]["STRIPE_SECRET_KEY"]
        .as_str()
        .unwrap()
        .starts_with("fp_v1_"));
    assert!(plan["secret_fingerprints"]["auth:api_token"].is_string());
    assert_eq!(plan["missing_secrets"], json!([]));
    assert_eq!(plan["unpinned_secrets"], json!([]));

    // No approval -> refused before any outbound call.
    let r = h
        .admin_post("/v1/sync/execute", json!({"manifest": m, "dry_run": false}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    assert_eq!(r.json["error"], "approval_invalid");

    let r = h
        .admin_post("/v1/sync/execute", json!({"manifest": m, "dry_run": true}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json[0]["ok"], true);
    assert_eq!(r.json[0]["dry_run"], true);
    assert!(h.mock.calls().is_empty());

    let seal = approve(Action::SyncExecute, "cf-pages:site", SYNC_NAMES, &sha);
    let body = json!({"manifest": m, "approval": seal, "dry_run": false});
    let r = h.admin_post("/v1/sync/execute", body.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_no_secrets(&r.text);
    let result = &r.json[0];
    assert_eq!(result["ok"], true, "{}", r.text);
    assert_eq!(result["dry_run"], false);
    assert_eq!(result["status_code"], 200);
    assert_eq!(result["synced_secret_keys"], json!(["STRIPE_SECRET_KEY"]));
    assert_eq!(result["synced_plain_keys"], json!(["APP_ORIGIN"]));

    let calls = h.mock.calls();
    assert_eq!(calls.len(), 1);
    let call = &calls[0];
    assert_eq!(call.account, CF_ACCOUNT);
    assert_eq!(call.project, "site");
    assert_eq!(call.authorization, format!("Bearer {CF_TOKEN}"));
    let vars = &call.body["deployment_configs"]["production"]["env_vars"];
    assert_eq!(
        vars["STRIPE_SECRET_KEY"],
        json!({"type": "secret_text", "value": STRIPE})
    );
    assert_eq!(
        vars["APP_ORIGIN"],
        json!({"type": "plain_text", "value": "https://site.example"})
    );

    // Replaying the same seal is rejected and nothing is sent.
    let r = h.admin_post("/v1/sync/execute", body).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(r.json["error"], "replay_detected");
    assert_eq!(h.mock.calls().len(), 1);

    // A seal over the original manifest does not cover a modified one.
    let tampered = manifest("cf-pages:site", "https://evil.example");
    let seal2 = approve(Action::SyncExecute, "cf-pages:site", SYNC_NAMES, &sha);
    let r = h
        .admin_post("/v1/sync/execute", json!({"manifest": tampered, "approval": seal2}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    assert_eq!(r.json["error"], "approval_invalid");

    // A seal that does not cover every referenced secret is rejected.
    let partial = approve(Action::SyncExecute, "cf-pages:site", &["STRIPE_KEY"], &sha);
    let r = h
        .admin_post("/v1/sync/execute", json!({"manifest": m, "approval": partial}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Wrong action in the seal.
    let wrong = approve(Action::CapabilityCallWrite, "cf-pages:site", SYNC_NAMES, &sha);
    let r = h
        .admin_post("/v1/sync/execute", json!({"manifest": m, "approval": wrong}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(h.mock.calls().len(), 1);

    // `manifest:<vault>` binding is also accepted for a single target.
    let seal3 = approve(Action::SyncExecute, &format!("manifest:{VAULT}"), SYNC_NAMES, &sha);
    let r = h
        .admin_post("/v1/sync/execute", json!({"manifest": m, "approval": seal3}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(h.mock.calls().len(), 2);

    // Secrets pinned to `site` cannot be pushed to `evil`.
    let evil = manifest("cf-pages:evil", "x");
    let r = h.admin_post("/v1/sync/plan", evil.clone()).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        r.json["targets"][0]["unpinned_secrets"],
        json!(["CF_ACCOUNT_ID", "CF_API_TOKEN", "STRIPE_KEY"])
    );
    let evil_sha = r.json["payload_sha256"].as_str().unwrap().to_owned();
    let evil_seal = approve(Action::SyncExecute, "cf-pages:evil", SYNC_NAMES, &evil_sha);
    let r = h
        .admin_post("/v1/sync/execute", json!({"manifest": evil, "approval": evil_seal}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    assert_eq!(h.mock.calls().len(), 2);

    // Level 1 blocks execution but not planning.
    let r = h.post_killswitch(&signed_ks(&owner_key(), 1, 2)).await;
    assert_eq!(r.json["effective_level"], 1);
    let seal4 = approve(Action::SyncExecute, "cf-pages:site", SYNC_NAMES, &sha);
    let r = h
        .admin_post("/v1/sync/execute", json!({"manifest": m, "approval": seal4}))
        .await;
    assert_eq!(r.status, StatusCode::LOCKED);
    let r = h.admin_post("/v1/sync/plan", m.clone()).await;
    assert_eq!(r.status, StatusCode::OK);

    let r = h.admin_get("/v1/audit/verify").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["valid"], true);
    assert!(r.json["entries_checked"].as_u64().unwrap() > 5);
    assert!(r.json["first_corrupt_id"].is_null());

    let r = h.admin_get("/v1/audit?limit=1000").await;
    assert_no_secrets(&r.text);
    assert!(!r.text.contains(CF_ACCOUNT));
    let entries = r.json.as_array().unwrap();
    assert!(entries.iter().any(|e| e["jti"] == seal.payload.jti.as_str()
        && e["outcome"] == "ok"
        && e["action"] == "sync_execute"));
    assert!(entries.iter().any(|e| e["jti"] == seal.payload.jti.as_str()
        && e["outcome"] == "denied"
        && e["detail"].as_str().unwrap().contains("replay")));
}

// ------------------------------------------------------------------ 5. capability calls

fn cap_request(method: &str, path: &str) -> CapabilityRequest {
    CapabilityRequest {
        target: "http:echo".into(),
        method: method.into(),
        host: API_HOST.into(),
        path: path.into(),
        query: None,
        headers: Default::default(),
        body: None,
        secret_name: "API_KEY".into(),
        auth_injection: AuthInjection::BearerHeader,
    }
}

#[tokio::test]
async fn capability_read_and_approved_write_with_redaction() {
    let h = harness().await;
    h.unblock().await;
    let r = h.put_secret("API_KEY", Some(API_SECRET), &["http:echo"]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    let read = cap_request("GET", "/v1/echo");
    let r = h.admin_post("/v1/call", json!({"request": read})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_no_secrets(&r.text);
    assert_eq!(r.json["status"], 200);
    assert_eq!(r.json["body"], "method=GET auth=Bearer [REDACTED]");
    assert_eq!(r.json["headers"]["x-echo-auth"], "Bearer [REDACTED]");
    assert!(r.json["redactions_applied"].as_u64().unwrap() >= 2);

    let write = cap_request("POST", "/v1/echo");
    let r = h.admin_post("/v1/call", json!({"request": write})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    assert_eq!(r.json["error"], "approval_invalid");

    // A seal for a different request does not transfer.
    let other = cap_request("POST", "/v1/echo/other");
    let other_sha = canonical_sha256_hex(&other).unwrap();
    let wrong = approve(Action::CapabilityCallWrite, "http:echo", &["API_KEY"], &other_sha);
    let r = h
        .admin_post("/v1/call", json!({"request": write, "approval": wrong}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let sha = canonical_sha256_hex(&write).unwrap();
    let seal = approve(Action::CapabilityCallWrite, "http:echo", &["API_KEY"], &sha);
    let body = json!({"request": write, "approval": seal});
    let r = h.admin_post("/v1/call", body.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_no_secrets(&r.text);
    assert_eq!(r.json["body"], "method=POST auth=Bearer [REDACTED]");
    assert_eq!(r.json["headers"]["x-echo-auth"], "Bearer [REDACTED]");

    let r = h.admin_post("/v1/call", body).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.json["error"], "replay_detected");

    // Canonicalization and pinning.
    let r = h
        .admin_post("/v1/call", json!({"request": cap_request("GET", "/v1/../admin")}))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let mut unpinned = cap_request("GET", "/v1/echo");
    unpinned.target = "http:other".into();
    let r = h.admin_post("/v1/call", json!({"request": unpinned})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // FQDN http:<host> target must pin request.host to the same host.
    let r = h
        .put_secret("FQDN_KEY", Some(API_SECRET), &["http:api.good.com"])
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let mut fqdn_mismatch = cap_request("GET", "/v1/echo");
    fqdn_mismatch.target = "http:api.good.com".into();
    fqdn_mismatch.secret_name = "FQDN_KEY".into();
    // host is still API_HOST ("api.localhost") != "api.good.com"
    let r = h
        .admin_post("/v1/call", json!({"request": fqdn_mismatch}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);

    // A read-only agent can read but not write, even with a valid seal.
    let r = h
        .admin_post(
            "/v1/tokens",
            json!({
                "role": "agent", "tenant": TENANT, "vault": VAULT,
                "allowed_actions": ["capability_call_read"],
                "allowed_targets": ["http:echo"], "ttl_secs": 600,
            }),
        )
        .await;
    let agent = r.json["raw_token"].as_str().unwrap().to_owned();
    let r = h
        .send("POST", "/v1/call", Some(&agent), Some(json!({"request": read}).to_string()))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let seal2 = approve(Action::CapabilityCallWrite, "http:echo", &["API_KEY"], &sha);
    let r = h
        .send(
            "POST",
            "/v1/call",
            Some(&agent),
            Some(json!({"request": write, "approval": seal2}).to_string()),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Level 1 blocks writes, reads still work.
    h.post_killswitch(&signed_ks(&owner_key(), 1, 2)).await;
    let seal3 = approve(Action::CapabilityCallWrite, "http:echo", &["API_KEY"], &sha);
    let r = h
        .admin_post("/v1/call", json!({"request": write, "approval": seal3}))
        .await;
    assert_eq!(r.status, StatusCode::LOCKED);
    let r = h.admin_post("/v1/call", json!({"request": read})).await;
    assert_eq!(r.status, StatusCode::OK);

    let r = h.admin_get("/v1/audit/verify").await;
    assert_eq!(r.json["valid"], true);
    let r = h.admin_get("/v1/audit?limit=1000").await;
    assert_no_secrets(&r.text);
}

// ------------------------------------------------------------------ 6. strict JSON

#[tokio::test]
async fn duplicate_json_keys_and_unknown_fields_are_rejected() {
    let h = harness().await;
    h.unblock().await;
    let hr = &h;
    let post = move |uri: &'static str, raw: String| async move {
        hr.send("POST", uri, Some(&hr.admin), Some(raw)).await
    };

    let r = post(
        "/v1/secrets",
        r#"{"tenant":"acme","tenant":"evil","vault":"prod","name":"DUP_KEY","value":"x"}"#.into(),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    assert!(r.text.contains("duplicate"));

    let r = post(
        "/v1/secrets",
        r#"{"tenant":"acme","vault":"prod","name":"DUP_KEY","value":"x","value":"y"}"#.into(),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let ks = signed_ks(&owner_key(), 4, 2);
    let raw = format!(
        r#"{{"payload":{},"signature_b64":"{}","signature_b64":"AAAA"}}"#,
        serde_json::to_string(&ks.payload).unwrap(),
        ks.signature_b64
    );
    let r = post("/v1/killswitch", raw).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(h.state.current_killswitch_level(Utc::now()).unwrap(), 0);

    let r = post(
        "/v1/call",
        r#"{"request":{"target":"http:echo","target":"http:evil","method":"GET",
            "host":"api.localhost","path":"/v1/echo","secret_name":"API_KEY",
            "auth_injection":{"type":"bearer_header"}}}"#
            .into(),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let r = post(
        "/v1/sync/plan",
        r#"{"version":1,"tenant":"acme","vault":"prod","targets":[{"target":"cf-pages:site",
            "secrets":{"A_KEY":"STRIPE_KEY","A_KEY":"OTHER_KEY"}}]}"#
            .into(),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let m = manifest("cf-pages:site", "x");
    let r = post(
        "/v1/sync/execute",
        json!({"manifest": m, "dry_run": true, "force": true}).to_string(),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let r = post("/v1/tokens", "not json".into()).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let r = h
        .admin_get(&format!("/v1/secrets?tenant={TENANT}&vault={VAULT}"))
        .await;
    assert_eq!(r.json, json!([]));
}

#[tokio::test]
async fn oversized_body_is_rejected() {
    // The body limit applies before the handler, so no kill switch is needed.
    let h = harness_with(|c| c.max_body_bytes = 256).await;
    let r = h.put_secret("BIG_KEY", Some(&"x".repeat(1024)), &[]).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", r.text);
}
