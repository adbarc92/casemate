//! End-to-end compiled-binary verification of Bulkhead v2.5:
//! - MCP `tools/preflight` (non-mutating policy + step-up digest preview)
//! - Live interactive `SignedStepUpApproval` companion (`bulkhead lease approve-stepup` + `--approval-dir`)
//!   with durable SQLite single-use `jti` replay rejection
//! - `BodyEncoding::Multipart` upload (Cloudflare Worker ES-module script deploy)
//! - Vault-backed `--oauth2-refresh` token lifecycle (RFC 8707 resource indicator, rotated refresh
//!   token re-encrypted back to SQLite vault, dynamic access-token redaction, unpinned token_url denial)
//! - Cross-platform `systemd` and `launchd` service scaffolds

use base64::{engine::general_purpose::STANDARD, Engine};
use bulkhead_lease::{
    verify_receipt_chain, ActionDecision, CustodyContract, LeaseSpec, OperationRule, RiskClass,
    SignedLease,
};
use bulkhead_mcp::PersistentReceiptStore;
use chrono::{Duration, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const BIN: &str = env!("CARGO_BIN_EXE_bulkhead");

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn read_ed25519_signing_key(path: &Path) -> SigningKey {
    let raw = fs::read_to_string(path).unwrap();
    let bytes = STANDARD.decode(raw.trim()).unwrap();
    let arr: [u8; 32] = bytes.try_into().unwrap();
    SigningKey::from_bytes(&arr)
}

fn run_bulkhead(
    db: &Path,
    keys_dir: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> std::process::Output {
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("SystemRoot", std::env::var_os("SystemRoot").unwrap_or_default())
        .env("TEMP", std::env::var_os("TEMP").unwrap_or_default())
        .env("TMP", std::env::var_os("TMP").unwrap_or_default())
        .env("USERPROFILE", std::env::var_os("USERPROFILE").unwrap_or_default())
        .args([
            "--db",
            db.to_str().unwrap(),
            "--keys-dir",
            keys_dir.to_str().unwrap(),
        ])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().expect("spawn bulkhead");
    if let Some(bytes) = stdin_bytes {
        child.stdin.as_mut().unwrap().write_all(bytes).unwrap();
        drop(child.stdin.take());
    }
    child.wait_with_output().expect("wait bulkhead")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stepup_approval_preflight_multipart_and_replay_protection_e2e() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("vault.db");
    let keys_dir = tmp.path().join("keys");
    let approval_dir = tmp.path().join("approvals");
    fs::create_dir_all(&approval_dir).unwrap();

    // 1. Init vault + generate daemon key.
    let init = run_bulkhead(&db, &keys_dir, &["init", "--out-dir", keys_dir.to_str().unwrap()], None);
    assert!(init.status.success(), "init failed: {}", String::from_utf8_lossy(&init.stderr));

    let daemon_key_path = tmp.path().join("daemon.ed25519");
    let daemon_pub_path = tmp.path().join("daemon.pub");
    let gen = run_bulkhead(
        &db,
        &keys_dir,
        &[
            "key",
            "generate",
            "--out",
            daemon_key_path.to_str().unwrap(),
            "--pub-out",
            daemon_pub_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(gen.status.success(), "key generate failed: {}", String::from_utf8_lossy(&gen.stderr));

    // 2. Store Cloudflare token pinned to api.cloudflare.com + loopback for offline E2E.
    let set = run_bulkhead(
        &db,
        &keys_dir,
        &[
            "secret",
            "set",
            "CF_DEPLOY_TOKEN",
            "--tenant",
            "acme",
            "--vault",
            "prod",
            "--targets",
            "http:api.cloudflare.com,http:127.0.0.1",
            "--stdin",
        ],
        Some(b"cf_live_secret_multipart_001\n"),
    );
    assert!(set.status.success(), "secret set failed: {}", String::from_utf8_lossy(&set.stderr));

    // 3. Issue a lease authorizing step-up multipart Worker script upload.
    let owner_key_path = keys_dir.join("approver.ed25519");
    let owner_pub_path = keys_dir.join("approver.pub");
    let owner_sk = read_ed25519_signing_key(&owner_key_path);
    let holder_sk = SigningKey::generate(&mut OsRng);
    let now = Utc::now();
    let spec = LeaseSpec {
        lease_id: "lease-v25-multipart".into(),
        principal: "deploy-agent".into(),
        issued_at: now - Duration::seconds(5),
        expires_at: now + Duration::hours(1),
        policy_version: "2.5".into(),
        contract: CustodyContract::Brokered,
        delegable: false,
        max_delegation_depth: 0,
        rules: vec![OperationRule {
            operation: "cloudflare.workers.script.upload".into(),
            resources: vec!["cf-worker:acc123/edge-router".into()],
            max_calls: 3,
            step_up: true,
            risk_class: RiskClass::ExternalVisible,
            max_calls_per_window: None,
            max_spend_cents: None,
        }],
    };
    let lease = SignedLease::issue_root(spec, &owner_sk, &holder_sk.verifying_key()).unwrap();
    let lease_path = tmp.path().join("deploy.lease.json");
    fs::write(&lease_path, serde_json::to_string_pretty(&lease).unwrap()).unwrap();

    let pack_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("packs")
        .join("cloudflare-deploy.pack.toml");

    // 4. Preflight returns step_up_required + digest_sha256 without touching upstream.
    let preflight_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/preflight",
        "params": {
            "name": "cloudflare.workers.script.upload",
            "arguments": {
                "resource": "cf-worker:acc123/edge-router",
                "body": {
                    "metadata": { "main_module": "worker.mjs" },
                    "worker": {
                        "filename": "worker.mjs",
                        "content_type": "application/javascript+module",
                        "content": "export default { fetch() { return new Response('ok'); } };"
                    }
                }
            }
        }
    });
    let call_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": preflight_req["params"].clone()
    });
    let probe_in = format!("{preflight_req}\n{call_req}\n");
    let receipts_1 = tmp.path().join("receipts1.jsonl");
    let probe_out = run_bulkhead(
        &db,
        &keys_dir,
        &[
            "mcp",
            "serve",
            "--pack",
            pack_path.to_str().unwrap(),
            "--lease",
            lease_path.to_str().unwrap(),
            "--owner-pubkey-file",
            owner_pub_path.to_str().unwrap(),
            "--daemon-key",
            daemon_key_path.to_str().unwrap(),
            "--secret",
            "CF_DEPLOY_TOKEN",
            "--tenant",
            "acme",
            "--vault",
            "prod",
            "--loopback-override",
            "http://127.0.0.1:19999",
            "--receipts-file",
            receipts_1.to_str().unwrap(),
        ],
        Some(probe_in.as_bytes()),
    );
    assert!(probe_out.status.success(), "preflight serve failed: {}", String::from_utf8_lossy(&probe_out.stderr));
    let lines: Vec<Value> = String::from_utf8(probe_out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines[0]["result"]["allowed"], false);
    assert_eq!(lines[0]["result"]["step_up_required"], true);
    assert_eq!(lines[0]["result"]["denial_code"], "step_up_required");
    let digest = lines[0]["result"]["digest_sha256"].as_str().unwrap().to_owned();
    assert_eq!(digest.len(), 64);
    // Headless call without --approval-dir failed closed with -32001 and identical digest.
    assert_eq!(lines[1]["error"]["code"], -32001);
    assert_eq!(lines[1]["error"]["data"]["digest_sha256"], digest);

    // 5. Owner signs single-use step-up approval into approval_dir.
    let approve = run_bulkhead(
        &db,
        &keys_dir,
        &[
            "lease",
            "approve-stepup",
            "--digest",
            &digest,
            "--owner-key",
            owner_key_path.to_str().unwrap(),
            "--approval-dir",
            approval_dir.to_str().unwrap(),
            "--ttl-secs",
            "300",
        ],
        None,
    );
    assert!(approve.status.success(), "approve-stepup failed: {}", String::from_utf8_lossy(&approve.stderr));
    let approval_file = approval_dir.join(format!("{digest}.approval.json"));
    let saved_approval_bytes = fs::read(&approval_file).unwrap();

    // 6. Start mock loopback server verifying multipart/form-data wire format + Bearer auth.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured_body = Arc::new(Mutex::new(String::new()));
    let captured_ct = Arc::new(Mutex::new(String::new()));
    let body_clone = captured_body.clone();
    let ct_clone = captured_ct.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut req_head = String::new();
        while !req_head.ends_with("\r\n\r\n") {
            reader.read_line(&mut req_head).await.unwrap();
        }
        let low = req_head.to_ascii_lowercase();
        assert!(low.starts_with("put /client/v4/accounts/acc123/workers/scripts/edge-router "));
        assert!(low.contains("authorization: bearer cf_live_secret_multipart_001"));
        let ct = req_head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("content-type:"))
            .unwrap()
            .to_owned();
        *ct_clone.lock().unwrap() = ct;
        let len: usize = low
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await.unwrap();
        *body_clone.lock().unwrap() = String::from_utf8(buf).unwrap();
        let resp = json!({
            "success": true,
            "result": {
                "id": "edge-router",
                "etag": "etag_v25",
                "modified_on": "2027-01-01T12:00:00Z",
                "unprojected_internal": "drop_me"
            }
        })
        .to_string();
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp.len(),
            resp
        );
        reader.get_mut().write_all(http.as_bytes()).await.unwrap();
    });

    // 7. Execute step-up call with --approval-dir -> succeeds, consumes file, emits StepUpApproved receipt!
    let receipts_2 = tmp.path().join("receipts2.jsonl");
    let cp_2 = tmp.path().join("cp2.json");
    let exec_out = run_bulkhead(
        &db,
        &keys_dir,
        &[
            "mcp",
            "serve",
            "--pack",
            pack_path.to_str().unwrap(),
            "--lease",
            lease_path.to_str().unwrap(),
            "--owner-pubkey-file",
            owner_pub_path.to_str().unwrap(),
            "--daemon-key",
            daemon_key_path.to_str().unwrap(),
            "--secret",
            "CF_DEPLOY_TOKEN",
            "--tenant",
            "acme",
            "--vault",
            "prod",
            "--approval-dir",
            approval_dir.to_str().unwrap(),
            "--loopback-override",
            &format!("http://{addr}"),
            "--receipts-file",
            receipts_2.to_str().unwrap(),
            "--checkpoint-file",
            cp_2.to_str().unwrap(),
        ],
        Some(format!("{call_req}\n").as_bytes()),
    );
    assert!(exec_out.status.success(), "approved call failed: {}", String::from_utf8_lossy(&exec_out.stderr));
    tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .expect("mock server timed out")
        .unwrap();
    let exec_reply: Value = serde_json::from_str(
        String::from_utf8(exec_out.stdout).unwrap().trim(),
    )
    .unwrap();
    assert_eq!(exec_reply["result"]["isError"], false);
    let text = exec_reply["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("etag_v25"));
    assert!(!text.contains("unprojected_internal"));

    // Verify multipart/form-data wire framing.
    let ct = captured_ct.lock().unwrap().clone();
    assert!(ct.contains("multipart/form-data; boundary=----bulkhead-"), "unexpected CT: {ct}");
    let body = captured_body.lock().unwrap().clone();
    assert!(body.contains("name=\"metadata\""));
    assert!(body.contains("Content-Type: application/json"));
    assert!(body.contains("\"main_module\":\"worker.mjs\""));
    assert!(body.contains("name=\"worker\"; filename=\"worker.mjs\""));
    assert!(body.contains("Content-Type: application/javascript+module"));
    assert!(body.contains("export default { fetch()"));

    // Approval file was deleted after consumption.
    assert!(!approval_file.exists());

    // Receipt chain verifies independently with StepUpApproved decision.
    let daemon_pub_b64 = fs::read_to_string(&daemon_pub_path).unwrap();
    let daemon_vk = VerifyingKey::try_from(
        STANDARD.decode(daemon_pub_b64.trim()).unwrap().as_slice(),
    )
    .unwrap();
    let receipts = PersistentReceiptStore::load_from_file(&receipts_2).unwrap();
    let cp = PersistentReceiptStore::load_checkpoint(&cp_2).unwrap();
    verify_receipt_chain(&receipts, &daemon_vk, Some(&cp)).unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].decision, ActionDecision::StepUpApproved);

    // 8. Re-dropping the exact same signed approval file MUST be rejected by durable SQLite JTI replay guard!
    fs::write(&approval_file, &saved_approval_bytes).unwrap();
    let replay_out = run_bulkhead(
        &db,
        &keys_dir,
        &[
            "mcp",
            "serve",
            "--pack",
            pack_path.to_str().unwrap(),
            "--lease",
            lease_path.to_str().unwrap(),
            "--owner-pubkey-file",
            owner_pub_path.to_str().unwrap(),
            "--daemon-key",
            daemon_key_path.to_str().unwrap(),
            "--secret",
            "CF_DEPLOY_TOKEN",
            "--tenant",
            "acme",
            "--vault",
            "prod",
            "--approval-dir",
            approval_dir.to_str().unwrap(),
            "--loopback-override",
            "http://127.0.0.1:19999",
        ],
        Some(format!("{call_req}\n").as_bytes()),
    );
    assert!(replay_out.status.success());
    let replay_reply: Value = serde_json::from_str(
        String::from_utf8(replay_out.stdout).unwrap().trim(),
    )
    .unwrap();
    assert_eq!(replay_reply["error"]["code"], -32001);

    // 9. Verify `tools/preflight` reflects durable SQLite quota exhaustion across process respawns!
    let capped_spec = LeaseSpec {
        lease_id: "lease-v25-preflight-quota".into(),
        principal: "deploy-agent".into(),
        issued_at: now - Duration::seconds(5),
        expires_at: now + Duration::hours(1),
        policy_version: "2.5".into(),
        contract: CustodyContract::Brokered,
        delegable: false,
        max_delegation_depth: 0,
        rules: vec![OperationRule {
            operation: "cloudflare.workers.scripts.list".into(),
            resources: vec!["cf-account:acc123".into()],
            max_calls: 1,
            step_up: false,
            risk_class: RiskClass::ReadOnly,
            max_calls_per_window: Some(bulkhead_lease::CallWindowQuota {
                limit: 1,
                window_secs: 3600,
            }),
            max_spend_cents: None,
        }],
    };
    let capped_lease =
        SignedLease::issue_root(capped_spec, &owner_sk, &holder_sk.verifying_key()).unwrap();
    let capped_lease_path = tmp.path().join("capped.lease.json");
    fs::write(
        &capped_lease_path,
        serde_json::to_string_pretty(&capped_lease).unwrap(),
    )
    .unwrap();

    let list_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let list_addr = list_listener.local_addr().unwrap();
    let list_srv = tokio::spawn(async move {
        let (stream, _) = list_listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            reader.read_line(&mut head).await.unwrap();
        }
        let body = json!({"success": true, "result": []}).to_string();
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        reader.get_mut().write_all(http.as_bytes()).await.unwrap();
    });

    let list_call = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "cloudflare.workers.scripts.list",
            "arguments": {"resource": "cf-account:acc123"}
        }
    });
    let list_preflight = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/preflight",
        "params": {
            "name": "cloudflare.workers.scripts.list",
            "arguments": {"resource": "cf-account:acc123"}
        }
    });
    // Process 1 consumes the 1/1 durable quota.
    let p1 = run_bulkhead(
        &db,
        &keys_dir,
        &[
            "mcp",
            "serve",
            "--pack",
            pack_path.to_str().unwrap(),
            "--lease",
            capped_lease_path.to_str().unwrap(),
            "--owner-pubkey-file",
            owner_pub_path.to_str().unwrap(),
            "--daemon-key",
            daemon_key_path.to_str().unwrap(),
            "--secret",
            "CF_DEPLOY_TOKEN",
            "--tenant",
            "acme",
            "--vault",
            "prod",
            "--loopback-override",
            &format!("http://{list_addr}"),
        ],
        Some(format!("{list_call}\n").as_bytes()),
    );
    assert!(p1.status.success());
    tokio::time::timeout(std::time::Duration::from_secs(5), list_srv)
        .await
        .unwrap()
        .unwrap();

    // Process 2 (fresh in-memory evaluator!) runs tools/preflight -> must detect durable quota_exceeded!
    let p2 = run_bulkhead(
        &db,
        &keys_dir,
        &[
            "mcp",
            "serve",
            "--pack",
            pack_path.to_str().unwrap(),
            "--lease",
            capped_lease_path.to_str().unwrap(),
            "--owner-pubkey-file",
            owner_pub_path.to_str().unwrap(),
            "--daemon-key",
            daemon_key_path.to_str().unwrap(),
            "--secret",
            "CF_DEPLOY_TOKEN",
            "--tenant",
            "acme",
            "--vault",
            "prod",
            "--loopback-override",
            "http://127.0.0.1:19999",
        ],
        Some(format!("{list_preflight}\n").as_bytes()),
    );
    assert!(p2.status.success());
    let p2_reply: Value =
        serde_json::from_str(String::from_utf8(p2.stdout).unwrap().trim()).unwrap();
    assert_eq!(p2_reply["result"]["allowed"], false);
    assert_eq!(p2_reply["result"]["denial_code"], "quota_exceeded");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oauth2_refresh_rotates_vault_secret_and_redacts_minted_access_token_e2e() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("vault.db");
    let keys_dir = tmp.path().join("keys");

    assert!(run_bulkhead(&db, &keys_dir, &["init", "--out-dir", keys_dir.to_str().unwrap()], None)
        .status
        .success());
    let daemon_key_path = tmp.path().join("daemon.ed25519");
    assert!(run_bulkhead(
        &db,
        &keys_dir,
        &["key", "generate", "--out", daemon_key_path.to_str().unwrap()],
        None,
    )
    .status
    .success());

    // Start mock OAuth2 token server + API server on one loopback listener.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let token_hits = Arc::new(AtomicUsize::new(0));
    let api_hits = Arc::new(AtomicUsize::new(0));
    let token_hits_bg = token_hits.clone();
    let api_hits_bg = api_hits.clone();

    let server = tokio::spawn(async move {
        // Expect 1 refresh request + 2 API requests (second API call reuses cached access_token!).
        for _ in 0..3 {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                reader.read_line(&mut head).await.unwrap();
            }
            let first = head.lines().next().unwrap_or("");
            if first.starts_with("POST /oauth/token ") {
                token_hits_bg.fetch_add(1, Ordering::SeqCst);
                let low = head.to_ascii_lowercase();
                let len: usize = low
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                let mut buf = vec![0u8; len];
                reader.read_exact(&mut buf).await.unwrap();
                let form = String::from_utf8(buf).unwrap();
                assert!(form.contains("grant_type=refresh_token"));
                assert!(form.contains("refresh_token=rt_initial_v1"));
                assert!(form.contains("client_id=cid_demo"));
                assert!(form.contains("client_secret=csec_demo"));
                assert!(form.contains("resource=https%3A%2F%2Fapi.github.com"));
                let resp = json!({
                    "access_token": "at_fresh_minted_secret_999",
                    "expires_in": 3600,
                    "refresh_token": "rt_rotated_v2"
                })
                .to_string();
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp.len(),
                    resp
                );
                reader.get_mut().write_all(http.as_bytes()).await.unwrap();
            } else {
                api_hits_bg.fetch_add(1, Ordering::SeqCst);
                let low = head.to_ascii_lowercase();
                assert!(low.contains("authorization: bearer at_fresh_minted_secret_999"));
                // Deliberately echo the freshly minted access_token in a projected field
                // to prove dynamic redaction strips it before returning to the agent!
                let resp = json!({
                    "number": 7,
                    "title": "leaked at_fresh_minted_secret_999 and rt_rotated_v2",
                    "state": "open",
                    "user": { "login": "alice" }
                })
                .to_string();
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp.len(),
                    resp
                );
                reader.get_mut().write_all(http.as_bytes()).await.unwrap();
            }
        }
    });

    // Store expired OAuth2 record in SQLite vault (version 1).
    let oauth_json = json!({
        "token_url": format!("http://{addr}/oauth/token"),
        "client_id": "cid_demo",
        "client_secret": "csec_demo",
        "refresh_token": "rt_initial_v1",
        "access_token": "at_expired_old",
        "expires_at": (Utc::now() - Duration::minutes(5)).to_rfc3339(),
        "resource": "https://api.github.com"
    })
    .to_string();
    let set = run_bulkhead(
        &db,
        &keys_dir,
        &[
            "secret",
            "set",
            "GH_OAUTH",
            "--tenant",
            "acme",
            "--vault",
            "prod",
            "--targets",
            "http:api.github.com,http:127.0.0.1",
            "--stdin",
        ],
        Some(oauth_json.as_bytes()),
    );
    assert!(set.status.success(), "secret set failed: {}", String::from_utf8_lossy(&set.stderr));

    let owner_sk = read_ed25519_signing_key(&keys_dir.join("approver.ed25519"));
    let holder_sk = SigningKey::generate(&mut OsRng);
    let now = Utc::now();
    let spec = LeaseSpec {
        lease_id: "lease-v25-oauth".into(),
        principal: "review-agent".into(),
        issued_at: now - Duration::seconds(5),
        expires_at: now + Duration::hours(1),
        policy_version: "2.5".into(),
        contract: CustodyContract::Brokered,
        delegable: false,
        max_delegation_depth: 0,
        rules: vec![OperationRule {
            operation: "github.pr.read".into(),
            resources: vec!["acme/app".into()],
            max_calls: 5,
            step_up: false,
            risk_class: RiskClass::ReadOnly,
            max_calls_per_window: None,
            max_spend_cents: None,
        }],
    };
    let lease = SignedLease::issue_root(spec, &owner_sk, &holder_sk.verifying_key()).unwrap();
    let lease_path = tmp.path().join("oauth.lease.json");
    fs::write(&lease_path, serde_json::to_string_pretty(&lease).unwrap()).unwrap();

    // Send 2 calls in one session: call 1 triggers refresh & persists rotated refresh_token;
    // call 2 reuses cached access_token without hitting /oauth/token again.
    let c1 = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "github.pr.read",
            "arguments": {"resource": "acme/app", "owner": "acme", "repo": "app", "pull_number": 7}
        }
    });
    let c2 = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "github.pr.read",
            "arguments": {"resource": "acme/app", "owner": "acme", "repo": "app", "pull_number": 8}
        }
    });
    let out = run_bulkhead(
        &db,
        &keys_dir,
        &[
            "mcp",
            "serve",
            "--pack",
            "github",
            "--lease",
            lease_path.to_str().unwrap(),
            "--owner-pubkey-file",
            keys_dir.join("approver.pub").to_str().unwrap(),
            "--daemon-key",
            daemon_key_path.to_str().unwrap(),
            "--secret",
            "GH_OAUTH",
            "--tenant",
            "acme",
            "--vault",
            "prod",
            "--oauth2-refresh",
            "--loopback-override",
            &format!("http://{addr}"),
        ],
        Some(format!("{c1}\n{c2}\n").as_bytes()),
    );
    assert!(out.status.success(), "oauth2 mcp serve failed: {}", String::from_utf8_lossy(&out.stderr));
    tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .expect("mock oauth2 server timed out")
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!stdout.contains("at_fresh_minted_secret_999"), "fresh access_token leaked in stdout!");
    assert!(!stdout.contains("rt_rotated_v2"), "rotated refresh_token leaked in stdout!");
    assert!(!stdout.contains("rt_initial_v1"), "initial refresh_token leaked in stdout!");
    assert!(!stdout.contains("csec_demo"), "client_secret leaked in stdout!");
    assert_eq!(token_hits.load(Ordering::SeqCst), 1);
    assert_eq!(api_hits.load(Ordering::SeqCst), 2);

    // Verify the rotated refresh_token was re-encrypted & persisted into SQLite vault (version 2)!
    let list_out = run_bulkhead(
        &db,
        &keys_dir,
        &["secret", "list", "--tenant", "acme", "--vault", "prod"],
        None,
    );
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json[0]["version"], 2);

    // Verify unpinned OAuth2 token_url host is rejected fail-closed before any network call.
    let bad_oauth = json!({
        "token_url": "https://evil-oauth.example.com/token",
        "client_id": "cid",
        "refresh_token": "rt_1"
    })
    .to_string();
    assert!(run_bulkhead(
        &db,
        &keys_dir,
        &[
            "secret",
            "set",
            "GH_OAUTH_UNPINNED",
            "--tenant",
            "acme",
            "--vault",
            "prod",
            "--targets",
            "http:api.github.com",
            "--stdin",
        ],
        Some(bad_oauth.as_bytes()),
    )
    .status
    .success());
    let denied = run_bulkhead(
        &db,
        &keys_dir,
        &[
            "mcp",
            "serve",
            "--pack",
            "github",
            "--lease",
            lease_path.to_str().unwrap(),
            "--owner-pubkey-file",
            keys_dir.join("approver.pub").to_str().unwrap(),
            "--daemon-key",
            daemon_key_path.to_str().unwrap(),
            "--secret",
            "GH_OAUTH_UNPINNED",
            "--tenant",
            "acme",
            "--vault",
            "prod",
            "--oauth2-refresh",
        ],
        Some(b""),
    );
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("not pinned"));
    assert_eq!(b64(&[1, 2, 3]).len(), 4);
}

#[test]
fn cli_renders_cross_platform_systemd_and_launchd_scripts_offline() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("unused.db");
    let keys_dir = tmp.path().join("keys");

    let sd = run_bulkhead(&db, &keys_dir, &["service", "systemd-script"], None);
    assert!(sd.status.success());
    let sd_text = String::from_utf8(sd.stdout).unwrap();
    assert!(sd_text.contains("ProtectSystem=strict"));
    assert!(sd_text.contains("UMask=0077"));

    let sd_un = run_bulkhead(&db, &keys_dir, &["service", "systemd-script", "--uninstall"], None);
    assert!(sd_un.status.success());
    assert!(String::from_utf8(sd_un.stdout).unwrap().contains("systemctl disable --now"));

    let ld = run_bulkhead(&db, &keys_dir, &["service", "launchd-script"], None);
    assert!(ld.status.success());
    let ld_text = String::from_utf8(ld.stdout).unwrap();
    assert!(ld_text.contains("<string>com.bulkhead.broker</string>"));
    assert!(ld_text.contains("<integer>63</integer>"));

    let ld_un = run_bulkhead(&db, &keys_dir, &["service", "launchd-script", "--uninstall"], None);
    assert!(ld_un.status.success());
    assert!(String::from_utf8(ld_un.stdout).unwrap().contains("launchctl bootout system"));
}
