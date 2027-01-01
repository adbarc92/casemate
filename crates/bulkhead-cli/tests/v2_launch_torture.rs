//! Launch-day adversarial torture, 100-thread concurrency stress, perf oracle,
//! and live loopback HTTP E2E test suite for the compiled `bulkhead` v2 binary.

use base64::{engine::general_purpose::STANDARD, Engine};
use bulkhead_core::SecretString;
use bulkhead_guard::Redactor;
use bulkhead_lease::{
    verify_receipt_chain, ActionDecision, ConcurrentLeaseEvaluator, CustodyContract, LeaseSpec,
    OperationRule, ReceiptEntry, ReceiptJournal, RiskClass, SignedLease,
};
use bulkhead_packs::project_response_json;
use chrono::{Duration, Utc};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Barrier,
};
use std::thread;
use std::time::Instant;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_bulkhead"))
}

#[test]
fn concurrency_100_threads_exact_lease_budget_enforcement() {
    let owner = SigningKey::from_bytes(&[41; 32]);
    let holder = SigningKey::from_bytes(&[42; 32]);
    let now = Utc::now();
    let spec = LeaseSpec {
        lease_id: "stress-lease-100".into(),
        principal: "swarm-agent".into(),
        issued_at: now - Duration::seconds(5),
        expires_at: now + Duration::minutes(10),
        policy_version: "v2".into(),
        contract: CustodyContract::Brokered,
        delegable: false,
        max_delegation_depth: 0,
        rules: vec![OperationRule {
            operation: "github.pr.read".into(),
            resources: vec!["openbarclay/bulkhead".into()],
            max_calls: 7,
            step_up: false,
            risk_class: RiskClass::ReadOnly,
            max_calls_per_window: None,
            max_spend_cents: None,
        }],
    };
    let signed = SignedLease::issue_root(spec, &owner, &holder.verifying_key()).unwrap();
    let effective = signed.verify(&owner.verifying_key(), now).unwrap();
    let evaluator = ConcurrentLeaseEvaluator::new(effective);

    let threads = 100usize;
    let barrier = Arc::new(Barrier::new(threads));
    let allowed = Arc::new(AtomicUsize::new(0));
    let denied = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let eval = evaluator.clone();
        let b = barrier.clone();
        let a = allowed.clone();
        let d = denied.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            match eval.authorize("github.pr.read", "openbarclay/bulkhead", now) {
                Ok(_) => a.fetch_add(1, Ordering::SeqCst),
                Err(_) => d.fetch_add(1, Ordering::SeqCst),
            };
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(allowed.load(Ordering::SeqCst), 7, "MUST allow exactly 7 calls under 100-thread race");
    assert_eq!(denied.load(Ordering::SeqCst), 93, "MUST deny exactly 93 calls");
    assert_eq!(evaluator.remaining_budget("github.pr.read"), Some(0));
}

fn generate_private_key(path: &std::path::Path) -> String {
    let out = bin()
        .args(["key", "generate", "--out", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "key generate failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    parsed["pubkey_b64"].as_str().unwrap().to_owned()
}

#[test]
fn live_e2e_mcp_serve_issue_attenuate_http_projection_dos_and_receipt_verify() {
    let dir = tempfile::tempdir().unwrap();
    let agent_b = SigningKey::from_bytes(&[53; 32]);

    let owner_key_path = dir.path().join("owner.key");
    let agent_a_key_path = dir.path().join("agent_a.key");
    let daemon_key_path = dir.path().join("daemon.key");
    let owner_pub_b64 = generate_private_key(&owner_key_path);
    let agent_a_pub_b64 = generate_private_key(&agent_a_key_path);
    let daemon_pub_b64 = generate_private_key(&daemon_key_path);

    let now = Utc::now();
    let spec = LeaseSpec {
        lease_id: "e2e-live-pr-review".into(),
        principal: "cursor".into(),
        issued_at: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(30),
        policy_version: "v2".into(),
        contract: CustodyContract::Brokered,
        delegable: true,
        max_delegation_depth: 2,
        rules: vec![
            OperationRule {
                operation: "github.pr.read".into(),
                resources: vec!["openbarclay/bulkhead".into()],
                max_calls: 10,
                step_up: false,
                risk_class: RiskClass::ReadOnly,
                max_calls_per_window: None,
                max_spend_cents: None,
            },
            OperationRule {
                operation: "github.pr.review.submit".into(),
                resources: vec!["openbarclay/bulkhead".into()],
                max_calls: 2,
                step_up: true,
                risk_class: RiskClass::ExternalVisible,
                max_calls_per_window: None,
                max_spend_cents: None,
            },
        ],
    };
    let spec_path = dir.path().join("spec.json");
    let root_lease_path = dir.path().join("root.lease.json");
    let child_lease_path = dir.path().join("child.lease.json");
    fs::write(&spec_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

    // 1. Issue root lease via CLI
    let issue_out = bin()
        .args([
            "lease",
            "issue",
            "--spec",
            spec_path.to_str().unwrap(),
            "--owner-key",
            owner_key_path.to_str().unwrap(),
            "--holder-pubkey-b64",
            &agent_a_pub_b64,
            "--out",
            root_lease_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(issue_out.status.success(), "issue failed: {}", String::from_utf8_lossy(&issue_out.stderr));

    // 2. Offline-attenuate for subagent via CLI
    let att_out = bin()
        .args([
            "lease",
            "attenuate",
            "--lease",
            root_lease_path.to_str().unwrap(),
            "--holder-key",
            agent_a_key_path.to_str().unwrap(),
            "--next-holder-pubkey-b64",
            &STANDARD.encode(agent_b.verifying_key().as_bytes()),
            "--actor-id",
            "reviewer-subagent",
            "--op",
            "github.pr.read",
            "--resource",
            "openbarclay/bulkhead",
            "--max-calls-cap",
            "5",
            "--out",
            child_lease_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(att_out.status.success(), "attenuate failed: {}", String::from_utf8_lossy(&att_out.stderr));

    // 3. Spin up real loopback HTTP mock upstream verifying Bearer header & serving responses
    let secret_val = "ghp_LIVE_E2E_WIRE_SECRET_44556677";
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let saw_auth = Arc::new(AtomicUsize::new(0));
    let saw_auth_srv = saw_auth.clone();
    let secret_srv = secret_val.to_owned();

    let server_thread = thread::spawn(move || {
        // Expect 2 HTTP calls: (1) normal PR read with secret echo + extra fields, (2) PR read returning capability URL
        for idx in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 4096];
            let n = stream.read(&mut req_buf).unwrap();
            let req = String::from_utf8_lossy(&req_buf[..n]);
            if req.contains(&format!("authorization: Bearer {secret_srv}"))
                || req.contains(&format!("Authorization: Bearer {secret_srv}"))
            {
                saw_auth_srv.fetch_add(1, Ordering::SeqCst);
            }
            let body = if idx == 0 {
                json!({
                    "number": 42,
                    "title": format!("Fix bug (echoed {secret_srv})"),
                    "state": "open",
                    "user": { "login": "alex", "email": "private@example.com" },
                    "head": { "sha": "abc123" },
                    "base": { "ref": "main" },
                    "secret_internal_field": "MUST_BE_STRIPPED"
                })
                .to_string()
            } else {
                json!({
                    "number": 43,
                    "title": "https://s3.amazonaws.com/logs?X-Amz-Signature=deadbeef",
                    "state": "open",
                    "user": { "login": "alex" },
                    "head": { "sha": "def456" },
                    "base": { "ref": "main" }
                })
                .to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
    });

    // 4. Spawn actual `bulkhead.exe mcp serve` over stdio
    let receipts_path = dir.path().join("receipts.jsonl");
    let checkpoint_path = dir.path().join("checkpoint.json");
    let mut child = bin()
        .args([
            "mcp",
            "serve",
            "--pack",
            "github",
            "--lease",
            child_lease_path.to_str().unwrap(),
            "--owner-pubkey-b64",
            &owner_pub_b64,
            "--daemon-key",
            daemon_key_path.to_str().unwrap(),
            "--secret-env",
            "BULKHEAD_E2E_GH_TOKEN",
            "--receipts-file",
            receipts_path.to_str().unwrap(),
            "--checkpoint-file",
            checkpoint_path.to_str().unwrap(),
            "--loopback-override",
            &format!("http://127.0.0.1:{port}"),
        ])
        .env("BULKHEAD_E2E_GH_TOKEN", secret_val)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        // (a) initialize
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#).unwrap();
        // (b) tools/list
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#).unwrap();
        // (c) valid github.pr.read -> must inject auth, strip unknown fields, scrub echoed secret, emit receipt
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"github.pr.read","arguments":{{"resource":"openbarclay/bulkhead","owner":"openbarclay","repo":"bulkhead","pull_number":42}}}}}}"#
        )
        .unwrap();
        // (d) path-traversal injection attempt -> must be denied before hitting upstream
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"github.pr.read","arguments":{{"resource":"openbarclay/bulkhead","owner":"../evil","repo":"bulkhead","pull_number":42}}}}}}"#
        )
        .unwrap();
        // (e) capability URL returned by upstream -> must be blocked (-32002)
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"github.pr.read","arguments":{{"resource":"openbarclay/bulkhead","owner":"openbarclay","repo":"bulkhead","pull_number":43}}}}}}"#
        )
        .unwrap();
        // (f) oversized >1 MiB DoS line -> must return -32600 without crashing
        let giant = format!("{{\"jsonrpc\":\"2.0\",\"id\":6,\"pad\":\"{}\"}}", "A".repeat(1_100_000));
        writeln!(stdin, "{giant}").unwrap();
        stdin.flush().unwrap();
    }

    let output = child.wait_with_output().unwrap();
    server_thread.join().unwrap();
    assert!(output.status.success(), "mcp serve failed: {}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(saw_auth.load(Ordering::SeqCst), 2, "upstream must receive injected Bearer secret");

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout_str.contains(secret_val), "RAW SECRET LEAKED TO MCP STDOUT!");
    assert!(!stdout_str.contains("MUST_BE_STRIPPED"), "unprojected field leaked!");
    assert!(!stdout_str.contains("X-Amz-Signature"), "capability URL leaked!");

    let lines: Vec<Value> = BufReader::new(stdout_str.as_bytes())
        .lines()
        .map(|l| serde_json::from_str(&l.unwrap()).unwrap())
        .collect();
    assert_eq!(lines.len(), 6);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "bulkhead");
    // tools/list only contains github.pr.read (attenuated away review.submit and logs.download)
    assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 1);
    assert_eq!(lines[1]["result"]["tools"][0]["name"], "github.pr.read");
    // id=3 succeeded with receipt_id and redacted title
    assert_eq!(lines[2]["result"]["isError"], false);
    assert!(lines[2]["result"]["receipt_id"].as_str().is_some());
    assert!(lines[2]["result"]["content"][0]["text"].as_str().unwrap().contains("[REDACTED]"));
    // id=4 path traversal denied
    assert!(lines[3]["error"].is_object());
    // id=5 capability URL blocked
    assert_eq!(lines[4]["error"]["code"], -32002);
    // id=6 oversized frame rejected cleanly
    assert_eq!(lines[5]["error"]["code"], -32600);

    // 5. Verify persisted JSONL receipts + checkpoint via CLI `receipt verify`
    let verify_out = bin()
        .args([
            "receipt",
            "verify",
            "--receipts",
            receipts_path.to_str().unwrap(),
            "--daemon-pubkey-b64",
            &daemon_pub_b64,
            "--checkpoint",
            checkpoint_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(verify_out.status.success(), "receipt verify failed: {}", String::from_utf8_lossy(&verify_out.stderr));
    let v_json: Value = serde_json::from_slice(&verify_out.stdout).unwrap();
    assert_eq!(v_json["valid"], true);
    assert_eq!(v_json["receipts_verified"], 3);
    assert_eq!(v_json["checkpoint_checked"], true);
}

#[test]
fn v2_cli_adopt_apply_and_service_commands() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join(".cursor")).unwrap();
    fs::write(
        dir.path().join(".cursor").join("mcp.json"),
        r#"{"mcpServers":{"gh":{"env":{"GITHUB_TOKEN":"ghp_SECRET_123"}}}}"#,
    )
    .unwrap();

    let out = bin()
        .args(["adopt", "--dir", dir.path().to_str().unwrap(), "--apply"])
        .output()
        .unwrap();
    assert!(out.status.success(), "adopt --apply failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("ghp_SECRET_123"));
    assert!(dir.path().join(".cursor").join("mcp.json.bulkhead.bak").is_file());

    let svc = bin().args(["service", "status"]).output().unwrap();
    assert!(svc.status.success());
    let svc_json: Value = serde_json::from_slice(&svc.stdout).unwrap();
    assert_eq!(svc_json["windows_service_target"]["account"], r"NT SERVICE\bulkhead");

    let script = bin().args(["service", "install-script"]).output().unwrap();
    assert!(script.status.success());
    assert!(String::from_utf8_lossy(&script.stdout).contains(r"NT SERVICE\bulkhead"));
}

#[test]
fn v2_perf_oracle_lease_projection_and_receipt_throughput() {
    // Verify high-throughput hot paths so launch traffic never bottlenecks.
    let owner = SigningKey::from_bytes(&[61; 32]);
    let holder = SigningKey::from_bytes(&[62; 32]);
    let daemon = SigningKey::from_bytes(&[63; 32]);
    let now = Utc::now();
    let spec = LeaseSpec {
        lease_id: "perf-lease".into(),
        principal: "agent".into(),
        issued_at: now - Duration::seconds(5),
        expires_at: now + Duration::hours(1),
        policy_version: "v2".into(),
        contract: CustodyContract::Brokered,
        delegable: false,
        max_delegation_depth: 0,
        rules: vec![OperationRule {
            operation: "github.pr.read".into(),
            resources: vec!["openbarclay/bulkhead".into()],
            max_calls: 10_000,
            step_up: false,
            risk_class: RiskClass::ReadOnly,
            max_calls_per_window: None,
            max_spend_cents: None,
        }],
    };
    let signed = SignedLease::issue_root(spec, &owner, &holder.verifying_key()).unwrap();

    let budget_ms: u128 = if cfg!(debug_assertions) { 15_000 } else { 500 };

    // 1. Lease verify throughput (500 verifications)
    let t0 = Instant::now();
    for _ in 0..500 {
        signed.verify(&owner.verifying_key(), now).unwrap();
    }
    let lease_elapsed = t0.elapsed();
    let lease_ops = 500.0 / lease_elapsed.as_secs_f64();
    println!("[perf] lease_verify: 500 ops in {:.2}ms ({:.0} ops/sec)", lease_elapsed.as_secs_f64() * 1000.0, lease_ops);
    assert!(lease_elapsed.as_millis() < budget_ms, "500 lease verifications took too long: {}ms", lease_elapsed.as_millis());

    // 2. Positive projection + capability-URL screening + multi-encoding redaction (1,000 iterations)
    let secret = SecretString::new("ghp_PERF_SECRET_999988887777".into());
    let redactor = Redactor::from_secrets(&[&secret]);
    let raw = json!({
        "number": 100,
        "title": "Perf test ghp_PERF_SECRET_999988887777",
        "user": { "login": "alex", "extra": "drop" },
        "noise_1": "drop",
        "noise_2": "drop"
    });
    let paths: Vec<String> = ["number", "title", "user.login"].iter().map(|s| (*s).into()).collect();
    let t1 = Instant::now();
    for _ in 0..1_000 {
        let proj = project_response_json(&raw, &paths, true, Some(&redactor)).unwrap();
        assert_eq!(proj.redacted_count, 1);
    }
    let proj_elapsed = t1.elapsed();
    let proj_ops = 1_000.0 / proj_elapsed.as_secs_f64();
    println!("[perf] project_and_redact: 1000 ops in {:.2}ms ({:.0} ops/sec)", proj_elapsed.as_secs_f64() * 1000.0, proj_ops);
    assert!(proj_elapsed.as_millis() < budget_ms, "1000 projections took too long: {}ms", proj_elapsed.as_millis());

    // 3. Receipt append + Ed25519 sign + full chain verify (200 receipts)
    let mut journal = ReceiptJournal::new(daemon.clone());
    let t2 = Instant::now();
    for _ in 0..200 {
        journal.append(ReceiptEntry {
            lease_id: "perf-lease".into(),
            delegation_depth: 0,
            operation: "github.pr.read".into(),
            resource: "openbarclay/bulkhead".into(),
            contract: CustodyContract::Brokered,
            decision: ActionDecision::Allowed,
            outcome: "ok".into(),
            policy_version: "v2".into(),
            request_digest: "a".repeat(64),
            response_digest: "b".repeat(64),
            flow_labels: vec![],
        });
    }
    let cp = journal.checkpoint();
    verify_receipt_chain(journal.receipts(), &daemon.verifying_key(), Some(&cp)).unwrap();
    let receipt_elapsed = t2.elapsed();
    let receipt_ops = 200.0 / receipt_elapsed.as_secs_f64();
    println!("[perf] receipt_sign_and_verify: 200 ops in {:.2}ms ({:.0} ops/sec)", receipt_elapsed.as_secs_f64() * 1000.0, receipt_ops);
    assert!(receipt_elapsed.as_millis() < budget_ms, "200 signed receipts + verify took too long: {}ms", receipt_elapsed.as_millis());
}
