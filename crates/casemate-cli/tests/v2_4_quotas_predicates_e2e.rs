//! Frozen end-to-end adversarial verification for Casemate v2.4:
//! - Durable SQLite rolling-window quota persists across `casemate mcp serve` respawns
//! - Cumulative spend ceiling (`max_spend_cents` + `spend_field`) persists across respawns
//! - Unified `body_predicates` (`EmailDomain`, `ScalarString`, `IntRange`, `OneOf`, `required_body_fields`)
//! - CLI `lease attenuate` monotonic narrowing of rolling-window & spend caps

use casemate_lease::{CallWindowQuota, CustodyContract, LeaseSpec, OperationRule, RiskClass};
use chrono::{Duration, Utc};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::thread;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn bin_clean(cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_casemate"));
    for (name, _) in std::env::vars_os() {
        let s = name.to_string_lossy();
        if s.starts_with("CASEMATE_") || s.starts_with("RESEND_") || s.starts_with("ADS_") {
            cmd.env_remove(name);
        }
    }
    cmd.current_dir(cwd)
        .args(["--keys-dir", "keys", "--db", "vault.db"]);
    cmd
}

fn pipe_stdin(mut cmd: Command, input: &str) -> Output {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn run_json(mut cmd: Command) -> Value {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "command failed ({}): stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn call_mcp_once(
    root: &Path,
    pack_path: &Path,
    lease_path: &Path,
    daemon_key: &Path,
    secret_name: &str,
    port: u16,
    rpc_line: &str,
) -> Value {
    let mut child = bin_clean(root)
        .args([
            "mcp",
            "serve",
            "--pack",
            pack_path.to_str().unwrap(),
            "--lease",
            lease_path.to_str().unwrap(),
            "--owner-pubkey-file",
            "keys/approver.pub",
            "--daemon-key",
            daemon_key.to_str().unwrap(),
            "--secret",
            secret_name,
            "--tenant",
            "acme",
            "--vault",
            "prod",
            "--loopback-override",
            &format!("http://127.0.0.1:{port}"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "{rpc_line}").unwrap();
        stdin.flush().unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "mcp serve failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut line = String::new();
    BufReader::new(out.stdout.as_slice())
        .read_line(&mut line)
        .unwrap();
    serde_json::from_str(&line).unwrap()
}

#[test]
fn durable_rolling_quota_and_email_predicates_survive_mcp_respawns() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let _ = run_json({
        let mut c = bin_clean(root);
        c.args(["init", "--out-dir", "keys"]);
        c
    });
    let daemon_key = root.join("keys/daemon.ed25519");
    let _ = run_json({
        let mut c = bin_clean(root);
        c.args(["key", "generate", "--out", daemon_key.to_str().unwrap()]);
        c
    });

    // Store Resend key pinned to api.resend.com + 127.0.0.1 for offline E2E.
    let set_out = pipe_stdin(
        {
            let mut c = bin_clean(root);
            c.args([
                "secret",
                "set",
                "RESEND_API_KEY",
                "--tenant",
                "acme",
                "--vault",
                "prod",
                "--targets",
                "http:api.resend.com,http:127.0.0.1",
                "--stdin",
            ]);
            c
        },
        "re_test_durable_quota_secret_1234",
    );
    assert!(set_out.status.success());

    // Issue lease allowing max 2 calls per 24h rolling window (and 10 lifetime).
    let holder = SigningKey::from_bytes(&[31; 32]);
    let holder_pub = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        holder.verifying_key().as_bytes(),
    );
    let now = Utc::now();
    let spec = LeaseSpec {
        lease_id: "email-window-e2e".into(),
        principal: "outbound-worker".into(),
        issued_at: now - Duration::minutes(1),
        expires_at: now + Duration::hours(1),
        policy_version: "v2.4".into(),
        contract: CustodyContract::Brokered,
        delegable: false,
        max_delegation_depth: 0,
        rules: vec![OperationRule {
            operation: "resend.emails.send".into(),
            resources: vec!["domain:mail.example.com".into()],
            max_calls: 10,
            step_up: false,
            risk_class: RiskClass::ExternalVisible,
            max_calls_per_window: Some(CallWindowQuota {
                limit: 2,
                window_secs: 86_400,
            }),
            max_spend_cents: None,
        }],
    };
    let spec_path = root.join("email.spec.json");
    let lease_path = root.join("email.lease.json");
    fs::write(&spec_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();
    let _ = run_json({
        let mut c = bin_clean(root);
        c.args([
            "lease",
            "issue",
            "--spec",
            spec_path.to_str().unwrap(),
            "--owner-key",
            "keys/approver.ed25519",
            "--holder-pubkey-b64",
            &holder_pub,
            "--out",
            lease_path.to_str().unwrap(),
        ]);
        c
    });

    // Mock upstream expects exactly 2 valid POST /emails calls.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = hits.clone();
    let srv_thread = thread::spawn(move || {
        for i in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).unwrap();
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let body = json!({"id": format!("em_{i}")}).to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
    });

    let pack_path = repo_root().join("packs/resend-outbound.pack.toml");

    // 1. Spoofed `from` domain + array `to` fan-out MUST be rejected BEFORE burning quota!
    let spoofed = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "resend.emails.send",
            "arguments": {
                "resource": "domain:mail.example.com",
                "body": {
                    "from": "ceo@personal.example",
                    "to": "prospect@target.example",
                    "subject": "Hello",
                    "text": "Test"
                }
            }
        }
    });
    let r_spoof = call_mcp_once(root, &pack_path, &lease_path, &daemon_key, "RESEND_API_KEY", port, &spoofed.to_string());
    assert_eq!(r_spoof["error"]["code"], -32000);

    let array_to = json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {
            "name": "resend.emails.send",
            "arguments": {
                "resource": "domain:mail.example.com",
                "body": {
                    "from": "ops@mail.example.com",
                    "to": ["a@target.example", "b@target.example"],
                    "subject": "Hello",
                    "text": "Test"
                }
            }
        }
    });
    let r_arr = call_mcp_once(root, &pack_path, &lease_path, &daemon_key, "RESEND_API_KEY", port, &array_to.to_string());
    assert_eq!(r_arr["error"]["code"], -32000);

    // 2. Spawn 3 SEPARATE `casemate mcp serve` processes: first 2 succeed, 3rd hits durable -32004!
    let valid_call = json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {
            "name": "resend.emails.send",
            "arguments": {
                "resource": "domain:mail.example.com",
                "body": {
                    "from": "ops@mail.example.com",
                    "reply_to": "support@mail.example.com",
                    "to": "prospect@target.example",
                    "subject": "Diagnostic report",
                    "text": "Summary attached."
                }
            }
        }
    });
    let ok1 = call_mcp_once(root, &pack_path, &lease_path, &daemon_key, "RESEND_API_KEY", port, &valid_call.to_string());
    assert_eq!(ok1["result"]["isError"], false);

    let ok2 = call_mcp_once(root, &pack_path, &lease_path, &daemon_key, "RESEND_API_KEY", port, &valid_call.to_string());
    assert_eq!(ok2["result"]["isError"], false);

    let blocked3 = call_mcp_once(root, &pack_path, &lease_path, &daemon_key, "RESEND_API_KEY", port, &valid_call.to_string());
    assert_eq!(
        blocked3["error"]["code"], -32004,
        "3rd respawned process MUST be blocked by durable 2/24h window quota: {blocked3}"
    );

    srv_thread.join().unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[test]
fn cumulative_spend_cap_persists_across_respawns_and_attenuates_via_cli() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let _ = run_json({
        let mut c = bin_clean(root);
        c.args(["init", "--out-dir", "keys"]);
        c
    });
    let daemon_key = root.join("keys/daemon.ed25519");
    let holder_a_key = root.join("keys/holder_a.ed25519");
    let holder_b_key = root.join("keys/holder_b.ed25519");
    let _ = run_json({
        let mut c = bin_clean(root);
        c.args(["key", "generate", "--out", daemon_key.to_str().unwrap()]);
        c
    });
    let holder_a_pub = run_json({
        let mut c = bin_clean(root);
        c.args(["key", "generate", "--out", holder_a_key.to_str().unwrap()]);
        c
    })["pubkey_b64"]
        .as_str()
        .unwrap()
        .to_owned();
    let holder_b_pub = run_json({
        let mut c = bin_clean(root);
        c.args(["key", "generate", "--out", holder_b_key.to_str().unwrap()]);
        c
    })["pubkey_b64"]
        .as_str()
        .unwrap()
        .to_owned();

    let set_out = pipe_stdin(
        {
            let mut c = bin_clean(root);
            c.args([
                "secret",
                "set",
                "ADS_API_TOKEN",
                "--tenant",
                "acme",
                "--vault",
                "prod",
                "--targets",
                "http:ads-api.example.com,http:127.0.0.1",
                "--stdin",
            ]);
            c
        },
        "ads_test_secret_token_9876",
    );
    assert!(set_out.status.success());

    // Root lease allows 5000 cents ($50); attenuate via CLI down to 3000 cents ($30).
    let now = Utc::now();
    let spec = LeaseSpec {
        lease_id: "ads-spend-e2e".into(),
        principal: "marketing-agent".into(),
        issued_at: now - Duration::minutes(1),
        expires_at: now + Duration::hours(1),
        policy_version: "v2.4".into(),
        contract: CustodyContract::Brokered,
        delegable: true,
        max_delegation_depth: 1,
        rules: vec![OperationRule {
            operation: "ads.campaigns.create".into(),
            resources: vec!["ad-account:acc_01".into()],
            max_calls: 10,
            step_up: false,
            risk_class: RiskClass::ExternalVisible,
            max_calls_per_window: Some(CallWindowQuota {
                limit: 10,
                window_secs: 86_400,
            }),
            max_spend_cents: Some(5_000),
        }],
    };
    let spec_path = root.join("ads.spec.json");
    let root_lease = root.join("ads.root.lease.json");
    let child_lease = root.join("ads.child.lease.json");
    fs::write(&spec_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();
    let _ = run_json({
        let mut c = bin_clean(root);
        c.args([
            "lease",
            "issue",
            "--spec",
            spec_path.to_str().unwrap(),
            "--owner-key",
            "keys/approver.ed25519",
            "--holder-pubkey-b64",
            &holder_a_pub,
            "--out",
            root_lease.to_str().unwrap(),
        ]);
        c
    });
    let _ = run_json({
        let mut c = bin_clean(root);
        c.args([
            "lease",
            "attenuate",
            "--lease",
            root_lease.to_str().unwrap(),
            "--holder-key",
            holder_a_key.to_str().unwrap(),
            "--next-holder-pubkey-b64",
            &holder_b_pub,
            "--actor-id",
            "campaign-runner",
            "--max-calls-per-window-limit",
            "5",
            "--max-calls-per-window-secs",
            "86400",
            "--max-spend-cents-cap",
            "3000",
            "--out",
            child_lease.to_str().unwrap(),
        ]);
        c
    });

    // Upstream expects only 1 campaign creation ($20); 2nd ($20 -> $40 > $30 cap) must be blocked!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = hits.clone();
    let srv_thread = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf).unwrap();
        hits_srv.fetch_add(1, Ordering::SeqCst);
        let body = json!({
            "id": "cmp_01",
            "name": "Test Campaign",
            "status": "PAUSED",
            "lifetime_budget_cents": 2000,
            "currency": "USD"
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).unwrap();
        stream.flush().unwrap();
    });

    let pack_path = repo_root().join("packs/ads-campaign-capped.pack.toml");
    let create_req = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "ads.campaigns.create",
            "arguments": {
                "resource": "ad-account:acc_01",
                "body": {
                    "name": "Test Campaign",
                    "status": "PAUSED",
                    "lifetime_budget_cents": 2000,
                    "end_time": "2027-01-08T00:00:00Z"
                }
            }
        }
    });

    // Process 1: spends 2000c / 3000c -> OK.
    let ok1 = call_mcp_once(root, &pack_path, &child_lease, &daemon_key, "ADS_API_TOKEN", port, &create_req.to_string());
    assert_eq!(ok1["result"]["isError"], false);

    // Process 2 (fresh respawn): another 2000c would total 4000c > 3000c -> BLOCKED (-32004)!
    let blocked2 = call_mcp_once(root, &pack_path, &child_lease, &daemon_key, "ADS_API_TOKEN", port, &create_req.to_string());
    assert_eq!(
        blocked2["error"]["code"], -32004,
        "cumulative spend cap MUST block across process respawns: {blocked2}"
    );

    srv_thread.join().unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}
