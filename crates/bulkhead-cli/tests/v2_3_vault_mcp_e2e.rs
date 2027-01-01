//! Frozen adversarial & E2E verification for Bulkhead v2.3:
//! - Vault-backed `bulkhead mcp serve` with ZERO raw secrets in caller environment
//! - Owner-bound `allowed_targets` <-> `pack.origin` pin enforcement (fail closed)
//! - Live mid-session signed kill-switch halt (`-32003`) + signed Denied receipt
//! - `bulkhead key generate`, `bulkhead key pubkey`, and private-ACL enforcement in v2 commands
//! - `bulkhead doctor` healthy + degraded diagnostics

use bulkhead_lease::{CustodyContract, LeaseSpec, OperationRule, RiskClass};
use chrono::{Duration, Utc};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::thread;

fn bin_clean(cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bulkhead"));
    for (name, _) in std::env::vars_os() {
        let s = name.to_string_lossy();
        if s.starts_with("BULKHEAD_") || s.starts_with("GITHUB_") || s.starts_with("STRIPE_") {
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

#[test]
fn vault_backed_mcp_serve_zero_env_secret_live_killswitch_and_doctor() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // 1. Initialize vault keys + generate daemon signing key with private ACLs.
    let init_json = run_json({
        let mut c = bin_clean(root);
        c.args(["init", "--out-dir", "keys"]);
        c
    });
    assert!(init_json["approver_key_id"].as_str().is_some());

    let daemon_key = root.join("keys/daemon.ed25519");
    let daemon_pub = root.join("keys/daemon.pub");
    let gen_json = run_json({
        let mut c = bin_clean(root);
        c.args([
            "key",
            "generate",
            "--out",
            daemon_key.to_str().unwrap(),
            "--pub-out",
            daemon_pub.to_str().unwrap(),
        ]);
        c
    });
    let daemon_pub_b64 = gen_json["pubkey_b64"].as_str().unwrap().to_owned();
    assert_eq!(fs::read_to_string(&daemon_pub).unwrap().trim(), daemon_pub_b64);

    // Verify `bulkhead key pubkey` matches and never echoes private material.
    let daemon_priv_raw = fs::read_to_string(&daemon_key).unwrap();
    let pub_json = run_json({
        let mut c = bin_clean(root);
        c.args(["key", "pubkey", "--key", daemon_key.to_str().unwrap()]);
        c
    });
    assert_eq!(pub_json["pubkey_b64"], daemon_pub_b64);
    assert!(!pub_json.to_string().contains(daemon_priv_raw.trim()));

    // 2. Seal secret into write-only SQLite vault via stdin, pinned to http:api.github.com + http:127.0.0.1 for offline E2E.
    let vault_secret = "ghp_VAULT_ONLY_ZERO_CALLER_ENV_778899";
    let set_out = pipe_stdin(
        {
            let mut c = bin_clean(root);
            c.args([
                "secret",
                "set",
                "GITHUB_API_TOKEN",
                "--tenant",
                "kiln",
                "--vault",
                "prod",
                "--targets",
                "http:api.github.com,http:127.0.0.1",
                "--stdin",
            ]);
            c
        },
        vault_secret,
    );
    assert!(
        set_out.status.success(),
        "secret set failed: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );
    assert!(!String::from_utf8_lossy(&set_out.stdout).contains(vault_secret));
    assert!(!String::from_utf8_lossy(&set_out.stderr).contains(vault_secret));

    // 3. Issue a root Action Lease signed by keys/approver.ed25519.
    let holder = SigningKey::from_bytes(&[71; 32]);
    let now = Utc::now();
    let spec = LeaseSpec {
        lease_id: "vault-mcp-e2e-lease".into(),
        principal: "kiln-agent".into(),
        issued_at: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(30),
        policy_version: "v2.3".into(),
        contract: CustodyContract::Brokered,
        delegable: false,
        max_delegation_depth: 0,
        rules: vec![OperationRule {
            operation: "github.pr.read".into(),
            resources: vec!["openbarclay/bulkhead".into()],
            max_calls: 10,
            step_up: false,
            risk_class: RiskClass::ReadOnly,
            max_calls_per_window: None,
            max_spend_cents: None,
        }],
    };
    let spec_path = root.join("lease.spec.json");
    let lease_path = root.join("lease.signed.json");
    fs::write(&spec_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

    let holder_pub_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        holder.verifying_key().as_bytes(),
    );
    let _issue_json = run_json({
        let mut c = bin_clean(root);
        c.args([
            "lease",
            "issue",
            "--spec",
            spec_path.to_str().unwrap(),
            "--owner-key",
            "keys/approver.ed25519",
            "--holder-pubkey-b64",
            &holder_pub_b64,
            "--out",
            lease_path.to_str().unwrap(),
        ]);
        c
    });

    // 4. Spin up loopback mock upstream expecting exactly ONE request (second call will be killed).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let upstream_hits_srv = upstream_hits.clone();
    let secret_expected = vault_secret.to_owned();

    let server_thread = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut req_buf = [0u8; 4096];
        let n = stream.read(&mut req_buf).unwrap();
        let req = String::from_utf8_lossy(&req_buf[..n]);
        assert!(
            req.contains(&format!("authorization: Bearer {secret_expected}"))
                || req.contains(&format!("Authorization: Bearer {secret_expected}")),
            "upstream did not receive vault-injected Bearer secret"
        );
        upstream_hits_srv.fetch_add(1, Ordering::SeqCst);
        let body = json!({
            "number": 99,
            "title": format!("Vault custody OK ({secret_expected})"),
            "state": "open",
            "user": { "login": "alex" },
            "head": { "sha": "deadbeef" },
            "base": { "ref": "main" }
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

    // 5. Spawn vault-backed `bulkhead mcp serve` with ZERO secret in caller environment.
    let receipts_path = root.join("receipts.jsonl");
    let checkpoint_path = root.join("checkpoint.json");
    let mut mcp_child = bin_clean(root)
        .args([
            "mcp",
            "serve",
            "--pack",
            "github",
            "--lease",
            lease_path.to_str().unwrap(),
            "--owner-pubkey-file",
            "keys/approver.pub",
            "--daemon-key",
            daemon_key.to_str().unwrap(),
            "--secret",
            "GITHUB_API_TOKEN",
            "--tenant",
            "kiln",
            "--vault",
            "prod",
            "--receipts-file",
            receipts_path.to_str().unwrap(),
            "--checkpoint-file",
            checkpoint_path.to_str().unwrap(),
            "--loopback-override",
            &format!("http://127.0.0.1:{port}"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = mcp_child.stdin.take().unwrap();
    let mut stdout_reader = BufReader::new(mcp_child.stdout.take().unwrap());

    // Call #1 while killswitch is level 0 -> succeeds, injects vault secret, scrubs echo.
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"github.pr.read","arguments":{{"resource":"openbarclay/bulkhead","owner":"openbarclay","repo":"bulkhead","pull_number":99}}}}}}"#
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut line1 = String::new();
    stdout_reader.read_line(&mut line1).unwrap();
    assert!(!line1.contains(vault_secret), "raw vault secret leaked to stdout!");
    let resp1: Value = serde_json::from_str(&line1).unwrap();
    assert_eq!(resp1["result"]["isError"], false);
    assert!(resp1["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("[REDACTED]"));
    assert!(resp1["result"]["receipt"]["signature_b64"].is_string());

    // 6. Activate host kill switch to level 2 MID-SESSION from a separate CLI process!
    let ks_json = run_json({
        let mut c = bin_clean(root);
        c.args([
            "killswitch",
            "set",
            "--level",
            "2",
            "--seq",
            "1",
            "--reason",
            "emergency halt mid-session",
            "--key",
            "keys/killswitch.ed25519",
        ]);
        c
    });
    assert_eq!(ks_json["effective_level"], 2);

    // Call #2 on the SAME already-running MCP daemon -> MUST immediately block with -32003!
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"github.pr.read","arguments":{{"resource":"openbarclay/bulkhead","owner":"openbarclay","repo":"bulkhead","pull_number":100}}}}}}"#
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut line2 = String::new();
    stdout_reader.read_line(&mut line2).unwrap();
    let resp2: Value = serde_json::from_str(&line2).unwrap();
    assert_eq!(resp2["error"]["code"], -32003, "expected kill switch error -32003: {resp2}");

    // Close stdin cleanly and join.
    drop(stdin);
    let status = mcp_child.wait().unwrap();
    assert!(status.success(), "mcp serve did not exit cleanly");
    server_thread.join().unwrap();
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1, "kill-switched call must not hit upstream");

    // 7. Verify persisted receipt chain + checkpoint (2 receipts: Allowed + Denied).
    let verify_json = run_json({
        let mut c = bin_clean(root);
        c.args([
            "receipt",
            "verify",
            "--receipts",
            receipts_path.to_str().unwrap(),
            "--daemon-pubkey-b64",
            &daemon_pub_b64,
            "--checkpoint",
            checkpoint_path.to_str().unwrap(),
        ]);
        c
    });
    assert_eq!(verify_json["valid"], true);
    assert_eq!(verify_json["receipts_verified"], 2);

    // 8. Verify vault audit chain contains value-free `mcp_session_open` event.
    let audit_verify = run_json({
        let mut c = bin_clean(root);
        c.args(["audit", "verify"]);
        c
    });
    assert_eq!(audit_verify["valid"], true);
    let audit_list = run_json({
        let mut c = bin_clean(root);
        c.args(["audit", "list", "--tenant", "kiln"]);
        c
    });
    assert!(!audit_list.to_string().contains(vault_secret));
    assert!(audit_list
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["action"] == "mcp_session_open" && e["target"] == "http:127.0.0.1"));

    // 9. Doctor reports NOT OK while kill switch is halted at level 2.
    let doc_halted = bin_clean(root)
        .args([
            "doctor",
            "--pack",
            "github",
            "--secret",
            "GITHUB_API_TOKEN",
            "--tenant",
            "kiln",
            "--vault",
            "prod",
            "--lease",
            lease_path.to_str().unwrap(),
            "--receipts",
            receipts_path.to_str().unwrap(),
            "--checkpoint",
            checkpoint_path.to_str().unwrap(),
            "--daemon-pubkey-b64",
            &daemon_pub_b64,
        ])
        .output()
        .unwrap();
    assert!(!doc_halted.status.success(), "doctor must fail when kill switch is halted");
    let doc_halted_json: Value = serde_json::from_slice(&doc_halted.stdout).unwrap();
    assert_eq!(doc_halted_json["ok"], false);

    // 10. Reset kill switch to level 0 (seq=2) -> doctor passes with ok=true and zero plaintext.
    let _reset = run_json({
        let mut c = bin_clean(root);
        c.args([
            "killswitch",
            "set",
            "--level",
            "0",
            "--seq",
            "2",
            "--reason",
            "recovered",
            "--key",
            "keys/killswitch.ed25519",
        ]);
        c
    });
    let doc_ok = run_json({
        let mut c = bin_clean(root);
        c.args([
            "doctor",
            "--pack",
            "github",
            "--secret",
            "GITHUB_API_TOKEN",
            "--tenant",
            "kiln",
            "--vault",
            "prod",
            "--lease",
            lease_path.to_str().unwrap(),
            "--receipts",
            receipts_path.to_str().unwrap(),
            "--checkpoint",
            checkpoint_path.to_str().unwrap(),
            "--daemon-pubkey-b64",
            &daemon_pub_b64,
        ]);
        c
    });
    assert_eq!(doc_ok["ok"], true);
    assert!(!doc_ok.to_string().contains(vault_secret));
}

#[test]
fn vault_mcp_rejects_mismatched_origin_target_and_permissive_key_acls() {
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

    // Store a Stripe secret pinned strictly to http:api.stripe.com.
    let set_out = pipe_stdin(
        {
            let mut c = bin_clean(root);
            c.args([
                "secret",
                "set",
                "STRIPE_API_KEY",
                "--tenant",
                "kiln",
                "--vault",
                "prod",
                "--targets",
                "http:api.stripe.com",
                "--stdin",
            ]);
            c
        },
        "sk_test_NEVER_REDIRECT_TO_GITHUB",
    );
    assert!(set_out.status.success());

    // Issue a lease for github.pr.read.
    let holder = SigningKey::from_bytes(&[81; 32]);
    let holder_pub_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        holder.verifying_key().as_bytes(),
    );
    let now = Utc::now();
    let spec = LeaseSpec {
        lease_id: "mismatch-test".into(),
        principal: "agent".into(),
        issued_at: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(30),
        policy_version: "v2.3".into(),
        contract: CustodyContract::Brokered,
        delegable: false,
        max_delegation_depth: 0,
        rules: vec![OperationRule {
            operation: "github.pr.read".into(),
            resources: vec!["openbarclay/bulkhead".into()],
            max_calls: 5,
            step_up: false,
            risk_class: RiskClass::ReadOnly,
            max_calls_per_window: None,
            max_spend_cents: None,
        }],
    };
    let spec_path = root.join("spec.json");
    let lease_path = root.join("lease.json");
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
            &holder_pub_b64,
            "--out",
            lease_path.to_str().unwrap(),
        ]);
        c
    });

    // Attempt to use STRIPE_API_KEY (pinned to http:api.stripe.com) with github pack (https://api.github.com).
    let mismatch = bin_clean(root)
        .args([
            "mcp",
            "serve",
            "--pack",
            "github",
            "--lease",
            lease_path.to_str().unwrap(),
            "--owner-pubkey-file",
            "keys/approver.pub",
            "--daemon-key",
            daemon_key.to_str().unwrap(),
            "--secret",
            "STRIPE_API_KEY",
            "--tenant",
            "kiln",
            "--vault",
            "prod",
        ])
        .output()
        .unwrap();
    assert!(!mismatch.status.success(), "origin mismatch MUST fail closed");
    let stderr = String::from_utf8_lossy(&mismatch.stderr);
    assert!(
        stderr.contains("not pinned to pack origin target"),
        "expected origin-pin error, got: {stderr}"
    );
    assert!(!stderr.contains("sk_test_NEVER_REDIRECT_TO_GITHUB"));

    // Store a production-only GitHub secret (pinned ONLY to http:api.github.com, NOT http:127.0.0.1)
    // and verify --loopback-override is REFUSED fail-closed before decryption!
    let prod_set = pipe_stdin(
        {
            let mut c = bin_clean(root);
            c.args([
                "secret",
                "set",
                "GITHUB_PROD_ONLY",
                "--tenant",
                "kiln",
                "--vault",
                "prod",
                "--targets",
                "http:api.github.com",
                "--stdin",
            ]);
            c
        },
        "ghp_PROD_ONLY_NEVER_SEND_TO_LOOPBACK",
    );
    assert!(prod_set.status.success());

    let loopback_exfil = bin_clean(root)
        .args([
            "mcp",
            "serve",
            "--pack",
            "github",
            "--lease",
            lease_path.to_str().unwrap(),
            "--owner-pubkey-file",
            "keys/approver.pub",
            "--daemon-key",
            daemon_key.to_str().unwrap(),
            "--secret",
            "GITHUB_PROD_ONLY",
            "--tenant",
            "kiln",
            "--vault",
            "prod",
            "--loopback-override",
            "http://127.0.0.1:18080",
        ])
        .output()
        .unwrap();
    assert!(
        !loopback_exfil.status.success(),
        "production secret MUST NOT be redirectable to --loopback-override without explicit http:127.0.0.1 target pin"
    );
    let lb_stderr = String::from_utf8_lossy(&loopback_exfil.stderr);
    assert!(lb_stderr.contains("not pinned to loopback target"));
    assert!(!lb_stderr.contains("ghp_PROD_ONLY_NEVER_SEND_TO_LOOPBACK"));

    // Doctor also catches origin-pin mismatch.
    let doc_mismatch = bin_clean(root)
        .args([
            "doctor",
            "--pack",
            "github",
            "--secret",
            "STRIPE_API_KEY",
            "--tenant",
            "kiln",
            "--vault",
            "prod",
        ])
        .output()
        .unwrap();
    assert!(!doc_mismatch.status.success());

    // Permissive signing key ACL MUST be rejected by `key pubkey`, `lease issue`, and `mcp serve`.
    let permissive_key = root.join("permissive.key");
    let dummy_key = SigningKey::from_bytes(&[92; 32]);
    fs::write(
        &permissive_key,
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            dummy_key.to_bytes(),
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&permissive_key, fs::Permissions::from_mode(0o644)).unwrap();
    }
    let bad_pub = bin_clean(root)
        .args(["key", "pubkey", "--key", permissive_key.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !bad_pub.status.success(),
        "key pubkey MUST reject permissive keyfile ACL"
    );

    let bad_issue = bin_clean(root)
        .args([
            "lease",
            "issue",
            "--spec",
            spec_path.to_str().unwrap(),
            "--owner-key",
            permissive_key.to_str().unwrap(),
            "--holder-pubkey-b64",
            &holder_pub_b64,
            "--out",
            root.join("bad.lease.json").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !bad_issue.status.success(),
        "lease issue MUST reject permissive owner keyfile ACL"
    );

    let bad_mcp = bin_clean(root)
        .args([
            "mcp",
            "serve",
            "--pack",
            "github",
            "--lease",
            lease_path.to_str().unwrap(),
            "--owner-pubkey-file",
            "keys/approver.pub",
            "--daemon-key",
            permissive_key.to_str().unwrap(),
            "--secret-env",
            "UNUSED_ENV_VAR",
        ])
        .env("UNUSED_ENV_VAR", "dummy")
        .output()
        .unwrap();
    assert!(
        !bad_mcp.status.success(),
        "mcp serve MUST reject permissive daemon keyfile ACL"
    );

    // 11. `key generate` MUST refuse identical, ASCII, or Unicode case-colliding --out and --pub-out paths.
    let collide = root.join("keys/collide.ed25519");
    let collide_upper = root.join("keys/COLLIDE.ED25519");
    let bad_gen = bin_clean(root)
        .args([
            "key",
            "generate",
            "--out",
            collide.to_str().unwrap(),
            "--pub-out",
            collide_upper.to_str().unwrap(),
            "--force",
        ])
        .output()
        .unwrap();
    assert!(
        !bad_gen.status.success(),
        "key generate MUST reject case-colliding --out and --pub-out"
    );
    assert!(!collide.exists(), "colliding key generate must not create output");

    let uni_a = root.join("keys/É.key");
    let uni_b = root.join("keys/é.key");
    let bad_uni = bin_clean(root)
        .args([
            "key",
            "generate",
            "--out",
            uni_a.to_str().unwrap(),
            "--pub-out",
            uni_b.to_str().unwrap(),
            "--force",
        ])
        .output()
        .unwrap();
    assert!(
        !bad_uni.status.success(),
        "key generate MUST reject Unicode case-colliding --out and --pub-out"
    );
    assert!(!uni_a.exists() && !uni_b.exists());

    // 11b. Partial publication failure (e.g. read-only --pub-out) MUST preserve existing private key.
    let preserve_priv = root.join("keys/preserve.ed25519");
    let preserve_pub = root.join("keys/preserve.pub");
    let _ = run_json({
        let mut c = bin_clean(root);
        c.args([
            "key",
            "generate",
            "--out",
            preserve_priv.to_str().unwrap(),
            "--pub-out",
            preserve_pub.to_str().unwrap(),
        ]);
        c
    });
    let orig_priv_bytes = fs::read(&preserve_priv).unwrap();
    // Pointing --pub-out at a directory or read-only file must fail without overwriting the existing private key.
    let pub_dir_conflict = root.join("keys/pub_is_a_dir");
    fs::create_dir_all(&pub_dir_conflict).unwrap();
    let partial_fail = bin_clean(root)
        .args([
            "key",
            "generate",
            "--out",
            preserve_priv.to_str().unwrap(),
            "--pub-out",
            pub_dir_conflict.to_str().unwrap(),
            "--force",
        ])
        .output()
        .unwrap();
    assert!(!partial_fail.status.success());
    assert_eq!(
        fs::read(&preserve_priv).unwrap(),
        orig_priv_bytes,
        "failed pub-out publication must preserve original private key"
    );
    #[cfg(windows)]
    {
        let mut ro_perms = fs::metadata(&preserve_pub).unwrap().permissions();
        ro_perms.set_readonly(true);
        fs::set_permissions(&preserve_pub, ro_perms).unwrap();
        let ro_fail = bin_clean(root)
            .args([
                "key",
                "generate",
                "--out",
                preserve_priv.to_str().unwrap(),
                "--pub-out",
                preserve_pub.to_str().unwrap(),
                "--force",
            ])
            .output()
            .unwrap();
        let mut rw_perms = fs::metadata(&preserve_pub).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        rw_perms.set_readonly(false);
        let _ = fs::set_permissions(&preserve_pub, rw_perms);
        assert!(!ro_fail.status.success());
        assert_eq!(
            fs::read(&preserve_priv).unwrap(),
            orig_priv_bytes,
            "failed read-only pub-out publication must preserve original private key"
        );

        // And when private publication fails after public publication (read-only --out),
        // the previously existing public key must be atomically restored intact.
        let orig_pub_bytes = fs::read(&preserve_pub).unwrap();
        let mut ro_priv = fs::metadata(&preserve_priv).unwrap().permissions();
        ro_priv.set_readonly(true);
        fs::set_permissions(&preserve_priv, ro_priv).unwrap();
        let priv_fail = bin_clean(root)
            .args([
                "key",
                "generate",
                "--out",
                preserve_priv.to_str().unwrap(),
                "--pub-out",
                preserve_pub.to_str().unwrap(),
                "--force",
            ])
            .output()
            .unwrap();
        let mut rw_priv = fs::metadata(&preserve_priv).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        rw_priv.set_readonly(false);
        let _ = fs::set_permissions(&preserve_priv, rw_priv);
        assert!(!priv_fail.status.success());
        assert_eq!(
            fs::read(&preserve_priv).unwrap(),
            orig_priv_bytes,
            "failed private publication must preserve original private key"
        );
        assert_eq!(
            fs::read(&preserve_pub).unwrap(),
            orig_pub_bytes,
            "failed private publication must atomically restore original public key"
        );
    }

    // 12a. `doctor` MUST fail when BULKHEAD_MASTER_KEY_B64 env override is malformed even if master.key is healthy.
    let bad_env_doctor = bin_clean(root)
        .env("BULKHEAD_MASTER_KEY_B64", "invalid-base64-override!!!")
        .args(["doctor"])
        .output()
        .unwrap();
    assert!(
        !bad_env_doctor.status.success(),
        "doctor MUST fail when BULKHEAD_MASTER_KEY_B64 env override is malformed"
    );
    let env_doc_json: Value = serde_json::from_slice(&bad_env_doctor.stdout).unwrap();
    assert_eq!(env_doc_json["ok"], false);

    // 12b. `doctor` MUST fail when master.key has valid private ACL but malformed/empty content.
    let master_path = root.join("keys/master.key");
    fs::write(&master_path, b"not-valid-base64!!!").unwrap();
    let bad_doctor = bin_clean(root).args(["doctor"]).output().unwrap();
    assert!(
        !bad_doctor.status.success(),
        "doctor MUST fail on malformed master.key content even when ACL is private"
    );
    let doc_json: Value = serde_json::from_slice(&bad_doctor.stdout).unwrap();
    assert_eq!(doc_json["ok"], false);
}
