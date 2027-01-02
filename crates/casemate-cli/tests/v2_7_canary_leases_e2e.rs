//! Offline CLI and vault-backed MCP canary lifecycle.
use base64::{engine::general_purpose::STANDARD, Engine};
use casemate_lease::{
    lease_fingerprint_hex, verify_receipt_chain, ActionDecision, ActionReceipt, CustodyContract,
    FlowLabel, LeaseSpec, OperationRule, RiskClass,
};
use casemate_mcp::PersistentReceiptStore;
use casemate_store::SqliteStore;
use chrono::{Duration, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

const LEASE: &str = "canary-e2e";
const KEY: &str = "canary.key";
const DB: &str = "vault.db";
const RECEIPTS: &str = "receipts.jsonl";
const CHECKPOINT: &str = "checkpoint.json";

fn run(root: &Path, args: &[&str], input: &str) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_casemate"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("CASEMATE_") {
            cmd.env_remove(name);
        }
    }
    let mut child = cmd
        .current_dir(root)
        .args(["--keys-dir", "keys", "--db", DB])
        .args(args)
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

fn success(out: Output) -> Vec<u8> {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn assert_redacted(out: &Output, token: &str) {
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains(token),
        "token in stdout"
    );
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains(token),
        "token in stderr"
    );
}

fn mint(root: &Path, style: &str) -> Value {
    success(run(root, &["canary", "keygen", "--out", KEY], ""));
    let out = run(
        root,
        &[
            "canary",
            "mint",
            "--key",
            KEY,
            "--lease-id",
            LEASE,
            "--style",
            style,
        ],
        "",
    );
    serde_json::from_slice(&success(out)).unwrap()
}

#[test]
fn canary_verify_reads_stdin_and_checks_lease_binding() {
    let dir = tempfile::tempdir().unwrap();
    let minted = mint(dir.path(), "base64url");
    let token = minted["token"].as_str().unwrap();
    assert_eq!(token.len(), 32);
    let nonce = minted["nonce_hex"].as_str().unwrap();
    assert_eq!(hex::decode(nonce).unwrap().len(), 3);
    assert!(minted["style"].is_string());
    let verify = |id: &str| {
        let out = run(
            dir.path(),
            &["canary", "verify", "--key", KEY, "--lease-id", id],
            &format!("{token}\r\n"),
        );
        assert_redacted(&out, token);
        out
    };
    let verified: Value = serde_json::from_slice(&success(verify(LEASE))).unwrap();
    assert_eq!(verified["valid"], true);
    assert_eq!(
        verified["lease_fingerprint_hex"],
        lease_fingerprint_hex(LEASE)
    );
    assert_eq!(verified["nonce_hex"], nonce);
    assert_eq!(verified["style"], minted["style"]);
    let mismatch = verify("other-lease");
    assert!(!mismatch.status.success());
    assert!(mismatch.stdout.is_empty());
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("mismatched lease"));
}

fn provision_vault_and_lease(root: &Path) -> VerifyingKey {
    success(run(root, &["init", "--out-dir", "keys"], ""));
    let daemon = success(run(
        root,
        &[
            "key",
            "generate",
            "--out",
            "keys/daemon.ed25519",
            "--pub-out",
            "keys/daemon.pub",
        ],
        "",
    ));
    let daemon: Value = serde_json::from_slice(&daemon).unwrap();
    let bytes = STANDARD
        .decode(daemon["pubkey_b64"].as_str().unwrap())
        .unwrap();
    success(run(
        root,
        &[
            "secret",
            "set",
            "TEST_API_TOKEN",
            "--tenant",
            "acme",
            "--vault",
            "test",
            "--targets",
            "http:api.github.com,http:127.0.0.1",
            "--stdin",
        ],
        "offline-vault-fixture",
    ));

    let now = Utc::now();
    let spec = LeaseSpec {
        lease_id: LEASE.into(),
        principal: "acme-agent".into(),
        issued_at: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(30),
        policy_version: "v2.7".into(),
        contract: CustodyContract::Brokered,
        delegable: false,
        max_delegation_depth: 0,
        rules: vec![OperationRule {
            operation: "github.pr.read".into(),
            resources: vec!["acme/app".into()],
            max_calls: 10,
            step_up: false,
            risk_class: RiskClass::ReadOnly,
            max_calls_per_window: None,
            max_spend_cents: None,
        }],
    };
    fs::write(root.join("spec.json"), serde_json::to_vec(&spec).unwrap()).unwrap();
    let holder = SigningKey::from_bytes(&[71; 32]).verifying_key();
    success(run(
        root,
        &[
            "lease",
            "issue",
            "--spec",
            "spec.json",
            "--owner-key",
            "keys/approver.ed25519",
            "--holder-pubkey-b64",
            &STANDARD.encode(holder.as_bytes()),
            "--out",
            "lease.json",
        ],
        "",
    ));
    VerifyingKey::from_bytes(&bytes.try_into().unwrap()).unwrap()
}

fn serve(root: &Path, token: &str, requests: &[Value]) -> Vec<Value> {
    let mut input = String::new();
    for request in requests {
        input.push_str(&request.to_string());
        input.push('\n');
    }
    let out = run(
        root,
        &[
            "mcp",
            "serve",
            "--pack",
            "github",
            "--lease",
            "lease.json",
            "--owner-pubkey-file",
            "keys/approver.pub",
            "--daemon-key",
            "keys/daemon.ed25519",
            "--canary-key",
            KEY,
            "--secret",
            "TEST_API_TOKEN",
            "--tenant",
            "acme",
            "--vault",
            "test",
            "--receipts-file",
            RECEIPTS,
            "--checkpoint-file",
            CHECKPOINT,
            "--loopback-override",
            "http://127.0.0.1:1",
        ],
        &input,
    );
    assert_redacted(&out, token);
    let stdout = String::from_utf8(success(out)).unwrap();
    let replies: Vec<Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(replies.len(), requests.len());
    for (reply, request) in replies.iter().zip(requests) {
        assert_eq!(reply["jsonrpc"], "2.0");
        assert_eq!(reply["id"], request["id"]);
    }
    replies
}

fn verified_receipts(root: &Path, key: &VerifyingKey, token: &str) -> Vec<ActionReceipt> {
    for file in [RECEIPTS, CHECKPOINT] {
        assert!(
            !fs::read_to_string(root.join(file)).unwrap().contains(token),
            "token in {file}"
        );
    }
    let receipts = PersistentReceiptStore::load_from_file(&root.join(RECEIPTS)).unwrap();
    let checkpoint = PersistentReceiptStore::load_checkpoint(&root.join(CHECKPOINT)).unwrap();
    verify_receipt_chain(&receipts, key, Some(&checkpoint)).unwrap();
    for receipt in &receipts {
        assert_eq!(receipt.lease_id, LEASE);
        assert_eq!(receipt.decision, ActionDecision::Denied);
        assert_eq!(receipt.operation, "github.pr.read");
    }
    receipts
}

#[test]
fn stray_canary_revokes_in_sqlite_and_signs_denials_across_mcp_restart() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let key = provision_vault_and_lease(root);
    let minted = mint(root, "uuid");
    let token = minted["token"].as_str().unwrap();
    assert_eq!(minted["style"], "uuid");
    assert_eq!(
        minted["lease_fingerprint_hex"],
        &lease_fingerprint_hex(LEASE)[..12]
    );
    let params = json!({"name":"github.pr.read","arguments":{
        "resource":"acme/app","owner":"acme","repo":"app","pull_number":42
    }});
    let preflight = json!({"jsonrpc":"2.0","id":1,"method":"tools/preflight","params":params});
    let call = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":params});
    let mut stray = call.clone();
    stray["params"]["arguments"]["pull_number"] = json!(token);
    let first = serve(root, token, &[preflight.clone(), stray.clone()]);
    assert_eq!(first[0]["result"]["allowed"], true);
    assert_eq!(first[1]["error"]["code"], -32005);
    let tripped = verified_receipts(root, &key, token);
    assert_eq!(tripped.len(), 1);
    assert_eq!(tripped[0].outcome, "canary_tripped");
    assert_eq!(
        tripped[0].flow_labels,
        [FlowLabel::Untrusted("canary_stray_in".into())]
    );
    assert_eq!(
        tripped[0].request_digest,
        casemate_core::canonical_sha256_hex(&stray["params"]).unwrap()
    );

    // The active lease has a full fingerprint, while its UUID decoy carries a compact one.
    {
        let store = SqliteStore::open(&root.join(DB)).unwrap();
        assert!(store
            .is_canary_revoked(&lease_fingerprint_hex(LEASE))
            .unwrap());
        assert!(store
            .is_canary_revoked(minted["lease_fingerprint_hex"].as_str().unwrap())
            .unwrap());
        assert!(!store
            .is_canary_revoked(&lease_fingerprint_hex("unrelated"))
            .unwrap());
    }

    // No decoy in either request to the fresh process.
    let clean_digest = casemate_core::canonical_sha256_hex(&call["params"]).unwrap();
    let second = serve(root, token, &[preflight, call]);
    assert_eq!(second[0]["result"]["allowed"], false);
    assert_eq!(second[0]["result"]["denial_code"], "canary_revoked");
    assert_eq!(second[1]["error"]["code"], -32005);
    let resumed = verified_receipts(root, &key, token);
    assert_eq!(resumed.len(), 2);
    assert_eq!(resumed[0], tripped[0]);
    assert_eq!(resumed[1].outcome, "canary_revoked");
    assert_eq!(resumed[1].request_digest, clean_digest);
    assert!(resumed[1].flow_labels.is_empty());
}
