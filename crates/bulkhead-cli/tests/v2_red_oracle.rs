//! Frozen Red adversarial E2E oracle for Bulkhead v2 CLI & protocol invariants.
//! Authored independently by the orchestrator (writer != grader).

use base64::{engine::general_purpose::STANDARD, Engine};
use bulkhead_lease::{
    AttenuationParams, CustodyContract, LeaseSpec, OperationRule, RiskClass, SignedLease,
};
use chrono::{Duration, Utc};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::fs;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_bulkhead"))
}

#[test]
fn v2_cli_adopt_never_leaks_secret_values_and_computes_posture() {
    let dir = tempfile::tempdir().unwrap();
    let secret = "ghp_SUPER_SECRET_DO_NOT_LEAK_99887766";
    fs::write(
        dir.path().join(".env"),
        format!("GITHUB_TOKEN={secret}\nAWS_ACCESS_KEY_ID=AKIA_FAKE_KEY_12345\nCUSTOM_SECRET=xyz123\n"),
    )
    .unwrap();

    let out = bin()
        .args(["adopt", "--dir", dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains(secret), "adopt leaked raw secret!");
    assert!(!stdout.contains("AKIA_FAKE_KEY_12345"));
    assert!(!stdout.contains("xyz123"));

    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["brokered_count"], 1);
    assert_eq!(parsed["derived_count"], 1);
    assert_eq!(parsed["legacy_count"], 1);
}

#[test]
fn v2_cli_pack_compile_and_builtin_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let openapi_path = dir.path().join("saas.json");
    let out_toml = dir.path().join("saas.toml");
    let doc = json!({
        "openapi": "3.0.3",
        "info": { "title": "Billing", "version": "2.0.0" },
        "servers": [{ "url": "https://api.billing.example/v2" }],
        "paths": {
            "/invoices/{id}": {
                "get": {
                    "operationId": "billing.invoice.read",
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "id": { "type": "string" },
                                            "amount_cents": { "type": "integer" },
                                            "signed_url": { "type": "string" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            },
            "/oauth/token": {
                "post": {
                    "operationId": "billing.oauth.token",
                    "responses": { "200": {} }
                }
            }
        }
    });
    fs::write(&openapi_path, doc.to_string()).unwrap();

    let out = bin()
        .args([
            "pack",
            "compile",
            "--id",
            "billing",
            "--openapi",
            openapi_path.to_str().unwrap(),
            "--out",
            out_toml.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let compiled_toml = fs::read_to_string(&out_toml).unwrap();
    assert!(compiled_toml.contains("LocalCompiled"));
    assert!(compiled_toml.contains("billing.invoice.read"));
    assert!(!compiled_toml.contains("signed_url"), "sensitive field leaked into projection");
    assert!(compiled_toml.contains("MintsCredential"));

    let gh = bin().args(["pack", "builtin", "--name", "github"]).output().unwrap();
    assert!(gh.status.success());
    let gh_toml = String::from_utf8_lossy(&gh.stdout);
    assert!(gh_toml.contains("github.pr.read"));
    assert!(gh_toml.contains("github.actions.logs.download"));
}

#[test]
fn v2_cli_lease_verify_accepts_attenuated_and_rejects_wrong_owner() {
    let dir = tempfile::tempdir().unwrap();
    let owner = SigningKey::from_bytes(&[11; 32]);
    let agent_a = SigningKey::from_bytes(&[12; 32]);
    let agent_b = SigningKey::from_bytes(&[13; 32]);
    let wrong_owner = SigningKey::from_bytes(&[99; 32]);

    let now = Utc::now();
    let spec = LeaseSpec {
        lease_id: "lease-e2e-1".into(),
        principal: "cursor".into(),
        issued_at: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(30),
        policy_version: "v2".into(),
        contract: CustodyContract::Brokered,
        delegable: true,
        max_delegation_depth: 2,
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
    let root = SignedLease::issue_root(spec, &owner, &agent_a.verifying_key()).unwrap();
    let child = root
        .attenuate(
            &agent_a,
            &agent_b.verifying_key(),
            AttenuationParams {
                actor_id: "subagent-reviewer".into(),
                allowed_operations: Some(vec!["github.pr.read".into()]),
                allowed_resources: Some(vec!["openbarclay/bulkhead".into()]),
                max_calls_cap: Some(3),
                expires_at_cap: Some(now + Duration::minutes(10)),
                delegable: false,
                max_calls_per_window_cap: None,
                max_spend_cents_cap: None,
            },
        )
        .unwrap();

    let lease_path = dir.path().join("child.lease.json");
    fs::write(&lease_path, serde_json::to_string_pretty(&child).unwrap()).unwrap();

    let ok = bin()
        .args([
            "lease",
            "verify",
            "--lease",
            lease_path.to_str().unwrap(),
            "--owner-pubkey-b64",
            &STANDARD.encode(owner.verifying_key().as_bytes()),
        ])
        .output()
        .unwrap();
    assert!(ok.status.success(), "stderr: {}", String::from_utf8_lossy(&ok.stderr));
    let parsed: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(parsed["valid"], true);
    assert_eq!(parsed["delegation_depth"], 1);

    let bad = bin()
        .args([
            "lease",
            "verify",
            "--lease",
            lease_path.to_str().unwrap(),
            "--owner-pubkey-b64",
            &STANDARD.encode(wrong_owner.verifying_key().as_bytes()),
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success(), "wrong owner key MUST fail verification");
}

#[test]
fn v2_cli_run_refuses_shell_and_missing_opt_in() {
    let missing_opt_in = bin()
        .args(["run", "--exe", "sh", "--arg", "-c", "--arg", "echo hi"])
        .output()
        .unwrap();
    assert!(!missing_opt_in.status.success());

    let blocked_shell = bin()
        .args([
            "run",
            "--root-disclosed-opt-in",
            "--exe",
            "pwsh.exe",
            "--arg",
            "-Command",
            "--arg",
            "echo hi",
        ])
        .output()
        .unwrap();
    assert!(!blocked_shell.status.success());
}
