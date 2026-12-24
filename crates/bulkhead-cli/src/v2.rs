use crate::{
    cli::{LeaseCmd, PackCmd, ReceiptCmd},
    print_json,
};
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use bulkhead_lease::{
    render_approval_digest, verify_receipt_chain, ActionReceipt, LeaseSpec, ReceiptCheckpoint,
    SignedLease,
};
use bulkhead_mcp::{run_pinned_redacted, scan_workspace_for_secrets, PinnedCommandSpec};
use bulkhead_packs::{
    builtin_cloudflare_pack, builtin_github_pack, builtin_private_saas_sample_pack,
    compile_openapi_json,
};
use chrono::Utc;
use ed25519_dalek::VerifyingKey;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

fn parse_verifying_key(b64: &str) -> Result<VerifyingKey> {
    let bytes = STANDARD
        .decode(b64.trim())
        .context("invalid base64 public key")?;
    let key = VerifyingKey::try_from(bytes.as_slice()).context("invalid Ed25519 public key")?;
    Ok(key)
}

pub fn adopt(dir: &Path) -> Result<()> {
    let report = scan_workspace_for_secrets(dir)?;
    print_json(&report)
}

pub fn pack(cmd: PackCmd) -> Result<()> {
    match cmd {
        PackCmd::Compile { id, openapi, out } => {
            let raw = fs::read_to_string(&openapi)
                .with_context(|| format!("failed to read {}", openapi.display()))?;
            let compiled = compile_openapi_json(&id, &raw)?;
            let toml_text = compiled.to_toml()?;
            if let Some(out_path) = out {
                fs::write(&out_path, &toml_text)
                    .with_context(|| format!("failed to write {}", out_path.display()))?;
                print_json(&json!({
                    "pack_id": compiled.id,
                    "version": compiled.version,
                    "origin": compiled.origin,
                    "trust_tier": compiled.trust_tier,
                    "operations_count": compiled.operations.len(),
                    "out": out_path.display().to_string(),
                }))
            } else {
                println!("{toml_text}");
                Ok(())
            }
        }
        PackCmd::Builtin { name } => {
            let pack = match name.to_ascii_lowercase().as_str() {
                "github" => builtin_github_pack(),
                "cloudflare" => builtin_cloudflare_pack(),
                "saas" | "private-saas" => builtin_private_saas_sample_pack(),
                other => bail!("unknown built-in pack '{other}'; expected github, cloudflare, or saas"),
            };
            println!("{}", pack.to_toml()?);
            Ok(())
        }
    }
}

pub fn lease(cmd: LeaseCmd) -> Result<()> {
    match cmd {
        LeaseCmd::Digest { spec } => {
            let raw = fs::read_to_string(&spec)
                .with_context(|| format!("failed to read {}", spec.display()))?;
            let parsed: LeaseSpec = serde_json::from_str(&raw).context("invalid LeaseSpec JSON")?;
            let digest = render_approval_digest(&parsed);
            print_json(&digest)
        }
        LeaseCmd::Verify {
            lease,
            owner_pubkey_b64,
        } => {
            let raw = fs::read_to_string(&lease)
                .with_context(|| format!("failed to read {}", lease.display()))?;
            let signed: SignedLease =
                serde_json::from_str(&raw).context("invalid SignedLease JSON")?;
            let owner_key = parse_verifying_key(&owner_pubkey_b64)?;
            let effective = signed.verify(&owner_key, Utc::now())?;
            print_json(&json!({
                "valid": true,
                "lease_id": effective.spec().lease_id,
                "principal": effective.spec().principal,
                "contract": effective.spec().contract,
                "delegation_depth": effective.delegation_depth(),
                "expires_at": effective.spec().expires_at,
                "rules_count": effective.spec().rules.len(),
            }))
        }
    }
}

pub fn receipt(cmd: ReceiptCmd) -> Result<()> {
    match cmd {
        ReceiptCmd::Verify {
            receipts,
            daemon_pubkey_b64,
            checkpoint,
        } => {
            let raw = fs::read_to_string(&receipts)
                .with_context(|| format!("failed to read {}", receipts.display()))?;
            let list: Vec<ActionReceipt> =
                serde_json::from_str(&raw).context("invalid ActionReceipt[] JSON")?;
            let cp = match checkpoint {
                Some(path) => {
                    let cp_raw = fs::read_to_string(&path)
                        .with_context(|| format!("failed to read {}", path.display()))?;
                    Some(
                        serde_json::from_str::<ReceiptCheckpoint>(&cp_raw)
                            .context("invalid ReceiptCheckpoint JSON")?,
                    )
                }
                None => None,
            };
            let daemon_key = parse_verifying_key(&daemon_pubkey_b64)?;
            verify_receipt_chain(&list, &daemon_key, cp.as_ref())?;
            print_json(&json!({
                "valid": true,
                "receipts_verified": list.len(),
                "checkpoint_checked": cp.is_some(),
            }))
        }
    }
}

pub fn run_pinned(
    root_disclosed_opt_in: bool,
    exe: PathBuf,
    args: Vec<String>,
    cwd: PathBuf,
    allow_env: Vec<String>,
) -> Result<()> {
    let spec = PinnedCommandSpec {
        executable: exe,
        args,
        cwd,
        env_allowlist: allow_env,
        explicit_root_disclosed_opt_in: root_disclosed_opt_in,
    };
    let output = run_pinned_redacted(&spec, &[])?;
    print_json(&output)
}
