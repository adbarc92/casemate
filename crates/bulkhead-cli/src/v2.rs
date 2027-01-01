use crate::{
    cli::{LeaseCmd, McpCmd, PackCmd, ReceiptCmd, ServiceCmd},
    print_json,
};
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use bulkhead_core::SecretString;
use bulkhead_guard::Redactor;
use bulkhead_lease::{
    render_approval_digest, verify_receipt_chain, ActionReceipt, ApprovalDigest, ApprovalVerifier,
    AttenuationParams, CustodyBackend, LeaseError, LeaseEvaluator, LeaseSpec,
    ReceiptJournal, SameUidCustody, SignedLease, WindowsServiceDescriptor,
};
use bulkhead_mcp::{
    apply_workspace_migration, run_pinned_redacted, scan_workspace_for_secrets, HttpPackExecutor,
    McpServer, PersistentReceiptStore, PinnedCommandSpec,
};
use bulkhead_packs::{
    builtin_cloudflare_pack, builtin_github_pack, builtin_private_saas_sample_pack,
    compile_openapi_json, CapabilityPack,
};
use chrono::{Duration, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::json;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

fn parse_verifying_key(b64: &str) -> Result<VerifyingKey> {
    let bytes = STANDARD
        .decode(b64.trim())
        .context("invalid base64 public key")?;
    let key = VerifyingKey::try_from(bytes.as_slice()).context("invalid Ed25519 public key")?;
    Ok(key)
}

fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read signing key {}", path.display()))?;
    let bytes = STANDARD
        .decode(raw.trim())
        .context("invalid base64 signing key")?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 signing key must be 32 bytes"))?;
    Ok(SigningKey::from_bytes(&arr))
}

fn load_pack(pack_arg: &str) -> Result<CapabilityPack> {
    match pack_arg.to_ascii_lowercase().as_str() {
        "github" => Ok(builtin_github_pack()),
        "cloudflare" => Ok(builtin_cloudflare_pack()),
        "saas" | "private-saas" => Ok(builtin_private_saas_sample_pack()),
        _ => {
            let text = fs::read_to_string(pack_arg)
                .with_context(|| format!("failed to read pack file {pack_arg}"))?;
            Ok(CapabilityPack::from_toml(&text)?)
        }
    }
}

/// Fail-closed approver for headless MCP stdio sessions: step-up operations require
/// an interactive approval companion and are denied cleanly over headless stdio.
struct FailClosedStepUpApprover;

impl ApprovalVerifier for FailClosedStepUpApprover {
    fn verify_approval(&self, _digest: &ApprovalDigest) -> Result<bool, LeaseError> {
        Ok(false)
    }
}

pub fn adopt(dir: &Path, apply: bool) -> Result<()> {
    if apply {
        let applied = apply_workspace_migration(dir)?;
        print_json(&applied)
    } else {
        let report = scan_workspace_for_secrets(dir)?;
        print_json(&report)
    }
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
        LeaseCmd::Issue {
            spec,
            owner_key,
            holder_pubkey_b64,
            out,
        } => {
            let raw = fs::read_to_string(&spec)
                .with_context(|| format!("failed to read {}", spec.display()))?;
            let parsed: LeaseSpec = serde_json::from_str(&raw).context("invalid LeaseSpec JSON")?;
            let signing_key = load_signing_key(&owner_key)?;
            let holder_key = parse_verifying_key(&holder_pubkey_b64)?;
            let signed = SignedLease::issue_root(parsed, &signing_key, &holder_key)?;
            fs::write(&out, serde_json::to_string_pretty(&signed)?)
                .with_context(|| format!("failed to write {}", out.display()))?;
            print_json(&json!({
                "issued": true,
                "lease_id": signed.spec.lease_id,
                "out": out.display().to_string(),
            }))
        }
        LeaseCmd::Attenuate {
            lease,
            holder_key,
            next_holder_pubkey_b64,
            actor_id,
            allowed_operations,
            allowed_resources,
            max_calls_cap,
            ttl_secs,
            delegable,
            out,
        } => {
            let raw = fs::read_to_string(&lease)
                .with_context(|| format!("failed to read {}", lease.display()))?;
            let parent: SignedLease =
                serde_json::from_str(&raw).context("invalid SignedLease JSON")?;
            let signing_key = load_signing_key(&holder_key)?;
            let next_holder = parse_verifying_key(&next_holder_pubkey_b64)?;
            let expires_at_cap = ttl_secs.map(|s| Utc::now() + Duration::seconds(s));
            let params = AttenuationParams {
                actor_id,
                allowed_operations: if allowed_operations.is_empty() {
                    None
                } else {
                    Some(allowed_operations)
                },
                allowed_resources: if allowed_resources.is_empty() {
                    None
                } else {
                    Some(allowed_resources)
                },
                max_calls_cap,
                expires_at_cap,
                delegable,
            };
            let child = parent.attenuate(&signing_key, &next_holder, params)?;
            fs::write(&out, serde_json::to_string_pretty(&child)?)
                .with_context(|| format!("failed to write {}", out.display()))?;
            print_json(&json!({
                "attenuated": true,
                "lease_id": child.spec.lease_id,
                "delegation_depth": child.attenuations.len(),
                "out": out.display().to_string(),
            }))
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

struct JournalLockGuard {
    _file: fs::File,
}

impl JournalLockGuard {
    fn acquire(receipts_path: &Path) -> Result<Self> {
        if let Some(parent) = receipts_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut name = receipts_path
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("invalid receipts file path"))?
            .to_os_string();
        name.push(".lock");
        let lock_path = receipts_path.with_file_name(name);
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("failed to open journal lock {}", lock_path.display()))?;
        file.try_lock().map_err(|_| {
            anyhow::anyhow!(
                "receipts journal is locked by another MCP session ({})",
                lock_path.display()
            )
        })?;
        Ok(Self { _file: file })
    }
}

pub fn mcp(cmd: McpCmd) -> Result<()> {
    match cmd {
        McpCmd::Serve {
            pack,
            lease,
            owner_pubkey_b64,
            daemon_key,
            secret_env,
            receipts_file,
            checkpoint_file,
            loopback_override,
        } => {
            let loaded_pack = load_pack(&pack)?;
            loaded_pack.validate(&loaded_pack.origin)?;
            let lease_raw = fs::read_to_string(&lease)
                .with_context(|| format!("failed to read {}", lease.display()))?;
            let signed_lease: SignedLease =
                serde_json::from_str(&lease_raw).context("invalid SignedLease JSON")?;
            let owner_key = parse_verifying_key(&owner_pubkey_b64)?;
            let effective = signed_lease.verify(&owner_key, Utc::now())?;
            let daemon_signing_key = load_signing_key(&daemon_key)?;
            let raw_secret = std::env::var(&secret_env)
                .with_context(|| format!("environment variable {secret_env} is not set"))?;
            let credential = SecretString::new(raw_secret);
            let redactor = Redactor::from_secrets(&[&credential]);

            let mut executor = HttpPackExecutor::new(
                loaded_pack.origin.clone(),
                loaded_pack.auth_placement.clone(),
                credential,
            );
            executor.loopback_override = loopback_override;

            let _journal_lock = match receipts_file.as_ref() {
                Some(r_path) => Some(JournalLockGuard::acquire(r_path)?),
                None => None,
            };

            let journal = match receipts_file.as_ref() {
                Some(r_path) => match fs::metadata(r_path) {
                    Ok(meta) if meta.len() > 0 => {
                        let existing = PersistentReceiptStore::load_from_file(r_path)?;
                        ReceiptJournal::resume(daemon_signing_key, existing)?
                    }
                    Ok(_) => ReceiptJournal::new(daemon_signing_key),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        ReceiptJournal::new(daemon_signing_key)
                    }
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!("failed to inspect receipts file {}", r_path.display())
                        });
                    }
                },
                None => ReceiptJournal::new(daemon_signing_key),
            };

            let mut server = McpServer {
                pack: loaded_pack,
                evaluator: LeaseEvaluator::new(effective),
                journal,
                executor,
                approver: FailClosedStepUpApprover,
                redactor: Some(redactor),
            };

            let stdin = io::stdin();
            let stdout = io::stdout();
            server.serve_stdio(stdin.lock(), stdout.lock())?;

            if let Some(r_path) = receipts_file {
                for r in server.journal.new_receipts() {
                    PersistentReceiptStore::append_to_file(&r_path, r)?;
                }
            }
            if let Some(cp_path) = checkpoint_file {
                let cp = server.journal.checkpoint();
                PersistentReceiptStore::write_checkpoint(&cp_path, &cp)?;
            }
            Ok(())
        }
    }
}

pub fn service(cmd: ServiceCmd) -> Result<()> {
    match cmd {
        ServiceCmd::Status => {
            let custody = SameUidCustody::new([0u8; 32]);
            let win_desc = WindowsServiceDescriptor::default();
            print_json(&json!({
                "os": std::env::consts::OS,
                "active_assurance": format!("{:?}", custody.assurance_level()),
                "platform_label": custody.platform_label(),
                "windows_service_target": {
                    "account": win_desc.principal,
                    "service_name": win_desc.service_name,
                }
            }))
        }
        ServiceCmd::InstallScript { bin_path, data_dir } => {
            let scaffold = crate::service_scaffold::WindowsServiceScaffold::new(bin_path, data_dir)?;
            println!("{}", scaffold.render_install_ps1());
            Ok(())
        }
        ServiceCmd::UninstallScript { data_dir } => {
            let scaffold = crate::service_scaffold::WindowsServiceScaffold::for_uninstall(data_dir)?;
            println!("{}", scaffold.render_uninstall_ps1());
            Ok(())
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
            let list: Vec<ActionReceipt> = if raw.trim_start().starts_with('[') {
                serde_json::from_str(&raw).context("invalid ActionReceipt[] JSON")?
            } else {
                PersistentReceiptStore::load_from_file(&receipts)?
            };
            let cp = match checkpoint {
                Some(path) => Some(PersistentReceiptStore::load_checkpoint(&path)?),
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
