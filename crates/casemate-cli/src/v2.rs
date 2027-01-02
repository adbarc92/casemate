use crate::{
    cli::{KeyCmd, LeaseCmd, McpCmd, Options, PackCmd, ReceiptCmd, ServiceCmd},
    keys, print_json,
};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use casemate_core::{
    canonical_sha256_hex, parse_json_no_duplicates, validate_slug, Action, CasemateError,
    CanonicalHost, NewAuditEvent, SecretBytes, SecretName, SecretString, StoredSecretRecord,
};
use casemate_crypto::{
    check_action_allowed, destination_pin_hash, KillSwitchVerifier, SecretOwner, TokenPepperRing,
    VaultKeyring,
};
use casemate_guard::Redactor;
use casemate_lease::{
    is_valid_sha256_hex, render_approval_digest, verify_receipt_chain, ActionReceipt,
    ApprovalDigest, ApprovalVerifier, AttenuationParams, CallWindowQuota, CustodyBackend,
    LeaseError, LeaseEvaluator, LeaseSpec, ReceiptJournal, SameUidCustody, SignedLease,
    SignedStepUpApproval, WindowsServiceDescriptor,
};
use casemate_mcp::{
    apply_workspace_migration, run_pinned_redacted, scan_workspace_for_secrets, HttpPackExecutor,
    KillSwitchGate, McpError, McpServer, OAuth2CredentialManager, OAuth2LockFn, OAuth2LockGuard,
    OAuth2PersistFn, OAuth2ReloadFn, OAuth2TokenRecord, PersistentReceiptStore, PinnedCommandSpec,
    QuotaClaimRequest, QuotaGate,
};
use casemate_packs::{
    builtin_cloudflare_pack, builtin_github_pack, builtin_private_saas_sample_pack,
    compile_openapi_json, CapabilityPack, PackOperation, PackRiskClass,
};
use casemate_store::{LeaseQuotaClaim, SqliteStore};
use chrono::{DateTime, TimeDelta, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use url::Url;

fn is_reparse_point(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

fn parse_json_strict<T: DeserializeOwned>(raw: &str, context_msg: &str) -> Result<T> {
    let val = parse_json_no_duplicates(raw)
        .map_err(|e| anyhow::anyhow!("{context_msg}: {e}"))?;
    serde_json::from_value(val).with_context(|| context_msg.to_owned())
}

fn parse_verifying_key(b64: &str) -> Result<VerifyingKey> {
    let bytes = STANDARD
        .decode(b64.trim())
        .context("invalid base64 public key")?;
    let key = VerifyingKey::try_from(bytes.as_slice()).context("invalid Ed25519 public key")?;
    ensure!(!key.is_weak(), "weak (small-order) Ed25519 public key rejected");
    Ok(key)
}

fn resolve_owner_verifying_key(
    b64: Option<&str>,
    file: Option<&Path>,
) -> Result<VerifyingKey> {
    match (b64, file) {
        (Some(raw), None) => parse_verifying_key(raw),
        (None, Some(path)) => {
            let content = keys::read_public_key(path)?;
            parse_verifying_key(content.expose())
        }
        _ => bail!("provide either --owner-pubkey-b64 or --owner-pubkey-file"),
    }
}

fn load_signing_key(path: &Path) -> Result<SigningKey> {
    keys::signing_key(path)
}

/// Enforce owner-bound destination pinning between a vault secret record and a CapabilityPack origin.
/// Verifies both the stored `destination_pin_hash` integrity and an exact `http:<canonical-host>`
/// match with default HTTPS port (443) only. When `loopback_override` is requested in vault mode,
/// the secret MUST ALSO be explicitly owner-pinned to `http:127.0.0.1` (fail closed before decrypt),
/// and the returned audit target honestly reflects `http:127.0.0.1`.
fn verify_secret_origin_binding(
    rec: &StoredSecretRecord,
    pack: &CapabilityPack,
    loopback_override: Option<&str>,
) -> Result<String> {
    let computed_pin = destination_pin_hash(&rec.meta.allowed_targets);
    ensure!(
        computed_pin == rec.destination_pin_hash,
        "vault secret '{}' destination_pin_hash mismatch (refusing tampered metadata)",
        rec.meta.name
    );
    let url = Url::parse(&pack.origin).context("invalid pack origin URL")?;
    ensure!(
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && matches!(url.path(), "" | "/"),
        "pack origin must be a bare https:// origin"
    );
    if let Some(port) = url.port() {
        ensure!(
            port == 443,
            "vault origin binding does not permit non-default HTTPS port {port}"
        );
    }
    let host_raw = url.host_str().context("pack origin missing host")?;
    let host = CanonicalHost::parse(host_raw)?;
    let expected_target = format!("http:{}", host.as_str());
    ensure!(
        rec.meta.allowed_targets.iter().any(|t| t == &expected_target),
        "vault secret '{}' is not pinned to pack origin target '{}' (allowed_targets: {:?})",
        rec.meta.name,
        expected_target,
        rec.meta.allowed_targets
    );
    let canonical_origin = format!("https://{}", host.as_str());
    pack.validate(&canonical_origin)?;
    if let Some(raw_override) = loopback_override {
        let port_str = raw_override
            .strip_prefix("http://127.0.0.1:")
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "vault mode --loopback-override only permits explicit http://127.0.0.1:<port>"
                )
            })?;
        ensure!(
            !port_str.is_empty()
                && port_str.bytes().all(|b| b.is_ascii_digit())
                && port_str.parse::<u16>().unwrap_or(0) > 0,
            "invalid --loopback-override port"
        );
        ensure!(
            rec.meta.allowed_targets.iter().any(|t| t == "http:127.0.0.1"),
            "vault secret '{}' is not pinned to loopback target 'http:127.0.0.1'; refusing --loopback-override",
            rec.meta.name
        );
        return Ok("http:127.0.0.1".into());
    }
    Ok(expected_target)
}

struct StoreKillSwitchGate {
    store: Arc<SqliteStore>,
    verifier: KillSwitchVerifier,
    min_seq: AtomicU64,
}

impl StoreKillSwitchGate {
    fn open(
        store: Arc<SqliteStore>,
        verifier: KillSwitchVerifier,
        now: DateTime<Utc>,
    ) -> Result<Self> {
        let initial = store
            .get_killswitch()?
            .context("signed kill-switch state is missing from vault (fail closed)")?;
        let _effective_level = verifier
            .verify(&initial, initial.payload.seq, now)
            .context("stored kill-switch failed signature verification (fail closed)")?;
        Ok(Self {
            store,
            verifier,
            min_seq: AtomicU64::new(initial.payload.seq),
        })
    }
}

impl KillSwitchGate for StoreKillSwitchGate {
    fn check_operation(&self, op: &PackOperation, now: DateTime<Utc>) -> Result<(), McpError> {
        let Ok(Some(signed)) = self.store.get_killswitch() else {
            return Err(McpError::KillSwitchActive);
        };
        let min_seq = self.min_seq.load(Ordering::Acquire);
        let effective_level = self
            .verifier
            .verify(&signed, min_seq, now)
            .map_err(|_| McpError::KillSwitchActive)?;
        self.min_seq.fetch_max(signed.payload.seq, Ordering::AcqRel);
        let action = if op.risk_class == PackRiskClass::ReadOnly
            && matches!(op.method.as_str(), "GET" | "HEAD")
        {
            Action::CapabilityCallRead
        } else {
            Action::CapabilityCallWrite
        };
        check_action_allowed(effective_level, action).map_err(|_| McpError::KillSwitchActive)
    }
}

struct StoreQuotaGate {
    store: Arc<SqliteStore>,
}

impl QuotaGate for StoreQuotaGate {
    fn claim(&self, req: &QuotaClaimRequest<'_>) -> Result<(), McpError> {
        self.store
            .claim_lease_quota(&LeaseQuotaClaim {
                lease_id: req.lease_id,
                operation: req.operation,
                resource: req.resource,
                max_calls: req.max_calls,
                window: req.max_calls_per_window.map(|w| (w.limit, w.window_secs)),
                max_spend_cents: req.max_spend_cents,
                spend_cents: req.spend_cents,
                now: req.now,
            })
            .map(|_| ())
            .map_err(|err| match err {
                CasemateError::QuotaExceeded(msg) => McpError::QuotaExceeded(msg),
                _ => McpError::OperationDenied("durable quota check failed".into()),
            })
    }

    fn check_available(&self, req: &QuotaClaimRequest<'_>) -> Result<(), McpError> {
        self.store
            .check_lease_quota(&LeaseQuotaClaim {
                lease_id: req.lease_id,
                operation: req.operation,
                resource: req.resource,
                max_calls: req.max_calls,
                window: req.max_calls_per_window.map(|w| (w.limit, w.window_secs)),
                max_spend_cents: req.max_spend_cents,
                spend_cents: req.spend_cents,
                now: req.now,
            })
            .map_err(|err| match err {
                CasemateError::QuotaExceeded(msg) => McpError::QuotaExceeded(msg),
                _ => McpError::OperationDenied("durable quota check failed".into()),
            })
    }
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

const MAX_STEP_UP_FILE_BYTES: u64 = 16 * 1024;

/// Step-up approval verifier for `casemate mcp serve`.
/// Defaults to fail-closed (`FailClosed`) unless `--approval-dir` is explicitly configured.
enum CliStepUpApprover {
    FailClosed,
    ApprovalDir(Box<FileDirStepUpApprover>),
}

struct FileDirStepUpApprover {
    dir: PathBuf,
    owner_pubkey: VerifyingKey,
    timeout_secs: u64,
    tenant: String,
    store: Option<Arc<SqliteStore>>,
    consumed_jtis: Mutex<HashSet<String>>,
}

impl FileDirStepUpApprover {
    fn new(
        dir: PathBuf,
        owner_pubkey: VerifyingKey,
        timeout_secs: u64,
        tenant: String,
        store: Option<Arc<SqliteStore>>,
    ) -> Result<Self> {
        let meta = fs::symlink_metadata(&dir).with_context(|| {
            format!("approval directory {} does not exist", dir.display())
        })?;
        ensure!(
            meta.is_dir() && !is_reparse_point(&meta),
            "approval directory {} must be a real directory (not a symlink or junction)",
            dir.display()
        );
        Ok(Self {
            dir,
            owner_pubkey,
            timeout_secs,
            tenant,
            store,
            consumed_jtis: Mutex::new(HashSet::new()),
        })
    }

    fn try_consume_once(&self, digest: &ApprovalDigest, now: DateTime<Utc>) -> Result<bool, LeaseError> {
        struct ClaimCleanup {
            claimed: PathBuf,
            original: PathBuf,
            restore_on_drop: bool,
        }
        impl Drop for ClaimCleanup {
            fn drop(&mut self) {
                if self.restore_on_drop {
                    // Atomic no-clobber restore: `hard_link` fails with `AlreadyExists` if a
                    // newer approval was written to `original`, never overwriting it.
                    match fs::hard_link(&self.claimed, &self.original) {
                        Ok(()) => {
                            let _ = fs::remove_file(&self.claimed);
                        }
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                            let _ = fs::remove_file(&self.claimed);
                        }
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                claimed = %self.claimed.display(),
                                original = %self.original.display(),
                                "failed to restore transiently unreadable step-up approval; preserving claimed file"
                            );
                        }
                    }
                    return;
                }
                let _ = fs::remove_file(&self.claimed);
            }
        }
        fn is_transient_io_err(e: &io::Error) -> bool {
            matches!(
                e.kind(),
                io::ErrorKind::Interrupted
                    | io::ErrorKind::WouldBlock
                    | io::ErrorKind::PermissionDenied
            ) || matches!(e.raw_os_error(), Some(32 | 33))
        }

        if !is_valid_sha256_hex(&digest.sha256_hex) {
            return Ok(false);
        }
        let dir_meta = match fs::symlink_metadata(&self.dir) {
            Ok(m) if m.is_dir() && !is_reparse_point(&m) => m,
            _ => return Ok(false),
        };
        let _ = dir_meta;
        let path = self.dir.join(format!("{}.approval.json", digest.sha256_hex));
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => return Ok(false),
        };
        if !meta.is_file() || is_reparse_point(&meta) || meta.len() > MAX_STEP_UP_FILE_BYTES {
            return Ok(false);
        }
        // Atomically claim the approval file under a unique name so concurrent waiters never
        // double-read it and cleanup never deletes a newly published approval for the same digest.
        let claimed = self
            .dir
            .join(format!(".casemate-claim-{}.tmp", uuid::Uuid::new_v4()));
        if fs::rename(&path, &claimed).is_err() {
            return Ok(false);
        }
        let mut cleanup = ClaimCleanup {
            claimed: claimed.clone(),
            original: path,
            restore_on_drop: false,
        };

        let file = match fs::File::open(&claimed) {
            Ok(f) => f,
            Err(e) => {
                cleanup.restore_on_drop = is_transient_io_err(&e);
                return Ok(false);
            }
        };
        let fmeta = match file.metadata() {
            Ok(m) => m,
            Err(e) => {
                cleanup.restore_on_drop = is_transient_io_err(&e);
                return Ok(false);
            }
        };
        if !fmeta.is_file() || is_reparse_point(&fmeta) || fmeta.len() > MAX_STEP_UP_FILE_BYTES {
            return Ok(false);
        }
        let mut buf = Vec::with_capacity(fmeta.len() as usize);
        match file.take(MAX_STEP_UP_FILE_BYTES + 1).read_to_end(&mut buf) {
            Ok(_) => {}
            Err(e) => {
                cleanup.restore_on_drop = is_transient_io_err(&e);
                return Ok(false);
            }
        }
        if buf.len() as u64 > MAX_STEP_UP_FILE_BYTES {
            return Ok(false);
        }
        let Ok(text) = std::str::from_utf8(&buf) else {
            return Ok(false);
        };
        let Ok(val) = parse_json_no_duplicates(text) else {
            return Ok(false);
        };
        let Ok(approval) = serde_json::from_value::<SignedStepUpApproval>(val) else {
            return Ok(false);
        };
        if approval.verify(&self.owner_pubkey, digest, now).is_err() {
            return Ok(false);
        }
        {
            let mut seen = self
                .consumed_jtis
                .lock()
                .map_err(|_| LeaseError::Custody)?;
            if seen.contains(&approval.payload.jti) {
                return Ok(false);
            }
            if let Some(store) = &self.store {
                if store
                    .consume_jti(
                        &approval.payload.jti,
                        &self.tenant,
                        Action::CapabilityCallWrite,
                        &approval.payload.digest_sha256,
                        now,
                        approval.payload.expires_at,
                    )
                    .is_err()
                {
                    return Ok(false);
                }
            }
            seen.insert(approval.payload.jti.clone());
        }
        Ok(true)
    }
}

impl ApprovalVerifier for CliStepUpApprover {
    fn verify_approval(&self, digest: &ApprovalDigest) -> Result<bool, LeaseError> {
        match self {
            CliStepUpApprover::FailClosed => Ok(false),
            CliStepUpApprover::ApprovalDir(inner) => {
                let deadline = std::time::Instant::now()
                    + std::time::Duration::from_secs(inner.timeout_secs);
                loop {
                    if inner.try_consume_once(digest, Utc::now())? {
                        return Ok(true);
                    }
                    if std::time::Instant::now() >= deadline {
                        return Ok(false);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
    }
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_file_name(format!(".casemate-{}.tmp", uuid::Uuid::new_v4()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    let res = (|| -> Result<()> {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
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
            let parsed: LeaseSpec = parse_json_strict(&raw, "invalid LeaseSpec JSON")?;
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
            let parsed: LeaseSpec = parse_json_strict(&raw, "invalid LeaseSpec JSON")?;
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
            max_calls_per_window_limit,
            max_calls_per_window_secs,
            max_spend_cents_cap,
            ttl_secs,
            delegable,
            out,
        } => {
            let raw = fs::read_to_string(&lease)
                .with_context(|| format!("failed to read {}", lease.display()))?;
            let parent: SignedLease = parse_json_strict(&raw, "invalid SignedLease JSON")?;
            let signing_key = load_signing_key(&holder_key)?;
            let next_holder = parse_verifying_key(&next_holder_pubkey_b64)?;
            let expires_at_cap = match ttl_secs {
                Some(s) => {
                    ensure!(s > 0, "ttl_secs must be positive");
                    let delta = TimeDelta::try_seconds(s)
                        .ok_or_else(|| anyhow::anyhow!("ttl_secs out of range"))?;
                    Some(
                        Utc::now()
                            .checked_add_signed(delta)
                            .ok_or_else(|| anyhow::anyhow!("expires_at_cap timestamp overflow"))?,
                    )
                }
                None => None,
            };
            let max_calls_per_window_cap = match (max_calls_per_window_limit, max_calls_per_window_secs) {
                (Some(limit), Some(window_secs)) => Some(CallWindowQuota { limit, window_secs }),
                (None, None) => None,
                _ => bail!("provide both --max-calls-per-window-limit and --max-calls-per-window-secs"),
            };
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
                max_calls_per_window_cap,
                max_spend_cents_cap,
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
            let signed: SignedLease = parse_json_strict(&raw, "invalid SignedLease JSON")?;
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
        LeaseCmd::ApproveStepUp {
            digest,
            owner_key,
            out,
            approval_dir,
            ttl_secs,
        } => {
            ensure!(
                is_valid_sha256_hex(&digest),
                "digest must be a 64-character lowercase SHA-256 hex string"
            );
            let signing_key = load_signing_key(&owner_key)?;
            let now = Utc::now();
            let signed = SignedStepUpApproval::sign(&digest, &signing_key, ttl_secs, now)?;
            let dest = match (out, approval_dir) {
                (Some(p), None) => p,
                (None, Some(dir)) => {
                    let meta = fs::symlink_metadata(&dir).with_context(|| {
                        format!("approval directory {} does not exist", dir.display())
                    })?;
                    ensure!(
                        meta.is_dir() && !is_reparse_point(&meta),
                        "approval directory {} must be a real directory (not a symlink or junction)",
                        dir.display()
                    );
                    dir.join(format!("{digest}.approval.json"))
                }
                _ => bail!("provide either --out or --approval-dir"),
            };
            let json_bytes = serde_json::to_vec_pretty(&signed)?;
            write_file_atomic(&dest, &json_bytes)?;
            print_json(&json!({
                "approved": true,
                "jti": signed.payload.jti,
                "digest_sha256": signed.payload.digest_sha256,
                "expires_at": signed.payload.expires_at,
                "out": dest.display().to_string(),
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

pub fn mcp(opts: &Options, cmd: McpCmd) -> Result<()> {
    match cmd {
        McpCmd::Serve {
            pack,
            lease,
            owner_pubkey_b64,
            owner_pubkey_file,
            daemon_key,
            canary_key,
            secret,
            tenant,
            vault,
            secret_env,
            enforce_killswitch,
            enforce_quotas,
            oauth2_refresh,
            approval_dir,
            approval_timeout_secs,
            receipts_file,
            checkpoint_file,
            loopback_override,
        } => {
            let now = Utc::now();
            let loaded_pack = load_pack(&pack)?;
            loaded_pack.validate(&loaded_pack.origin)?;
            let lease_raw = fs::read_to_string(&lease)
                .with_context(|| format!("failed to read {}", lease.display()))?;
            let signed_lease: SignedLease =
                parse_json_strict(&lease_raw, "invalid SignedLease JSON")?;
            let owner_key = resolve_owner_verifying_key(
                owner_pubkey_b64.as_deref(),
                owner_pubkey_file.as_deref(),
            )?;
            let effective = signed_lease.verify(&owner_key, now)?;
            let daemon_signing_key = load_signing_key(&daemon_key)?;
            let canary = canary_key.as_deref().map(crate::canary::load_issuer).transpose()?;
            let vault_custody = secret.is_some();

            let (executor, redactor, kill_switch, quota_gate, approval_store, approval_tenant) =
                if let Some(secret_name_raw) = secret {
                    let tenant = validate_slug(&tenant, "tenant")?;
                    let vault = validate_slug(&vault, "vault")?;
                    let secret_name = SecretName::parse(&secret_name_raw)?;
                    ensure!(
                        fs::symlink_metadata(&opts.db).is_ok_and(|m| m.is_file()),
                        "vault database {} does not exist or is not a regular file",
                        opts.db.display()
                    );
                    let keyring = Arc::new(keys::vault_keyring(opts)?);
                    let ks_verifier = keys::killswitch_verifier(opts)?;
                    let store = Arc::new(SqliteStore::open(&opts.db)?);
                    store.assert_audit_chain_valid()?;
                    let gate = StoreKillSwitchGate::open(store.clone(), ks_verifier, now)?;

                    let rec = store.get_secret_record(&tenant, &vault, secret_name.as_str())?;
                    let bound_target = verify_secret_origin_binding(
                        &rec,
                        &loaded_pack,
                        loopback_override.as_deref(),
                    )?;

                    let owner = SecretOwner {
                        tenant: &rec.meta.tenant,
                        vault: &rec.meta.vault,
                        name: &rec.meta.name,
                        version: rec.meta.version,
                    };
                    let decrypted_bytes = keyring.decrypt(&owner, &rec.ciphertext)?;
                    let text = std::str::from_utf8(decrypted_bytes.expose_bytes())
                        .map_err(|_| anyhow::anyhow!("vault secret is not valid UTF-8"))?;
                    let cred = SecretString::new(text.to_owned());
                    drop(decrypted_bytes);

                    let (mut exec, redactor) = if oauth2_refresh {
                        let oauth_rec = OAuth2TokenRecord::from_secret_json(&cred)?;
                        let (_token_url, token_host) =
                            oauth_rec.validated_token_host(loopback_override.is_some())?;
                        let expected_token_target = format!("http:{token_host}");
                        ensure!(
                            rec.meta
                                .allowed_targets
                                .iter()
                                .any(|t| t == &expected_token_target),
                            "OAuth2 token_url host '{}' is not pinned in vault secret '{}' allowed_targets",
                            expected_token_target,
                            rec.meta.name
                        );
                        let persist_store = store.clone();
                        let persist_ring = keyring.clone();
                        let p_tenant = rec.meta.tenant.clone();
                        let p_vault = rec.meta.vault.clone();
                        let p_name = rec.meta.name.clone();
                        let expected_version = Arc::new(AtomicU64::new(rec.meta.version));

                        let reload_store = store.clone();
                        let reload_ring = keyring.clone();
                        let r_tenant = rec.meta.tenant.clone();
                        let r_vault = rec.meta.vault.clone();
                        let r_name = rec.meta.name.clone();
                        let r_expected_version = expected_version.clone();
                        let r_pack = loaded_pack.clone();
                        let r_loopback = loopback_override.clone();
                        let allow_loopback_flag = loopback_override.is_some();

                        let reload_fn: OAuth2ReloadFn = Box::new(move || {
                            let current = reload_store
                                .get_secret_record(&r_tenant, &r_vault, &r_name)
                                .map_err(|_| {
                                    McpError::OperationDenied(
                                        "failed to reload oauth2 secret from vault".into(),
                                    )
                                })?;
                            let expected = r_expected_version.load(Ordering::Acquire);
                            if current.meta.version <= expected {
                                return Ok(None);
                            }
                            verify_secret_origin_binding(
                                &current,
                                &r_pack,
                                r_loopback.as_deref(),
                            )
                            .map_err(|_| {
                                McpError::OperationDenied(
                                    "reloaded oauth2 secret failed origin pin check".into(),
                                )
                            })?;
                            let owner = SecretOwner {
                                tenant: &current.meta.tenant,
                                vault: &current.meta.vault,
                                name: &current.meta.name,
                                version: current.meta.version,
                            };
                            let decrypted = reload_ring
                                .decrypt(&owner, &current.ciphertext)
                                .map_err(|_| {
                                    McpError::OperationDenied(
                                        "failed to decrypt reloaded oauth2 secret".into(),
                                    )
                                })?;
                            let text = std::str::from_utf8(decrypted.expose_bytes()).map_err(|_| {
                                McpError::OperationDenied(
                                    "reloaded oauth2 secret is not valid UTF-8".into(),
                                )
                            })?;
                            let reloaded =
                                OAuth2TokenRecord::from_secret_json(&SecretString::new(text.to_owned()))?;
                            let (_u, thost) = reloaded.validated_token_host(allow_loopback_flag)?;
                            let expected_token_target = format!("http:{thost}");
                            if !current
                                .meta
                                .allowed_targets
                                .iter()
                                .any(|t| t == &expected_token_target)
                            {
                                return Err(McpError::OperationDenied(
                                    "reloaded oauth2 token_url host is not pinned".into(),
                                ));
                            }
                            r_expected_version.store(current.meta.version, Ordering::Release);
                            Ok(Some(reloaded))
                        });

                        // Scope the OAuth2 refresh lock per (tenant, vault, secret_name) so
                        // independent credentials never serialize behind each other, and align
                        // the lock wait budget (25s) above the 20s upstream refresh timeout.
                        let cred_tag = canonical_sha256_hex(&json!([
                            &rec.meta.tenant,
                            &rec.meta.vault,
                            &rec.meta.name
                        ]))?;
                        let mut lock_os = opts.db.as_os_str().to_owned();
                        lock_os.push(format!(".oauth2.{}.lock", &cred_tag[..16]));
                        let oauth_lock_path = PathBuf::from(lock_os);
                        let lock_fn: OAuth2LockFn = Box::new(move || {
                            let file = fs::OpenOptions::new()
                                .read(true)
                                .write(true)
                                .create(true)
                                .truncate(false)
                                .open(&oauth_lock_path)
                                .map_err(|_| {
                                    McpError::OperationDenied(
                                        "failed to open oauth2 cross-process lock".into(),
                                    )
                                })?;
                            let deadline =
                                std::time::Instant::now() + std::time::Duration::from_secs(25);
                            loop {
                                match file.try_lock() {
                                    Ok(()) => return Ok(Box::new(file) as OAuth2LockGuard),
                                    Err(_) if std::time::Instant::now() < deadline => {
                                        std::thread::sleep(std::time::Duration::from_millis(20));
                                    }
                                    Err(_) => {
                                        return Err(McpError::OperationDenied(
                                            "timed out waiting for oauth2 refresh lock".into(),
                                        ));
                                    }
                                }
                            }
                        });

                        let persist_fn: OAuth2PersistFn = Box::new(move |new_json: &SecretString| {
                            let current = persist_store
                                .get_secret_record(&p_tenant, &p_vault, &p_name)
                                .map_err(|_| {
                                    McpError::OperationDenied(
                                        "failed to load oauth2 secret for rotation".into(),
                                    )
                                })?;
                            let expected = expected_version.load(Ordering::Acquire);
                            if current.meta.version != expected {
                                return Err(McpError::OperationDenied(
                                    "vault oauth2 secret was concurrently replaced".into(),
                                ));
                            }
                            let next_version = expected.saturating_add(1);
                            let plain = SecretBytes::new(new_json.as_bytes().to_vec());
                            let next_owner = SecretOwner {
                                tenant: &p_tenant,
                                vault: &p_vault,
                                name: &p_name,
                                version: next_version,
                            };
                            let ciphertext =
                                persist_ring.encrypt(&next_owner, &plain).map_err(|_| {
                                    McpError::OperationDenied(
                                        "failed to encrypt rotated oauth2 secret".into(),
                                    )
                                })?;
                            let fingerprint = persist_ring.fingerprint(&plain).map_err(|_| {
                                McpError::OperationDenied(
                                    "failed to fingerprint rotated oauth2 secret".into(),
                                )
                            })?;
                            let mut updated = current;
                            updated.meta.version = next_version;
                            updated.meta.fingerprint = fingerprint;
                            updated.meta.rotated_at = Utc::now();
                            updated.ciphertext = ciphertext;
                            persist_store.upsert_secret(&updated, true).map_err(|_| {
                                McpError::OperationDenied(
                                    "failed to persist rotated oauth2 secret".into(),
                                )
                            })?;
                            expected_version.store(next_version, Ordering::Release);
                            Ok(())
                        });
                        let mgr = Arc::new(
                            OAuth2CredentialManager::new(
                                oauth_rec,
                                loopback_override.is_some(),
                                Some(persist_fn),
                            )?
                            .with_coordination(Some(reload_fn), Some(lock_fn)),
                        );
                        let red_secrets = mgr.redaction_secrets();
                        let refs: Vec<&SecretString> = red_secrets.iter().collect();
                        let redactor = Redactor::from_secrets(&refs);
                        let exec = HttpPackExecutor::with_oauth2(
                            loaded_pack.origin.clone(),
                            loaded_pack.auth_placement.clone(),
                            mgr,
                        );
                        (exec, redactor)
                    } else {
                        let redactor = Redactor::from_secrets(&[&cred]);
                        let exec = HttpPackExecutor::new(
                            loaded_pack.origin.clone(),
                            loaded_pack.auth_placement.clone(),
                            cred,
                        );
                        (exec, redactor)
                    };
                    exec.loopback_override = loopback_override;

                    store.append_audit(
                        &NewAuditEvent {
                            actor_id: format!("mcp:{}", effective.spec().principal),
                            tenant: rec.meta.tenant.clone(),
                            action: "mcp_session_open".into(),
                            target: bound_target,
                            secret_names: vec![rec.meta.name.clone()],
                            secret_fingerprints: vec![rec.meta.fingerprint.clone()],
                            jti: None,
                            outcome: "ok".into(),
                            detail: format!(
                                "pack={} lease_id={} vault={} oauth2_refresh={}",
                                loaded_pack.id,
                                effective.spec().lease_id,
                                rec.meta.vault,
                                oauth2_refresh
                            ),
                        },
                        now,
                    )?;
                    let q_gate = StoreQuotaGate {
                        store: store.clone(),
                    };
                    (
                        exec,
                        redactor,
                        Some(Box::new(gate) as Box<dyn KillSwitchGate>),
                        Some(Box::new(q_gate) as Box<dyn QuotaGate>),
                        Some(store),
                        rec.meta.tenant,
                    )
                } else if let Some(env_name) = secret_env {
                    let raw_secret = std::env::var(&env_name)
                        .with_context(|| format!("environment variable {env_name} is not set"))?;
                    let store = if enforce_killswitch || enforce_quotas {
                        ensure!(
                            fs::symlink_metadata(&opts.db).is_ok_and(|m| m.is_file()),
                            "vault database {} does not exist or is not a regular file",
                            opts.db.display()
                        );
                        let store = Arc::new(SqliteStore::open(&opts.db)?);
                        store.assert_audit_chain_valid()?;
                        Some(store)
                    } else {
                        None
                    };
                    let gate = if enforce_killswitch {
                        let ks_verifier = keys::killswitch_verifier(opts)?;
                        Some(Box::new(StoreKillSwitchGate::open(
                            store.as_ref().expect("store opened").clone(),
                            ks_verifier,
                            now,
                        )?) as Box<dyn KillSwitchGate>)
                    } else {
                        None
                    };
                    let q_gate = if enforce_quotas {
                        Some(Box::new(StoreQuotaGate {
                            store: store.as_ref().expect("store opened").clone(),
                        }) as Box<dyn QuotaGate>)
                    } else {
                        None
                    };
                    let cred = SecretString::new(raw_secret);
                    let redactor = Redactor::from_secrets(&[&cred]);
                    let mut exec = HttpPackExecutor::new(
                        loaded_pack.origin.clone(),
                        loaded_pack.auth_placement.clone(),
                        cred,
                    );
                    exec.loopback_override = loopback_override;
                    (exec, redactor, gate, q_gate, store, "default".to_owned())
                } else {
                    bail!("either --secret (vault custody) or --secret-env must be specified");
                };

            let canary_guard = canary.map(|issuer| {
                let vault = approval_store.as_ref().filter(|_| vault_custody);
                crate::canary::guard(issuer, vault)
            });
            let approver = match approval_dir {
                Some(dir) => CliStepUpApprover::ApprovalDir(Box::new(FileDirStepUpApprover::new(
                    dir,
                    owner_key,
                    approval_timeout_secs,
                    approval_tenant,
                    approval_store,
                )?)),
                None => CliStepUpApprover::FailClosed,
            };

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
                approver,
                redactor: Some(redactor),
                kill_switch,
                quota_gate,
                canary_guard,
            };

            let stdin = io::stdin();
            let stdout = io::stdout();
            let receipts_path = receipts_file.as_deref();
            let checkpoint_path = checkpoint_file.as_deref();
            let mut persisted_any = false;
            server.serve_stdio_with_receipt_hook(stdin.lock(), stdout.lock(), |receipt, journal| {
                if let Some(r_path) = receipts_path {
                    PersistentReceiptStore::append_to_file(r_path, receipt)?;
                }
                if let Some(cp_path) = checkpoint_path {
                    let cp = journal.checkpoint();
                    PersistentReceiptStore::write_checkpoint(cp_path, &cp)?;
                }
                persisted_any = true;
                Ok(())
            })?;

            // If no calls occurred in this session, still persist the checkpoint if requested.
            if !persisted_any {
                if let Some(cp_path) = checkpoint_path {
                    let cp = server.journal.checkpoint();
                    PersistentReceiptStore::write_checkpoint(cp_path, &cp)?;
                }
            }
            Ok(())
        }
    }
}

pub fn key(cmd: KeyCmd) -> Result<()> {
    match cmd {
        KeyCmd::Generate {
            out,
            pub_out,
            force,
        } => keys::generate_signing_key(&out, pub_out.as_deref(), force),
        KeyCmd::Pubkey { key } => keys::print_pubkey(&key),
    }
}

pub struct DoctorArgs {
    pub packs: Vec<String>,
    pub lease: Option<PathBuf>,
    pub owner_pubkey_b64: Option<String>,
    pub owner_pubkey_file: Option<PathBuf>,
    pub secret: Option<String>,
    pub tenant: String,
    pub vault: String,
    pub receipts: Option<PathBuf>,
    pub checkpoint: Option<PathBuf>,
    pub daemon_pubkey_b64: Option<String>,
}

pub fn doctor(opts: &Options, args: DoctorArgs) -> Result<()> {
    let now = Utc::now();
    let mut checks: Vec<Value> = Vec::new();
    let mut all_ok = true;

    let mut record = |name: &str, ok: bool, detail: Value| {
        if !ok {
            all_ok = false;
        }
        checks.push(json!({
            "name": name,
            "ok": ok,
            "detail": detail,
        }));
    };

    // 1. Private key files (ACL + cryptographic validity) & public keys in --keys-dir
    {
        let master_path = opts.keys_dir.join("master.key");
        let res = keys::read_private_key(&master_path)
            .and_then(|s| Ok(VaultKeyring::from_base64(s.expose().trim(), None)?));
        match res {
            Ok(ring) => record(
                "key:master.key",
                true,
                json!({
                    "path": master_path.display().to_string(),
                    "acl": "owner_only",
                    "key_id": ring.primary_key_id(),
                }),
            ),
            Err(err) => record(
                "key:master.key",
                false,
                json!({ "path": master_path.display().to_string(), "error": err.to_string() }),
            ),
        }
    }
    // Also validate the effective runtime VaultKeyring (honoring CASEMATE_MASTER_KEY_B64
    // and CASEMATE_MASTER_KEY_OLD_B64 env overrides) without decrypting any stored secret.
    match keys::vault_keyring(opts) {
        Ok(ring) => record(
            "runtime_vault_keyring",
            true,
            json!({ "primary_key_id": ring.primary_key_id() }),
        ),
        Err(err) => record(
            "runtime_vault_keyring",
            false,
            json!({ "error": err.to_string() }),
        ),
    }
    {
        let pepper_path = opts.keys_dir.join("token_pepper.key");
        let res = keys::read_private_key(&pepper_path)
            .and_then(|s| Ok(TokenPepperRing::from_base64(s.expose().trim(), None)?));
        match res {
            Ok(_) => record(
                "key:token_pepper.key",
                true,
                json!({ "path": pepper_path.display().to_string(), "acl": "owner_only" }),
            ),
            Err(err) => record(
                "key:token_pepper.key",
                false,
                json!({ "path": pepper_path.display().to_string(), "error": err.to_string() }),
            ),
        }
    }
    match keys::runtime_token_pepper_ring(opts) {
        Ok(_) => record("runtime_token_pepper_ring", true, json!({ "ok": true })),
        Err(err) => record(
            "runtime_token_pepper_ring",
            false,
            json!({ "error": err.to_string() }),
        ),
    }
    match keys::runtime_approver_ring(opts) {
        Ok(_) => record("runtime_approver_ring", true, json!({ "ok": true })),
        Err(err) => record(
            "runtime_approver_ring",
            false,
            json!({ "error": err.to_string() }),
        ),
    }
    for (priv_name, pub_name) in [
        ("approver.ed25519", "approver.pub"),
        ("killswitch.ed25519", "killswitch.pub"),
    ] {
        let priv_path = opts.keys_dir.join(priv_name);
        let pub_path = opts.keys_dir.join(pub_name);
        let priv_res = keys::signing_key(&priv_path);
        match &priv_res {
            Ok(_) => record(
                &format!("key:{priv_name}"),
                true,
                json!({ "path": priv_path.display().to_string(), "acl": "owner_only" }),
            ),
            Err(err) => record(
                &format!("key:{priv_name}"),
                false,
                json!({ "path": priv_path.display().to_string(), "error": err.to_string() }),
            ),
        }
        let pub_res = keys::read_public_key(&pub_path).and_then(|s| parse_verifying_key(s.expose()));
        match (&priv_res, pub_res) {
            (Ok(sk), Ok(vk)) => {
                let matches = sk.verifying_key() == vk;
                record(
                    &format!("pubkey:{pub_name}"),
                    matches,
                    if matches {
                        json!({ "path": pub_path.display().to_string(), "matches_private": true })
                    } else {
                        json!({
                            "path": pub_path.display().to_string(),
                            "error": format!("{pub_name} does not match {priv_name}")
                        })
                    },
                );
            }
            (Err(_), Ok(_)) => record(
                &format!("pubkey:{pub_name}"),
                true,
                json!({ "path": pub_path.display().to_string() }),
            ),
            (_, Err(err)) => record(
                &format!("pubkey:{pub_name}"),
                false,
                json!({ "path": pub_path.display().to_string(), "error": err.to_string() }),
            ),
        }
    }

    // 2. Vault database, audit chain, and signed kill switch
    let mut opened_store: Option<SqliteStore> = None;
    if fs::symlink_metadata(&opts.db).is_ok_and(|m| m.is_file()) {
        match SqliteStore::open(&opts.db) {
            Ok(store) => {
                match store.verify_audit_chain() {
                    Ok(report) => record(
                        "vault_audit_chain",
                        report.valid,
                        json!({
                            "db": opts.db.display().to_string(),
                            "entries_checked": report.entries_checked,
                            "head_hash": report.head_hash,
                            "first_corrupt_id": report.first_corrupt_id,
                        }),
                    ),
                    Err(err) => record(
                        "vault_audit_chain",
                        false,
                        json!({ "error": err.to_string() }),
                    ),
                }
                match keys::killswitch_verifier(opts) {
                    Ok(verifier) => match store.get_killswitch() {
                        Ok(Some(signed)) => {
                            match verifier.verify(&signed, signed.payload.seq, now) {
                                Ok(effective_level) => record(
                                    "vault_killswitch",
                                    effective_level == 0,
                                    json!({
                                        "effective_level": effective_level,
                                        "payload_level": signed.payload.level,
                                        "seq": signed.payload.seq,
                                        "reason": signed.payload.reason,
                                    }),
                                ),
                                Err(err) => record(
                                    "vault_killswitch",
                                    false,
                                    json!({ "error": err.to_string() }),
                                ),
                            }
                        }
                        Ok(None) => record(
                            "vault_killswitch",
                            false,
                            json!({ "error": "killswitch_state row is missing (fail closed)" }),
                        ),
                        Err(err) => record(
                            "vault_killswitch",
                            false,
                            json!({ "error": err.to_string() }),
                        ),
                    },
                    Err(err) => record(
                        "vault_killswitch",
                        false,
                        json!({ "error": err.to_string() }),
                    ),
                }
                opened_store = Some(store);
            }
            Err(err) => record(
                "vault_db",
                false,
                json!({ "db": opts.db.display().to_string(), "error": err.to_string() }),
            ),
        }
    } else {
        record(
            "vault_db",
            false,
            json!({ "db": opts.db.display().to_string(), "error": "vault database does not exist" }),
        );
    }

    // 3. Optional capability packs validation
    let mut validated_packs: Vec<CapabilityPack> = Vec::new();
    for pack_arg in &args.packs {
        match load_pack(pack_arg).and_then(|p| {
            p.validate(&p.origin)?;
            Ok(p)
        }) {
            Ok(p) => {
                record(
                    &format!("pack:{}", p.id),
                    true,
                    json!({
                        "origin": p.origin,
                        "version": p.version,
                        "operations_count": p.operations.len(),
                    }),
                );
                validated_packs.push(p);
            }
            Err(err) => record(
                &format!("pack:{pack_arg}"),
                false,
                json!({ "error": err.to_string() }),
            ),
        }
    }

    // 4. Optional secret metadata & pack origin-pin check (never decrypts!)
    if let Some(secret_name) = &args.secret {
        if let Some(store) = &opened_store {
            match (
                validate_slug(&args.tenant, "tenant"),
                validate_slug(&args.vault, "vault"),
                SecretName::parse(secret_name),
            ) {
                (Ok(t), Ok(v), Ok(sn)) => match store.get_secret_record(&t, &v, sn.as_str()) {
                    Ok(rec) => {
                        let pin_ok = destination_pin_hash(&rec.meta.allowed_targets)
                            == rec.destination_pin_hash;
                        record(
                            &format!("secret_meta:{}", rec.meta.name),
                            pin_ok,
                            json!({
                                "tenant": rec.meta.tenant,
                                "vault": rec.meta.vault,
                                "version": rec.meta.version,
                                "fingerprint": rec.meta.fingerprint,
                                "allowed_targets": rec.meta.allowed_targets,
                                "destination_pin_valid": pin_ok,
                            }),
                        );
                        for p in &validated_packs {
                            match verify_secret_origin_binding(&rec, p, None) {
                                Ok(target) => record(
                                    &format!("secret_origin_pin:{}:{}", rec.meta.name, p.id),
                                    true,
                                    json!({ "bound_target": target, "origin": p.origin }),
                                ),
                                Err(err) => record(
                                    &format!("secret_origin_pin:{}:{}", rec.meta.name, p.id),
                                    false,
                                    json!({ "error": err.to_string() }),
                                ),
                            }
                        }
                    }
                    Err(err) => record(
                        &format!("secret_meta:{secret_name}"),
                        false,
                        json!({ "error": err.to_string() }),
                    ),
                },
                _ => record(
                    &format!("secret_meta:{secret_name}"),
                    false,
                    json!({ "error": "invalid tenant, vault, or secret name" }),
                ),
            }
        } else {
            record(
                &format!("secret_meta:{secret_name}"),
                false,
                json!({ "error": "vault database unavailable" }),
            );
        }
    }

    // 5. Optional lease verification
    if let Some(lease_path) = &args.lease {
        let default_owner_pub = opts.keys_dir.join("approver.pub");
        let owner_key_res = match (
            args.owner_pubkey_b64.as_deref(),
            args.owner_pubkey_file.as_deref(),
        ) {
            (Some(b64), None) => parse_verifying_key(b64),
            (None, Some(path)) => keys::read_public_key(path)
                .and_then(|s| parse_verifying_key(s.expose())),
            (None, None) => keys::read_public_key(&default_owner_pub)
                .and_then(|s| parse_verifying_key(s.expose())),
            (Some(_), Some(_)) => bail!("conflicting owner pubkey flags"),
        };
        let lease_res = owner_key_res.and_then(|owner_key| {
            let raw = fs::read_to_string(lease_path)
                .with_context(|| format!("failed to read {}", lease_path.display()))?;
            let signed: SignedLease = parse_json_strict(&raw, "invalid SignedLease JSON")?;
            let effective = signed.verify(&owner_key, now)?;
            Ok(effective)
        });
        match lease_res {
            Ok(effective) => record(
                "lease",
                true,
                json!({
                    "lease_id": effective.spec().lease_id,
                    "principal": effective.spec().principal,
                    "delegation_depth": effective.delegation_depth(),
                    "expires_at": effective.spec().expires_at,
                }),
            ),
            Err(err) => record("lease", false, json!({ "error": err.to_string() })),
        }
    }

    // 6. Optional receipts & checkpoint verification
    if let Some(receipts_path) = &args.receipts {
        let res = (|| -> Result<(usize, bool)> {
            let daemon_b64 = args
                .daemon_pubkey_b64
                .as_deref()
                .context("--daemon-pubkey-b64 is required when verifying --receipts")?;
            let daemon_key = parse_verifying_key(daemon_b64)?;
            let raw = fs::read_to_string(receipts_path)
                .with_context(|| format!("failed to read {}", receipts_path.display()))?;
            let list: Vec<ActionReceipt> = if raw.trim_start().starts_with('[') {
                parse_json_strict(&raw, "invalid ActionReceipt[] JSON")?
            } else {
                PersistentReceiptStore::load_from_file(receipts_path)?
            };
            let cp = match &args.checkpoint {
                Some(path) => Some(PersistentReceiptStore::load_checkpoint(path)?),
                None => None,
            };
            verify_receipt_chain(&list, &daemon_key, cp.as_ref())?;
            Ok((list.len(), cp.is_some()))
        })();
        match res {
            Ok((count, cp_checked)) => record(
                "receipts",
                true,
                json!({
                    "receipts_verified": count,
                    "checkpoint_checked": cp_checked,
                }),
            ),
            Err(err) => record("receipts", false, json!({ "error": err.to_string() })),
        }
    }

    let custody = SameUidCustody::new([0u8; 32]);
    let win_desc = WindowsServiceDescriptor::default();
    print_json(&json!({
        "ok": all_ok,
        "platform": {
            "os": std::env::consts::OS,
            "active_assurance": format!("{:?}", custody.assurance_level()),
            "windows_service_account": win_desc.principal,
        },
        "checks": checks,
    }))?;
    ensure!(all_ok, "casemate doctor reported one or more failing checks");
    Ok(())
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
        ServiceCmd::SystemdScript {
            bin_path,
            data_dir,
            user,
            uninstall,
        } => {
            if uninstall {
                let scaffold =
                    crate::service_scaffold::SystemdServiceScaffold::for_uninstall(data_dir)?;
                println!("{}", scaffold.render_uninstall_sh());
            } else {
                let scaffold =
                    crate::service_scaffold::SystemdServiceScaffold::new(bin_path, data_dir, user)?;
                println!("{}", scaffold.render_install_sh());
            }
            Ok(())
        }
        ServiceCmd::LaunchdScript {
            bin_path,
            data_dir,
            user,
            uninstall,
        } => {
            if uninstall {
                let scaffold =
                    crate::service_scaffold::LaunchdServiceScaffold::for_uninstall(data_dir)?;
                println!("{}", scaffold.render_uninstall_sh());
            } else {
                let scaffold =
                    crate::service_scaffold::LaunchdServiceScaffold::new(bin_path, data_dir, user)?;
                println!("{}", scaffold.render_install_sh());
            }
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
                parse_json_strict(&raw, "invalid ActionReceipt[] JSON")?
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
