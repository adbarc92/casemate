//! Broker business logic. Every path that touches plaintext stays inside this module and
//! the adapters; only metadata, fingerprints, and redacted messages leave it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use casemate_adapters::{execute_http_capability, execute_target_sync, ResolvedTargetSecrets};
use casemate_core::{
    canonical_sha256_hex, validate_slug, Action, ApprovalSeal, AuditEntry, CasemateError,
    CanonicalHost, CanonicalPath, CapabilityRequest, CapabilityResponse, NewAuditEvent, Result,
    Role, SecretBytes, SecretMeta, SecretName, SecretString, SignedKillSwitch,
    StoredSecretRecord, SyncManifest, SyncPlanSummary, SyncTargetPlan, SyncTargetResult,
    SyncTargetSpec, TargetRef, TokenMeta,
};
use casemate_crypto::{
    check_action_allowed, destination_pin_hash, extract_token_id, ExpectedApproval, SecretOwner,
    MAX_KILLSWITCH_LEVEL,
};
use casemate_guard::{evaluate_policy, PolicyContext, Redactor};
use casemate_store::{AuditVerificationReport, StorageBackend};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

use crate::config::BrokerConfig;

pub const MAX_TOKEN_TTL_SECS: i64 = 90 * 24 * 3600;
pub const MAX_SYNC_TARGETS: usize = 64;
pub const DEFAULT_AUDIT_LIMIT: usize = 100;
pub const MAX_AUDIT_LIMIT: usize = 1000;
const SYNC_SCHEMES: &[&str] = &["cf-pages", "cf-worker", "fly"];
const MAX_AUDIT_DETAIL_CHARS: usize = 256;
/// Tenant label for broker-wide audit events (kill switch).
pub const GLOBAL_AUDIT_TENANT: &str = "*";

struct Inner {
    store: Arc<dyn StorageBackend>,
    config: BrokerConfig,
}

#[derive(Clone)]
pub struct BrokerState {
    inner: Arc<Inner>,
}

/// Token mint request. Admins may only mint inside their own tenant/vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenSpec {
    pub role: Role,
    pub tenant: String,
    pub vault: String,
    #[serde(default)]
    pub allowed_actions: Vec<Action>,
    #[serde(default)]
    pub allowed_targets: Vec<String>,
    pub ttl_secs: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthStatus {
    pub status: String,
    pub killswitch_level: u8,
    pub audit_valid: bool,
}

fn forbidden(msg: &str) -> CasemateError {
    CasemateError::Forbidden(msg.to_owned())
}

fn ensure_admin(actor: &TokenMeta) -> Result<()> {
    if actor.role != Role::Admin {
        return Err(forbidden("admin token required"));
    }
    Ok(())
}

fn ensure_permitted(actor: &TokenMeta, action: Action) -> Result<()> {
    if actor.role != Role::Admin && !actor.allowed_actions.contains(&action) {
        return Err(CasemateError::Forbidden(format!(
            "token may not perform '{}'",
            action.as_str()
        )));
    }
    Ok(())
}

fn ensure_scope(actor: &TokenMeta, tenant: &str, vault: &str) -> Result<()> {
    if actor.tenant != tenant || actor.vault != vault {
        return Err(forbidden("token is not scoped to this tenant/vault"));
    }
    Ok(())
}

fn validated_targets(raw: Vec<String>) -> Result<Vec<String>> {
    let mut set = BTreeSet::new();
    for t in raw {
        TargetRef::parse(&t)?;
        set.insert(t);
    }
    Ok(set.into_iter().collect())
}

fn truncate(s: &str) -> String {
    s.chars().take(MAX_AUDIT_DETAIL_CHARS).collect()
}

fn parse_seal_expiry(seal: &ApprovalSeal) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(&seal.payload.expires_at)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| CasemateError::ApprovalInvalid("expires_at is not RFC 3339".into()))
}

/// Vault secret names referenced by one target (auth + pushed), sorted and deduplicated.
fn target_secret_names(spec: &SyncTargetSpec) -> BTreeSet<String> {
    spec.auth_secrets
        .values()
        .chain(spec.secrets.values())
        .cloned()
        .collect()
}

fn validate_manifest(manifest: &SyncManifest) -> Result<Vec<TargetRef>> {
    if manifest.version != 1 {
        return Err(CasemateError::InvalidInput(
            "manifest version must be 1".into(),
        ));
    }
    if manifest.targets.is_empty() {
        return Err(CasemateError::InvalidInput(
            "manifest must list at least one target".into(),
        ));
    }
    if manifest.targets.len() > MAX_SYNC_TARGETS {
        return Err(CasemateError::InvalidInput(format!(
            "manifest may list at most {MAX_SYNC_TARGETS} targets"
        )));
    }
    validate_slug(&manifest.tenant, "tenant")?;
    validate_slug(&manifest.vault, "vault")?;
    let mut seen = BTreeSet::new();
    let mut targets = Vec::with_capacity(manifest.targets.len());
    for spec in &manifest.targets {
        let target = TargetRef::parse(&spec.target)?;
        if !SYNC_SCHEMES.contains(&target.scheme()) {
            return Err(CasemateError::Forbidden(format!(
                "target scheme '{}' does not support sync",
                target.scheme()
            )));
        }
        match target.scheme() {
            "cf-pages" => {
                if !matches!(spec.environment.as_str(), "production" | "preview") {
                    return Err(CasemateError::InvalidInput(format!(
                        "cf-pages target '{}' requires environment 'production' or 'preview'",
                        spec.target
                    )));
                }
            }
            "cf-worker" | "fly" => {
                if spec.environment != "production" {
                    return Err(CasemateError::InvalidInput(format!(
                        "{} target '{}' only supports environment 'production'",
                        target.scheme(),
                        spec.target
                    )));
                }
                if !spec.plain_vars.is_empty() {
                    return Err(CasemateError::InvalidInput(format!(
                        "{} target '{}' does not support plain_vars",
                        target.scheme(),
                        spec.target
                    )));
                }
            }
            _ => {}
        }
        if !seen.insert((spec.target.as_str(), spec.environment.as_str())) {
            return Err(CasemateError::InvalidInput(format!(
                "duplicate target '{}' environment '{}'",
                spec.target, spec.environment
            )));
        }
        for name in spec.auth_secrets.values().chain(spec.secrets.values()) {
            SecretName::parse(name)?;
        }
        if spec.plain_vars.keys().any(|k| k.is_empty()) {
            return Err(CasemateError::InvalidInput(
                "plain variable names must not be empty".into(),
            ));
        }
        targets.push(target);
    }
    Ok(targets)
}

fn failed_result(spec: &SyncTargetSpec, dry_run: bool, message: String) -> SyncTargetResult {
    SyncTargetResult {
        target: spec.target.clone(),
        environment: spec.environment.clone(),
        synced_secret_keys: Vec::new(),
        secret_fingerprints: BTreeMap::new(),
        synced_plain_keys: Vec::new(),
        dry_run,
        ok: false,
        status_code: None,
        message,
    }
}

impl BrokerState {
    pub fn new(store: Arc<dyn StorageBackend>, config: BrokerConfig) -> Self {
        Self {
            inner: Arc::new(Inner { store, config }),
        }
    }

    pub fn store(&self) -> &dyn StorageBackend {
        &*self.inner.store
    }

    pub fn config(&self) -> &BrokerConfig {
        &self.inner.config
    }

    fn audit(&self, event: NewAuditEvent, now: DateTime<Utc>) -> Result<AuditEntry> {
        self.store().append_audit(&event, now)
    }

    /// Best-effort audit of a denied privileged attempt; the original error is returned.
    #[allow(clippy::too_many_arguments)]
    fn deny(
        &self,
        actor: &TokenMeta,
        tenant: &str,
        action: Action,
        target: &str,
        secret_names: Vec<String>,
        jti: Option<String>,
        err: CasemateError,
        now: DateTime<Utc>,
    ) -> CasemateError {
        let event = NewAuditEvent {
            actor_id: actor.token_id.clone(),
            tenant: tenant.to_owned(),
            action: action.as_str().to_owned(),
            target: target.to_owned(),
            secret_names,
            secret_fingerprints: Vec::new(),
            jti,
            outcome: "denied".into(),
            detail: truncate(&err.to_string()),
        };
        if let Err(audit_err) = self.audit(event, now) {
            tracing::error!(error = %audit_err, "failed to audit denied request");
        }
        err
    }

    // ---------------------------------------------------------------- kill switch

    /// Effective level. Missing state is level 4 when a signed kill switch is required;
    /// any verification failure of stored state is level 4.
    pub fn current_killswitch_level(&self, now: DateTime<Utc>) -> Result<u8> {
        let Some(ks) = self.store().get_killswitch()? else {
            return Ok(if self.config().require_signed_killswitch {
                MAX_KILLSWITCH_LEVEL
            } else {
                0
            });
        };
        match self
            .config()
            .killswitch_verifier
            .verify(&ks, ks.payload.seq, now)
        {
            Ok(level) => Ok(level),
            Err(err) => {
                tracing::warn!(error = %err, "stored kill switch failed verification; failing closed");
                Ok(MAX_KILLSWITCH_LEVEL)
            }
        }
    }

    fn require_allowed(&self, action: Action, now: DateTime<Utc>) -> Result<u8> {
        let level = self.current_killswitch_level(now)?;
        check_action_allowed(level, action)?;
        Ok(level)
    }

    pub fn update_killswitch(
        &self,
        state: SignedKillSwitch,
        actor_id: &str,
        now: DateTime<Utc>,
    ) -> Result<u8> {
        let existing = self.store().get_killswitch()?;
        let min_seq = existing.map(|e| e.payload.seq).unwrap_or(0);
        let level = self
            .config()
            .killswitch_verifier
            .verify(&state, min_seq, now)?;
        self.store().save_killswitch(&state, now)?;
        self.audit(
            NewAuditEvent {
                actor_id: actor_id.to_owned(),
                tenant: GLOBAL_AUDIT_TENANT.into(),
                action: Action::KillSwitchUpdate.as_str().into(),
                target: "killswitch".into(),
                secret_names: Vec::new(),
                secret_fingerprints: Vec::new(),
                jti: None,
                outcome: "ok".into(),
                detail: truncate(&format!(
                    "level={} seq={} effective={} signer={} reason={}",
                    state.payload.level,
                    state.payload.seq,
                    level,
                    state.payload.signer_key_id,
                    state.payload.reason
                )),
            },
            now,
        )?;
        Ok(level)
    }

    pub fn health(&self, now: DateTime<Utc>) -> HealthStatus {
        let killswitch_level = self
            .current_killswitch_level(now)
            .unwrap_or(MAX_KILLSWITCH_LEVEL);
        let audit_valid = self
            .store()
            .verify_audit_chain()
            .map(|r| r.valid)
            .unwrap_or(false);
        HealthStatus {
            status: "ok".into(),
            killswitch_level,
            audit_valid,
        }
    }

    // ---------------------------------------------------------------- tokens

    /// Constant-time bearer verification. Lookups that miss still run the full HMAC compare.
    pub fn authenticate(&self, raw: &str, now: DateTime<Utc>) -> Result<TokenMeta> {
        let unauthorized = || CasemateError::Unauthorized("invalid, revoked, or expired token".into());
        let row = match extract_token_id(raw) {
            Some(id) => self.store().get_token_with_hash(&id)?,
            None => None,
        };
        let stored_hash = row.as_ref().map(|(_, h)| h.as_str());
        let (valid, needs_rehash) = self.config().token_peppers.verify(raw, stored_hash);
        let meta = match row {
            Some((meta, _)) if valid => meta,
            _ => return Err(unauthorized()),
        };
        if meta.revoked_at.is_some() || meta.expires_at <= now {
            return Err(unauthorized());
        }
        if needs_rehash {
            let new_hash = self.config().token_peppers.hash_token(raw);
            if let Err(err) = self.store().update_token_hash(&meta.token_id, &new_hash) {
                tracing::warn!(error = %err, token_id = %meta.token_id, "token rehash failed");
            }
        }
        Ok(meta)
    }

    fn issue_token(&self, spec: &TokenSpec, now: DateTime<Utc>) -> Result<(TokenMeta, SecretString)> {
        let tenant = validate_slug(&spec.tenant, "tenant")?;
        let vault = validate_slug(&spec.vault, "vault")?;
        if !(1..=MAX_TOKEN_TTL_SECS).contains(&spec.ttl_secs) {
            return Err(CasemateError::InvalidInput(format!(
                "ttl_secs must be 1..={MAX_TOKEN_TTL_SECS}"
            )));
        }
        let ttl = TimeDelta::try_seconds(spec.ttl_secs)
            .ok_or_else(|| CasemateError::InvalidInput("ttl_secs out of range".into()))?;
        let allowed_targets = validated_targets(spec.allowed_targets.clone())?;
        let mut allowed_actions = spec.allowed_actions.clone();
        allowed_actions.sort_by_key(|a| a.as_str());
        allowed_actions.dedup();
        let minted = self.config().token_peppers.mint(spec.role);
        let meta = TokenMeta {
            token_id: minted.token_id.clone(),
            role: spec.role,
            tenant,
            vault,
            allowed_actions,
            allowed_targets,
            created_at: now,
            expires_at: now + ttl,
            revoked_at: None,
        };
        self.store().insert_token(&meta, &minted.token_hash)?;
        Ok((meta, minted.raw_token))
    }

    fn audit_token(&self, actor_id: &str, meta: &TokenMeta, outcome: &str, now: DateTime<Utc>) -> Result<()> {
        self.audit(
            NewAuditEvent {
                actor_id: actor_id.to_owned(),
                tenant: meta.tenant.clone(),
                action: Action::TokenManage.as_str().into(),
                target: format!("token:{}", meta.token_id),
                secret_names: Vec::new(),
                secret_fingerprints: Vec::new(),
                jti: None,
                outcome: outcome.into(),
                detail: truncate(&format!(
                    "role={:?} vault={} expires_at={}",
                    meta.role,
                    meta.vault,
                    meta.expires_at.to_rfc3339()
                )),
            },
            now,
        )?;
        Ok(())
    }

    /// Out-of-band first admin token (CLI `init`). Not reachable over HTTP.
    pub fn bootstrap_admin_token(
        &self,
        tenant: &str,
        vault: &str,
        ttl_secs: i64,
        now: DateTime<Utc>,
    ) -> Result<(TokenMeta, SecretString)> {
        let spec = TokenSpec {
            role: Role::Admin,
            tenant: tenant.into(),
            vault: vault.into(),
            allowed_actions: Vec::new(),
            allowed_targets: Vec::new(),
            ttl_secs,
        };
        let (meta, raw) = self.issue_token(&spec, now)?;
        self.audit_token("bootstrap", &meta, "minted", now)?;
        Ok((meta, raw))
    }

    pub fn mint_token(
        &self,
        actor: &TokenMeta,
        spec: &TokenSpec,
        now: DateTime<Utc>,
    ) -> Result<(TokenMeta, SecretString)> {
        ensure_admin(actor)?;
        self.require_allowed(Action::TokenManage, now)?;
        ensure_scope(actor, &spec.tenant, &spec.vault)?;
        let (meta, raw) = self.issue_token(spec, now)?;
        self.audit_token(&actor.token_id, &meta, "minted", now)?;
        Ok((meta, raw))
    }

    pub fn list_tokens(
        &self,
        actor: &TokenMeta,
        tenant: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Vec<TokenMeta>> {
        ensure_admin(actor)?;
        self.require_allowed(Action::TokenManage, now)?;
        let tenant = tenant.unwrap_or(&actor.tenant);
        if tenant != actor.tenant {
            return Err(forbidden("token is not scoped to this tenant"));
        }
        self.store().list_tokens(tenant)
    }

    /// Revocation only removes privilege, so it stays available at every kill-switch level.
    pub fn revoke_token(&self, actor: &TokenMeta, token_id: &str, now: DateTime<Utc>) -> Result<bool> {
        ensure_admin(actor)?;
        let Some((meta, _)) = self.store().get_token_with_hash(token_id)? else {
            return Err(CasemateError::NotFound(format!("token '{token_id}'")));
        };
        if meta.tenant != actor.tenant {
            return Err(CasemateError::NotFound(format!("token '{token_id}'")));
        }
        let revoked = self.store().revoke_token(token_id, now)?;
        self.audit_token(
            &actor.token_id,
            &meta,
            if revoked { "revoked" } else { "already_revoked" },
            now,
        )?;
        Ok(revoked)
    }

    // ---------------------------------------------------------------- secrets

    fn find_secret(&self, tenant: &str, vault: &str, name: &str) -> Result<Option<StoredSecretRecord>> {
        match self.store().get_secret_record(tenant, vault, name) {
            Ok(rec) => Ok(Some(rec)),
            Err(CasemateError::NotFound(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn decrypt_record(&self, rec: &StoredSecretRecord) -> Result<SecretString> {
        let owner = SecretOwner {
            tenant: &rec.meta.tenant,
            vault: &rec.meta.vault,
            name: &rec.meta.name,
            version: rec.meta.version,
        };
        let bytes = self.config().vault_keyring.decrypt(&owner, &rec.ciphertext)?;
        let text = std::str::from_utf8(bytes.expose_bytes())
            .map_err(|_| CasemateError::CryptoError("secret is not valid UTF-8".into()))?;
        Ok(SecretString::new(text.to_owned()))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_secret(
        &self,
        actor: &TokenMeta,
        tenant: &str,
        vault: &str,
        name: &str,
        value: Option<SecretString>,
        allowed_targets: Vec<String>,
        now: DateTime<Utc>,
    ) -> Result<SecretMeta> {
        ensure_admin(actor)?;
        self.require_allowed(Action::SecretWrite, now)?;
        let tenant = validate_slug(tenant, "tenant")?;
        let vault = validate_slug(vault, "vault")?;
        ensure_scope(actor, &tenant, &vault)?;
        let name = SecretName::parse(name)?;
        let targets = validated_targets(allowed_targets)?;
        let pin_hash = destination_pin_hash(&targets);
        let existing = self.find_secret(&tenant, &vault, name.as_str())?;
        let value_supplied = value.is_some();

        let saved = match value {
            Some(secret) => {
                if secret.is_empty() {
                    return Err(CasemateError::InvalidInput(
                        "secret value must not be empty".into(),
                    ));
                }
                let version = existing.as_ref().map_or(1, |e| e.meta.version + 1);
                let owner = SecretOwner {
                    tenant: &tenant,
                    vault: &vault,
                    name: name.as_str(),
                    version,
                };
                let bytes = SecretBytes::from_slice(secret.as_bytes());
                drop(secret);
                let ciphertext = self.config().vault_keyring.encrypt(&owner, &bytes)?;
                let fingerprint = self.config().vault_keyring.fingerprint(&bytes)?;
                let record = StoredSecretRecord {
                    meta: SecretMeta {
                        tenant: tenant.clone(),
                        vault: vault.clone(),
                        name: name.as_str().to_owned(),
                        version,
                        fingerprint,
                        allowed_targets: targets.clone(),
                        created_at: existing.as_ref().map_or(now, |e| e.meta.created_at),
                        rotated_at: now,
                    },
                    ciphertext,
                    destination_pin_hash: pin_hash,
                };
                let saved = self.store().upsert_secret(&record, true)?;
                if saved.version != version {
                    // A concurrent writer bumped the row; the AAD no longer matches.
                    return Err(CasemateError::StorageError(
                        "concurrent secret write detected; re-supply the value".into(),
                    ));
                }
                saved
            }
            None => {
                let existing = existing
                    .ok_or_else(|| CasemateError::NotFound(name.as_str().to_owned()))?;
                let previous: BTreeSet<&String> = existing.meta.allowed_targets.iter().collect();
                let unchanged = existing.destination_pin_hash == pin_hash
                    && previous == targets.iter().collect::<BTreeSet<_>>();
                if unchanged {
                    // Rewriting would bump the version and break the ciphertext's AAD binding.
                    existing.meta
                } else {
                    let record = StoredSecretRecord {
                        meta: SecretMeta {
                            allowed_targets: targets.clone(),
                            rotated_at: now,
                            ..existing.meta.clone()
                        },
                        ciphertext: existing.ciphertext.clone(),
                        destination_pin_hash: pin_hash,
                    };
                    // The store rejects destination changes without fresh secret material.
                    match self.store().upsert_secret(&record, false) {
                        Ok(meta) => meta,
                        Err(err) => {
                            return Err(self.deny(
                                actor,
                                &tenant,
                                Action::SecretWrite,
                                &targets.join(","),
                                vec![name.as_str().to_owned()],
                                None,
                                err,
                                now,
                            ))
                        }
                    }
                }
            }
        };

        self.audit(
            NewAuditEvent {
                actor_id: actor.token_id.clone(),
                tenant: tenant.clone(),
                action: Action::SecretWrite.as_str().into(),
                target: saved.allowed_targets.join(","),
                secret_names: vec![saved.name.clone()],
                secret_fingerprints: vec![saved.fingerprint.clone()],
                jti: None,
                outcome: "ok".into(),
                detail: format!(
                    "vault={} version={} value_supplied={value_supplied}",
                    saved.vault, saved.version
                ),
            },
            now,
        )?;
        Ok(saved)
    }

    pub fn list_secrets(
        &self,
        actor: &TokenMeta,
        tenant: &str,
        vault: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<SecretMeta>> {
        ensure_permitted(actor, Action::SecretList)?;
        self.require_allowed(Action::SecretList, now)?;
        ensure_scope(actor, tenant, vault)?;
        self.store().list_secrets(tenant, vault)
    }

    pub fn delete_secret(
        &self,
        actor: &TokenMeta,
        tenant: &str,
        vault: &str,
        name: &str,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        ensure_permitted(actor, Action::SecretDelete)?;
        self.require_allowed(Action::SecretDelete, now)?;
        ensure_scope(actor, tenant, vault)?;
        let name = SecretName::parse(name)?;
        let fingerprint = self
            .find_secret(tenant, vault, name.as_str())?
            .map(|r| r.meta.fingerprint);
        let deleted = self.store().delete_secret(tenant, vault, name.as_str())?;
        self.audit(
            NewAuditEvent {
                actor_id: actor.token_id.clone(),
                tenant: tenant.to_owned(),
                action: Action::SecretDelete.as_str().into(),
                target: format!("vault:{vault}"),
                secret_names: vec![name.as_str().to_owned()],
                secret_fingerprints: fingerprint.into_iter().collect(),
                jti: None,
                outcome: if deleted { "ok" } else { "not_found" }.into(),
                detail: String::new(),
            },
            now,
        )?;
        Ok(deleted)
    }

    // ---------------------------------------------------------------- sync

    pub fn plan_sync(
        &self,
        actor: &TokenMeta,
        manifest: &SyncManifest,
        now: DateTime<Utc>,
    ) -> Result<SyncPlanSummary> {
        ensure_permitted(actor, Action::SyncPlan)?;
        self.require_allowed(Action::SyncPlan, now)?;
        let targets = validate_manifest(manifest)?;
        ensure_scope(actor, &manifest.tenant, &manifest.vault)?;
        let payload_sha256 = canonical_sha256_hex(manifest)?;
        let mut records: BTreeMap<String, Option<StoredSecretRecord>> = BTreeMap::new();
        let mut plans = Vec::with_capacity(targets.len());
        for (spec, target) in manifest.targets.iter().zip(&targets) {
            if actor.role != Role::Admin
                && !actor.allowed_targets.iter().any(|t| t == target.as_str())
            {
                return Err(CasemateError::Forbidden(format!(
                    "token may not access target '{target}'"
                )));
            }
            let mut secret_fingerprints = BTreeMap::new();
            let mut missing = BTreeSet::new();
            let mut unpinned = BTreeSet::new();
            let bindings = spec
                .auth_secrets
                .iter()
                .map(|(k, n)| (format!("auth:{k}"), n))
                .chain(spec.secrets.iter().map(|(k, n)| (k.clone(), n)));
            for (key, name) in bindings {
                if !records.contains_key(name) {
                    let rec = self.find_secret(&manifest.tenant, &manifest.vault, name)?;
                    records.insert(name.clone(), rec);
                }
                match &records[name] {
                    Some(rec) => {
                        secret_fingerprints.insert(key, rec.meta.fingerprint.clone());
                        if !rec.meta.allowed_targets.iter().any(|t| t == target.as_str()) {
                            unpinned.insert(name.clone());
                        }
                    }
                    None => {
                        missing.insert(name.clone());
                    }
                }
            }
            plans.push(SyncTargetPlan {
                target: spec.target.clone(),
                environment: spec.environment.clone(),
                secret_keys: spec.secrets.keys().cloned().collect(),
                secret_fingerprints,
                plain_var_keys: spec.plain_vars.keys().cloned().collect(),
                missing_secrets: missing.into_iter().collect(),
                unpinned_secrets: unpinned.into_iter().collect(),
            });
        }
        Ok(SyncPlanSummary {
            tenant: manifest.tenant.clone(),
            vault: manifest.vault.clone(),
            payload_sha256,
            targets: plans,
        })
    }

    /// Multi-target manifests bind to `manifest:<vault>`; a single-target manifest also
    /// accepts the exact target string.
    fn sync_approval_target(manifest: &SyncManifest, seal: &ApprovalSeal) -> String {
        if manifest.targets.len() == 1 && seal.payload.target == manifest.targets[0].target {
            return manifest.targets[0].target.clone();
        }
        format!("manifest:{}", manifest.vault)
    }

    fn resolve_target_secrets(
        &self,
        spec: &SyncTargetSpec,
        records: &BTreeMap<String, StoredSecretRecord>,
    ) -> Result<ResolvedTargetSecrets> {
        let mut resolved = ResolvedTargetSecrets {
            plain_vars: spec.plain_vars.clone(),
            ..Default::default()
        };
        for (key, name) in &spec.auth_secrets {
            let rec = records
                .get(name)
                .ok_or_else(|| CasemateError::NotFound(name.clone()))?;
            resolved
                .auth_secrets
                .insert(key.clone(), self.decrypt_record(rec)?);
        }
        for (key, name) in &spec.secrets {
            let rec = records
                .get(name)
                .ok_or_else(|| CasemateError::NotFound(name.clone()))?;
            resolved.secrets.insert(
                key.clone(),
                (self.decrypt_record(rec)?, rec.meta.fingerprint.clone()),
            );
        }
        Ok(resolved)
    }

    async fn sync_one(
        &self,
        spec: &SyncTargetSpec,
        target: &TargetRef,
        records: &BTreeMap<String, StoredSecretRecord>,
        dry_run: bool,
    ) -> SyncTargetResult {
        let resolved = match self.resolve_target_secrets(spec, records) {
            Ok(r) => r,
            Err(err) => return failed_result(spec, dry_run, err.to_string()),
        };
        let outcome = execute_target_sync(
            target,
            &spec.environment,
            &resolved,
            dry_run,
            &self.config().adapter_config,
        )
        .await;
        let redactor = Redactor::from_secrets(&resolved.all_secret_refs());
        match outcome {
            Ok(mut result) => {
                result.message = redactor.redact_str(&result.message).0;
                result
            }
            Err(err) => failed_result(spec, dry_run, redactor.redact_str(&err.to_string()).0),
        }
    }

    pub async fn execute_sync(
        &self,
        actor: &TokenMeta,
        manifest: &SyncManifest,
        approval: Option<&ApprovalSeal>,
        dry_run: bool,
        now: DateTime<Utc>,
    ) -> Result<Vec<SyncTargetResult>> {
        let action = if dry_run {
            Action::SyncPlan
        } else {
            Action::SyncExecute
        };
        let targets = validate_manifest(manifest)?;
        let level = self.current_killswitch_level(now)?;
        check_action_allowed(level, action)?;
        ensure_scope(actor, &manifest.tenant, &manifest.vault)?;
        let tenant = manifest.tenant.as_str();
        let vault = manifest.vault.as_str();

        let mut records: BTreeMap<String, StoredSecretRecord> = BTreeMap::new();
        for spec in &manifest.targets {
            for name in target_secret_names(spec) {
                if let std::collections::btree_map::Entry::Vacant(entry) = records.entry(name) {
                    let rec = self.store().get_secret_record(tenant, vault, entry.key())?;
                    entry.insert(rec);
                }
            }
        }

        let mut requires_approval = !dry_run;
        for (spec, target) in manifest.targets.iter().zip(&targets) {
            let metas: Vec<SecretMeta> = target_secret_names(spec)
                .iter()
                .map(|n| records[n].meta.clone())
                .collect();
            let decision = evaluate_policy(&PolicyContext {
                token: actor,
                action,
                target,
                secret_metas: &metas,
                killswitch_level: level,
                now,
            })?;
            requires_approval |= decision.requires_approval;
        }

        let all_names: Vec<String> = records.keys().cloned().collect();
        let manifest_target = format!("manifest:{vault}");
        let jti = if requires_approval {
            let Some(seal) = approval else {
                return Err(self.deny(
                    actor,
                    tenant,
                    action,
                    &manifest_target,
                    all_names,
                    None,
                    CasemateError::ApprovalInvalid("owner approval seal is required".into()),
                    now,
                ));
            };
            let bound_target = Self::sync_approval_target(manifest, seal);
            let jti = seal.payload.jti.clone();
            let checked = (|| {
                let payload_sha256 = canonical_sha256_hex(manifest)?;
                let expected = ExpectedApproval {
                    tenant,
                    vault,
                    action,
                    target: &bound_target,
                    secret_names: &all_names,
                    payload_sha256: &payload_sha256,
                    max_spend_cents: 0,
                };
                self.config().approver_ring.verify_seal(seal, &expected, now)?;
                let expires_at = parse_seal_expiry(seal)?;
                // Claim the approval before any outbound call.
                self.store()
                    .consume_jti(&jti, tenant, action, &bound_target, now, expires_at)
            })();
            if let Err(err) = checked {
                return Err(self.deny(
                    actor,
                    tenant,
                    action,
                    &bound_target,
                    all_names,
                    Some(jti),
                    err,
                    now,
                ));
            }
            Some(jti)
        } else {
            None
        };

        let mut results = Vec::with_capacity(targets.len());
        for (spec, target) in manifest.targets.iter().zip(&targets) {
            let result = self.sync_one(spec, target, &records, dry_run).await;
            let names: Vec<String> = target_secret_names(spec).into_iter().collect();
            let fingerprints = names
                .iter()
                .map(|n| records[n].meta.fingerprint.clone())
                .collect();
            let outcome = match (result.ok, dry_run) {
                (true, true) => "dry_run",
                (true, false) => "ok",
                (false, _) => "error",
            };
            self.audit(
                NewAuditEvent {
                    actor_id: actor.token_id.clone(),
                    tenant: tenant.to_owned(),
                    action: action.as_str().into(),
                    target: spec.target.clone(),
                    secret_names: names,
                    secret_fingerprints: fingerprints,
                    jti: jti.clone(),
                    outcome: outcome.into(),
                    detail: truncate(&format!(
                        "env={} status={} message={}",
                        spec.environment,
                        result
                            .status_code
                            .map_or_else(|| "none".to_string(), |s| s.to_string()),
                        result.message
                    )),
                },
                now,
            )?;
            results.push(result);
        }
        Ok(results)
    }

    // ---------------------------------------------------------------- capability calls

    pub async fn execute_capability(
        &self,
        actor: &TokenMeta,
        req: &CapabilityRequest,
        approval: Option<&ApprovalSeal>,
        now: DateTime<Utc>,
    ) -> Result<CapabilityResponse> {
        let target = TargetRef::parse(&req.target)?;
        if target.scheme() != "http" {
            return Err(forbidden("capability calls require an 'http:' target"));
        }
        let host = CanonicalHost::parse(&req.host)?;
        if host.as_str() != req.host {
            return Err(CasemateError::CanonicalizationFailed(
                "host must already be canonical (lowercase)".into(),
            ));
        }
        // When the target pins a concrete DNS hostname (`http:<fqdn>`), require exact match
        // with `req.host` so a host-pinned secret can never be routed to another allowlisted host.
        if let Ok(pinned_host) = CanonicalHost::parse(target.name()) {
            if pinned_host != host {
                return Err(forbidden(
                    "capability request host does not match host-pinned http target",
                ));
            }
        }
        CanonicalPath::parse(&req.path)?;
        let action = match req.method.as_str() {
            "GET" | "HEAD" => Action::CapabilityCallRead,
            "POST" | "PUT" | "PATCH" | "DELETE" => Action::CapabilityCallWrite,
            _ => return Err(forbidden("HTTP method denied")),
        };
        let level = self.current_killswitch_level(now)?;
        check_action_allowed(level, action)?;
        SecretName::parse(&req.secret_name)?;
        let rec = self
            .store()
            .get_secret_record(&actor.tenant, &actor.vault, &req.secret_name)?;
        let decision = evaluate_policy(&PolicyContext {
            token: actor,
            action,
            target: &target,
            secret_metas: std::slice::from_ref(&rec.meta),
            killswitch_level: level,
            now,
        })?;

        let names = vec![req.secret_name.clone()];
        let jti = if decision.requires_approval {
            let Some(seal) = approval else {
                return Err(self.deny(
                    actor,
                    &actor.tenant,
                    action,
                    target.as_str(),
                    names,
                    None,
                    CasemateError::ApprovalInvalid(
                        "owner approval seal is required for write calls".into(),
                    ),
                    now,
                ));
            };
            let jti = seal.payload.jti.clone();
            let checked = (|| {
                let payload_sha256 = canonical_sha256_hex(req)?;
                let expected = ExpectedApproval {
                    tenant: &actor.tenant,
                    vault: &actor.vault,
                    action,
                    target: target.as_str(),
                    secret_names: &names,
                    payload_sha256: &payload_sha256,
                    max_spend_cents: 0,
                };
                self.config().approver_ring.verify_seal(seal, &expected, now)?;
                let expires_at = parse_seal_expiry(seal)?;
                // Claim the approval before the outbound call.
                self.store().consume_jti(
                    &jti,
                    &actor.tenant,
                    action,
                    target.as_str(),
                    now,
                    expires_at,
                )
            })();
            if let Err(err) = checked {
                return Err(self.deny(
                    actor,
                    &actor.tenant,
                    action,
                    target.as_str(),
                    names,
                    Some(jti),
                    err,
                    now,
                ));
            }
            Some(jti)
        } else {
            None
        };

        let secret = self.decrypt_record(&rec)?;
        let outcome =
            execute_http_capability(req, &secret, &[], &self.config().capability_config).await;
        let detail = match &outcome {
            Ok(resp) => format!(
                "{} {}{} status={} redactions={}",
                req.method, host, req.path, resp.status, resp.redactions_applied
            ),
            Err(err) => format!(
                "{} {}{} error={}",
                req.method,
                host,
                req.path,
                Redactor::from_secrets(&[&secret]).redact_str(&err.to_string()).0
            ),
        };
        drop(secret);
        self.audit(
            NewAuditEvent {
                actor_id: actor.token_id.clone(),
                tenant: actor.tenant.clone(),
                action: action.as_str().into(),
                target: target.as_str().to_owned(),
                secret_names: names,
                secret_fingerprints: vec![rec.meta.fingerprint.clone()],
                jti,
                outcome: match &outcome {
                    Ok(resp) if resp.status < 400 => "ok",
                    Ok(_) => "upstream_error",
                    Err(_) => "error",
                }
                .into(),
                detail: truncate(&detail),
            },
            now,
        )?;
        outcome
    }

    // ---------------------------------------------------------------- audit

    pub fn list_audit(
        &self,
        actor: &TokenMeta,
        tenant: Option<&str>,
        limit: Option<usize>,
        now: DateTime<Utc>,
    ) -> Result<Vec<AuditEntry>> {
        ensure_permitted(actor, Action::AuditRead)?;
        self.require_allowed(Action::AuditRead, now)?;
        let tenant = tenant.unwrap_or(&actor.tenant);
        if tenant != actor.tenant {
            return Err(forbidden("token is not scoped to this tenant"));
        }
        let limit = limit.unwrap_or(DEFAULT_AUDIT_LIMIT).clamp(1, MAX_AUDIT_LIMIT);
        self.store().list_audit(Some(tenant), limit)
    }

    pub fn verify_audit(&self, actor: &TokenMeta, now: DateTime<Utc>) -> Result<AuditVerificationReport> {
        ensure_permitted(actor, Action::AuditRead)?;
        self.require_allowed(Action::AuditRead, now)?;
        self.store().verify_audit_chain()
    }
}
