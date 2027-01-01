use crate::{keys, print_json};
use anyhow::{anyhow, ensure, Context, Result};
use casemate_core::{
    canonical_sha256_hex, parse_json_no_duplicates, validate_slug, Action, ApprovalPayload,
    SecretName, SyncManifest, TargetRef, APPROVAL_DOMAIN_V1, MAX_APPROVAL_TTL_SECS,
};
use casemate_crypto::{key_id_for_verifying_key, sign_approval};
use casemate_server::MAX_SYNC_TARGETS;
use chrono::{TimeDelta, Utc};
use serde::de::DeserializeOwned;
use serde_json::json;
use std::{collections::BTreeSet, fs, path::Path};
use uuid::Uuid;

fn read(path: &Path) -> Result<String> {
    fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_value(parse_json_no_duplicates(&read(
        path,
    )?)?)?)
}

pub fn load(path: &Path) -> Result<SyncManifest> {
    let text = read(path)?;
    let manifest: SyncManifest = if text.trim_start().starts_with('{') {
        serde_json::from_value(parse_json_no_duplicates(&text)?)?
    } else {
        toml::from_str(&text).map_err(|e| anyhow!("invalid TOML manifest: {}", e.message()))?
    };
    ensure!(manifest.version == 1, "manifest version must be 1");
    ensure!(
        (1..=MAX_SYNC_TARGETS).contains(&manifest.targets.len()),
        "expected 1..={MAX_SYNC_TARGETS} sync targets"
    );
    validate_slug(&manifest.tenant, "tenant")?;
    validate_slug(&manifest.vault, "vault")?;
    let mut seen = BTreeSet::new();
    for spec in &manifest.targets {
        let target = TargetRef::parse(&spec.target)?;
        ensure!(
            matches!(target.scheme(), "cf-pages" | "cf-worker" | "fly"),
            "unsupported sync target"
        );
        ensure!(
            seen.insert((&spec.target, &spec.environment)),
            "duplicate target and environment"
        );
        ensure!(
            !spec.plain_vars.contains_key(""),
            "empty plain variable name"
        );
        for name in spec.auth_secrets.values().chain(spec.secrets.values()) {
            SecretName::parse(name)?;
        }
    }
    Ok(manifest)
}

pub fn approve(
    path: &Path,
    key: &Path,
    out: &Path,
    ttl_secs: i64,
    max_spend_cents: u64,
) -> Result<()> {
    let manifest = load(path)?;
    let key = keys::signing_key(key)?;
    let targets: Vec<_> = manifest.targets.iter().map(|s| &s.target).collect();
    let names: BTreeSet<_> = manifest
        .targets
        .iter()
        .flat_map(|s| s.auth_secrets.values().chain(s.secrets.values()))
        .cloned()
        .collect();
    ensure!(
        (1..=MAX_APPROVAL_TTL_SECS).contains(&ttl_secs),
        "approval ttl_secs must be in 1..={MAX_APPROVAL_TTL_SECS}"
    );
    let ttl = TimeDelta::try_seconds(ttl_secs)
        .ok_or_else(|| anyhow!("approval ttl_secs out of range"))?;
    let now = Utc::now();
    let expires_at = now
        .checked_add_signed(ttl)
        .ok_or_else(|| anyhow!("approval expiration timestamp overflow"))?;
    let payload = ApprovalPayload {
        domain: APPROVAL_DOMAIN_V1.into(),
        jti: Uuid::now_v7().to_string(),
        action: Action::SyncExecute,
        target: format!("manifest:{}", manifest.vault),
        secret_names: names.into_iter().collect(),
        payload_sha256: canonical_sha256_hex(&manifest)?,
        tenant: manifest.tenant,
        vault: manifest.vault,
        max_spend_cents,
        issued_at: now.to_rfc3339(),
        expires_at: expires_at.to_rfc3339(),
        approver_key_id: key_id_for_verifying_key(&key.verifying_key()),
    };
    let seal = sign_approval(&key, payload)?;
    keys::publish(
        keys::stage(out, false)?,
        out,
        &serde_json::to_vec_pretty(&seal)?,
        false,
    )?;
    let p = seal.payload;
    print_json(
        &json!({"jti":p.jti,"payload_sha256":p.payload_sha256,"targets":targets,
        "secret_names":p.secret_names,"expires_at":p.expires_at}),
    )
}
