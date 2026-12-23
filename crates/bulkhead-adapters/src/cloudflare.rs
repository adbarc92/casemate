use bulkhead_core::{BulkheadError, Result, SyncTargetResult, TargetRef};
use reqwest::Method;
use serde_json::{json, Map};

use crate::{transport::SyncEndpoint, AdapterEndpointConfig, ResolvedTargetSecrets};

fn credentials(resolved: &ResolvedTargetSecrets) -> Result<(&str, &str)> {
    let token = resolved.auth("api_token")?;
    let id = resolved.auth("account_id")?;
    if !id.as_bytes()[0].is_ascii_alphanumeric()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(BulkheadError::InvalidInput("invalid account_id".into()));
    }
    Ok((token, id))
}

fn base(cfg: &AdapterEndpointConfig) -> &str {
    cfg.cloudflare_api_base
        .as_deref()
        .unwrap_or("https://api.cloudflare.com")
}

pub async fn sync_cloudflare_pages(
    project_name: &str,
    environment: &str,
    resolved: &ResolvedTargetSecrets,
    dry_run: bool,
    cfg: &AdapterEndpointConfig,
) -> Result<SyncTargetResult> {
    let target = TargetRef::parse(&format!("cf-pages:{project_name}"))?;
    if !matches!(environment, "production" | "preview") {
        return Err(BulkheadError::InvalidInput(
            "invalid Pages environment".into(),
        ));
    }
    let (token, account) = credentials(resolved)?;
    if resolved
        .plain_vars
        .keys()
        .any(|key| resolved.secrets.contains_key(key))
    {
        return Err(BulkheadError::InvalidInput(
            "conflicting secret and plain variable".into(),
        ));
    }
    let mut result = resolved.summary(target, environment, dry_run);
    if dry_run {
        return Ok(result);
    }

    let path = format!("/client/v4/accounts/{account}/pages/projects/{project_name}");
    let endpoint = SyncEndpoint::new(base(cfg), &path, cfg, resolved).await?;
    let mut vars = Map::new();
    for (name, (secret, _)) in &resolved.secrets {
        vars.insert(
            name.clone(),
            json!({"type": "secret_text", "value": secret.expose()}),
        );
    }
    for (name, value) in &resolved.plain_vars {
        vars.insert(name.clone(), json!({"type": "plain_text", "value": value}));
    }
    let payload = json!({"deployment_configs": {(environment): {"env_vars": vars}}});
    endpoint
        .send(Method::PATCH, token, &payload, &mut result)
        .await?;
    resolved.record_batch(&mut result);
    Ok(result)
}

pub async fn sync_cloudflare_worker(
    script_name: &str,
    resolved: &ResolvedTargetSecrets,
    dry_run: bool,
    cfg: &AdapterEndpointConfig,
) -> Result<SyncTargetResult> {
    let target = TargetRef::parse(&format!("cf-worker:{script_name}"))?;
    let (token, account) = credentials(resolved)?;
    let mut result = resolved.summary(target, "production", dry_run);
    if dry_run || resolved.secrets.is_empty() {
        return Ok(result);
    }

    let path = format!("/client/v4/accounts/{account}/workers/scripts/{script_name}/secrets");
    let endpoint = SyncEndpoint::new(base(cfg), &path, cfg, resolved).await?;
    for (name, (secret, fingerprint)) in &resolved.secrets {
        let payload = json!({"name": name, "text": secret.expose(), "type": "secret_text"});
        endpoint
            .send(Method::PUT, token, &payload, &mut result)
            .await?;
        if !result.ok {
            break;
        }
        result.synced_secret_keys.push(name.clone());
        result
            .secret_fingerprints
            .insert(name.clone(), fingerprint.clone());
    }
    Ok(result)
}
