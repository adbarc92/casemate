use bulkhead_core::{Result, SyncTargetResult, TargetRef};
use reqwest::Method;
use serde_json::json;

use crate::{transport::SyncEndpoint, AdapterEndpointConfig, ResolvedTargetSecrets};

const SET_SECRETS: &str =
    "mutation($input: SetSecretsInput!) { setSecrets(input: $input) { release { id version } } }";

pub async fn sync_fly_secrets(
    app_name: &str,
    resolved: &ResolvedTargetSecrets,
    dry_run: bool,
    cfg: &AdapterEndpointConfig,
) -> Result<SyncTargetResult> {
    let target = TargetRef::parse(&format!("fly:{app_name}"))?;
    let token = resolved.auth("api_token")?;
    let mut result = resolved.summary(target, "production", dry_run);
    if dry_run {
        return Ok(result);
    }

    let base = cfg.fly_api_base.as_deref().unwrap_or("https://api.fly.io");
    let endpoint = SyncEndpoint::new(base, "/graphql", cfg, resolved).await?;
    let secrets: Vec<_> = resolved
        .secrets
        .iter()
        .map(|(key, (secret, _))| json!({"key": key, "value": secret.expose()}))
        .collect();
    let payload = json!({
        "query": SET_SECRETS,
        "variables": {"input": {"appId": app_name, "secrets": secrets}}
    });
    endpoint
        .send(Method::POST, token, &payload, &mut result)
        .await?;
    resolved.record_batch(&mut result);
    Ok(result)
}
