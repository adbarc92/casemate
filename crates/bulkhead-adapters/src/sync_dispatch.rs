use std::{collections::BTreeMap, time::Duration};

use bulkhead_core::{
    BulkheadError, HostPattern, Result, SecretString, SyncTargetResult, TargetRef,
};
use bulkhead_guard::EgressPolicy;

use crate::{sync_cloudflare_pages, sync_cloudflare_worker, sync_fly_secrets};

#[derive(Clone, Debug)]
pub struct AdapterEndpointConfig {
    pub cloudflare_api_base: Option<String>,
    pub fly_api_base: Option<String>,
    pub timeout: Duration,
    pub egress_policy: EgressPolicy,
}

impl Default for AdapterEndpointConfig {
    fn default() -> Self {
        Self::production()
    }
}

impl AdapterEndpointConfig {
    pub fn production() -> Self {
        Self {
            cloudflare_api_base: None,
            fly_api_base: None,
            timeout: Duration::from_secs(30),
            egress_policy: EgressPolicy {
                allowed_hosts: ["api.cloudflare.com", "api.fly.io", "api.machines.dev"]
                    .map(|host| HostPattern::parse(host).expect("valid built-in hostname"))
                    .into(),
                allow_loopback_for_tests: false,
            },
        }
    }

    pub fn for_tests(
        cf_base: impl Into<Option<String>>,
        fly_base: impl Into<Option<String>>,
        allowed_hosts: Vec<HostPattern>,
    ) -> Self {
        Self {
            cloudflare_api_base: cf_base.into(),
            fly_api_base: fly_base.into(),
            egress_policy: EgressPolicy {
                allowed_hosts,
                allow_loopback_for_tests: true,
            },
            ..Self::production()
        }
    }
}

/// The caller resolves all credentials from the vault before invoking an adapter.
#[derive(Default)]
pub struct ResolvedTargetSecrets {
    pub auth_secrets: BTreeMap<String, SecretString>,
    pub secrets: BTreeMap<String, (SecretString, String)>,
    pub plain_vars: BTreeMap<String, String>,
}

impl ResolvedTargetSecrets {
    pub fn all_secret_refs(&self) -> Vec<&SecretString> {
        self.auth_secrets
            .values()
            .chain(self.secrets.values().map(|(value, _)| value))
            .collect()
    }

    pub(crate) fn auth(&self, key: &str) -> Result<&str> {
        self.auth_secrets
            .get(key)
            .map(SecretString::expose)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| BulkheadError::InvalidInput(format!("missing {key}")))
    }

    pub(crate) fn summary(
        &self,
        target: TargetRef,
        environment: &str,
        dry_run: bool,
    ) -> SyncTargetResult {
        let mut result = SyncTargetResult {
            target: target.to_string(),
            environment: environment.into(),
            synced_secret_keys: Vec::new(),
            secret_fingerprints: BTreeMap::new(),
            synced_plain_keys: Vec::new(),
            dry_run,
            ok: true,
            status_code: None,
            message: if dry_run { "dry run" } else { "no changes" }.into(),
        };
        if dry_run {
            self.record_batch(&mut result);
        }
        result
    }

    pub(crate) fn record_batch(&self, result: &mut SyncTargetResult) {
        if !result.ok {
            return;
        }
        for (key, (_, fingerprint)) in &self.secrets {
            result.synced_secret_keys.push(key.clone());
            result
                .secret_fingerprints
                .insert(key.clone(), fingerprint.clone());
        }
        if result.target.starts_with("cf-pages:") {
            result
                .synced_plain_keys
                .extend(self.plain_vars.keys().cloned());
        }
    }
}

pub async fn execute_target_sync(
    target: &TargetRef,
    environment: &str,
    resolved: &ResolvedTargetSecrets,
    dry_run: bool,
    cfg: &AdapterEndpointConfig,
) -> Result<SyncTargetResult> {
    match target.scheme() {
        "cf-pages" => {
            sync_cloudflare_pages(target.name(), environment, resolved, dry_run, cfg).await
        }
        "cf-worker" => sync_cloudflare_worker(target.name(), resolved, dry_run, cfg).await,
        "fly" => sync_fly_secrets(target.name(), resolved, dry_run, cfg).await,
        _ => Err(BulkheadError::Forbidden("unsupported sync target".into())),
    }
}
