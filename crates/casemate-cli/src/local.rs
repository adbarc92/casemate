use crate::{
    cli::{Command, Options},
    keys, manifest,
};
use anyhow::{ensure, Context, Result};
use casemate_adapters::AdapterEndpointConfig;
use casemate_core::{Action, CanonicalPath, HostPattern, Role, SignedKillSwitch, TokenMeta};
use casemate_server::BrokerState;
use casemate_store::SqliteStore;
use chrono::{DateTime, Utc};
use reqwest::Url;
use std::{collections::BTreeSet, path::Path, sync::Arc};

pub fn admin(tenant: &str, vault: &str) -> TokenMeta {
    TokenMeta {
        token_id: "local-admin".into(),
        role: Role::Admin,
        tenant: tenant.into(),
        vault: vault.into(),
        allowed_actions: vec![],
        allowed_targets: vec![],
        created_at: Utc::now(),
        expires_at: DateTime::<Utc>::MAX_UTC,
        revoked_at: None,
    }
}

fn provider_base(
    raw: &str,
    production: &[&str],
    cfg: &mut AdapterEndpointConfig,
) -> Result<String> {
    let mut url = Url::parse(raw).context("invalid provider base URL")?;
    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "provider URLs must not contain credentials, query or fragment"
    );
    let host = url.host_str().context("missing provider host")?;
    if matches!(host, "127.0.0.1" | "localhost") || host.ends_with(".localhost") {
        // The adapter pins reserved *.localhost names directly to IPv4 loopback.
        ensure!(
            matches!(url.scheme(), "http" | "https"),
            "invalid loopback scheme"
        );
        if !host.ends_with(".localhost") {
            url.set_host(Some("mock.localhost"))?;
        }
        cfg.egress_policy
            .allowed_hosts
            .push(HostPattern::parse(url.host_str().unwrap())?);
        cfg.egress_policy.allow_loopback_for_tests = true;
    } else {
        ensure!(
            url.scheme() == "https" && production.contains(&host),
            "provider origin is not allowlisted"
        );
    }
    Ok(url.to_string())
}

pub fn open(mut opts: Options, cmd: &Command) -> Result<BrokerState> {
    let mut cfg = keys::config(&mut opts)?;
    let caps = &mut cfg.capability_config;
    match cmd {
        Command::Sync {
            cf_api_base,
            fly_api_base,
            ..
        } => {
            let adapter = &mut cfg.adapter_config;
            if let Some(base) = cf_api_base {
                adapter.cloudflare_api_base =
                    Some(provider_base(base, &["api.cloudflare.com"], adapter)?);
            }
            if let Some(base) = fly_api_base {
                adapter.fly_api_base = Some(provider_base(
                    base,
                    &["api.fly.io", "api.machines.dev"],
                    adapter,
                )?);
            }
        }
        Command::Serve {
            allow_host,
            allow_path_prefix,
            ..
        } => {
            ensure!(
                allow_host.is_empty() == allow_path_prefix.is_empty(),
                "set both --allow-host and --allow-path-prefix"
            );
            for host in allow_host {
                caps.egress_policy
                    .allowed_hosts
                    .push(HostPattern::parse(host)?);
            }
            for path in allow_path_prefix {
                caps.allowed_path_prefixes.push(CanonicalPath::parse(path)?);
            }
        }
        Command::Call { host, path, .. } => {
            // Only the local owner can opt into this single destination.
            caps.egress_policy
                .allowed_hosts
                .push(HostPattern::parse(host)?);
            caps.allowed_path_prefixes.push(CanonicalPath::parse(path)?);
        }
        _ => {}
    }
    // A missing row in an existing database must stay fail-closed.
    let initial = opts.keys_dir.join("killswitch.initial.json");
    let seed = if !opts.db.try_exists()? && initial.try_exists()? {
        let signed: SignedKillSwitch = manifest::read_json(&initial)?;
        cfg.killswitch_verifier.verify(&signed, 0, Utc::now())?;
        ensure!(
            signed.payload.seq == 0 && signed.payload.level == 0,
            "invalid initial switch"
        );
        Some(signed)
    } else {
        None
    };
    let state = BrokerState::new(Arc::new(SqliteStore::open(&opts.db)?), cfg);
    if let Some(signed) = seed {
        state.update_killswitch(signed, "init", Utc::now())?;
    }
    Ok(state)
}

pub struct AdminLockGuard {
    _file: std::fs::File,
}

// Serialize first-admin creation across local CLI processes using an OS-backed
// exclusive file lock so an abrupt crash never leaves behind a stale lockfile.
pub fn admin_lock(db: &Path) -> Result<AdminLockGuard> {
    let mut path = db.as_os_str().to_owned();
    path.push(".admin.lock");
    let lock_path = Path::new(&path);
    if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .with_context(|| format!("cannot open admin lock {}", lock_path.display()))?;
    file.try_lock()
        .map_err(|_| anyhow::anyhow!("cannot acquire admin lock {}", lock_path.display()))?;
    Ok(AdminLockGuard { _file: file })
}

pub fn bootstrap(
    state: &BrokerState,
    db: &Path,
    path: &Path,
    tenant: &str,
    vault: &str,
) -> Result<()> {
    let _lock = admin_lock(db)?;
    let store = state.store();
    // StorageBackend lists tokens by tenant. Discover all issuing tenants from
    // the verified ledger, then check actual roles, including expired tokens.
    store.assert_audit_chain_valid()?;
    let mut tenants: BTreeSet<_> = store
        .list_audit(None, usize::MAX)?
        .into_iter()
        .filter(|e| e.action == Action::TokenManage.as_str())
        .map(|e| e.tenant)
        .collect();
    tenants.insert(tenant.to_owned());
    let now = Utc::now();
    for name in tenants {
        if store
            .list_tokens(&name)?
            .iter()
            .any(|t| t.role == Role::Admin && t.revoked_at.is_none() && t.expires_at > now)
        {
            return Ok(());
        }
    }
    let file = keys::stage(path, false)?;
    let (meta, token) = state.bootstrap_admin_token(tenant, vault, 86400, now)?;
    if let Err(err) = keys::publish(file, path, token.as_bytes(), false) {
        let _ = store.revoke_token(&meta.token_id, Utc::now());
        return Err(err);
    }
    Ok(())
}
