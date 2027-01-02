use crate::{
    cli::{Audit, Command, Killswitch, Options, Secret, Token},
    keys,
    local::{self, admin},
    manifest, print_json,
    remote::Remote,
    v2,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use casemate_core::{
    parse_json_no_duplicates, validate_slug, ApprovalSeal, AuditEntry, AuthInjection,
    CapabilityRequest, CapabilityResponse, SecretMeta, SecretName, SecretString, SyncPlanSummary,
    SyncTargetResult, TargetRef, TokenMeta,
};
use casemate_server::{BrokerState, TokenSpec, MAX_AUDIT_LIMIT};
use casemate_store::AuditVerificationReport;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{self, IsTerminal, Read};

enum Broker {
    Local(BrokerState),
    Remote(Remote),
}

pub async fn run(opts: Options, cmd: Command) -> Result<()> {
    match cmd {
        Command::Init { out_dir, force } => return keys::init(&out_dir, force),
        Command::Adopt { dir, apply } => return v2::adopt(&dir, apply),
        Command::Pack(pack_cmd) => return v2::pack(pack_cmd),
        Command::Lease(lease_cmd) => return v2::lease(lease_cmd),
        Command::Canary(cmd) => return crate::canary::run(cmd),
        Command::Mcp(mcp_cmd) => return v2::mcp(&opts, mcp_cmd),
        Command::Service(service_cmd) => return v2::service(service_cmd),
        Command::Receipt(receipt_cmd) => return v2::receipt(receipt_cmd),
        Command::Key(key_cmd) => return v2::key(key_cmd),
        Command::Doctor {
            packs,
            lease,
            owner_pubkey_b64,
            owner_pubkey_file,
            secret,
            tenant,
            vault,
            receipts,
            checkpoint,
            daemon_pubkey_b64,
        } => {
            return v2::doctor(
                &opts,
                v2::DoctorArgs {
                    packs,
                    lease,
                    owner_pubkey_b64,
                    owner_pubkey_file,
                    secret,
                    tenant,
                    vault,
                    receipts,
                    checkpoint,
                    daemon_pubkey_b64,
                },
            );
        }
        Command::Run {
            root_disclosed_opt_in,
            exe,
            args,
            cwd,
            allow_env,
        } => {
            return v2::run_pinned(root_disclosed_opt_in, exe, args, cwd, allow_env);
        }
        Command::Approve {
            manifest,
            key,
            out,
            ttl_secs,
            max_spend_cents,
        } => {
            return manifest::approve(&manifest, &key, &out, ttl_secs, max_spend_cents);
        }
        Command::Health => {
            let client = Remote::new(opts.url.as_deref().unwrap_or("http://127.0.0.1:8787"), None)?;
            let (status, body) = client.health().await?;
            print_json(&body)?;
            ensure!(
                status == reqwest::StatusCode::OK,
                "health check returned HTTP {status}"
            );
            return Ok(());
        }
        Command::Serve {
            bind,
            ref bootstrap_admin_token_file,
            ref tenant,
            ref vault,
            ..
        } => {
            ensure!(opts.url.is_none(), "serve requires local configuration");
            let db = opts.db.clone();
            let state = local::open(opts, &cmd)?;
            if let Some(path) = bootstrap_admin_token_file {
                local::bootstrap(&state, &db, path, tenant, vault)?;
            }
            return Ok(casemate_server::serve(bind, state).await?);
        }
        _ => {}
    }
    let _admin_lock = if opts.url.is_none()
        && matches!(
            cmd,
            Command::Token(Token::Mint {
                role: casemate_core::Role::Admin,
                ..
            })
        ) {
        Some(local::admin_lock(&opts.db)?)
    } else {
        None
    };
    let broker = if let Some(url) = &opts.url {
        if matches!(
            cmd,
            Command::Sync {
                cf_api_base: Some(_),
                ..
            } | Command::Sync {
                fly_api_base: Some(_),
                ..
            }
        ) {
            bail!("provider overrides require a local broker");
        }
        let needs_token = !matches!(cmd, Command::Killswitch(Killswitch::Status));
        Broker::Remote(Remote::new(
            url,
            needs_token.then_some(opts.token_env.as_str()),
        )?)
    } else {
        Broker::Local(local::open(opts, &cmd)?)
    };
    match cmd {
        Command::Secret(command) => secret(broker, command).await,
        Command::Token(command) => token(broker, command).await,
        Command::Audit(command) => audit(broker, command).await,
        Command::Killswitch(command) => killswitch(broker, command).await,
        Command::Sync {
            manifest,
            approval,
            dry_run,
            ..
        } => {
            let m = manifest::load(&manifest)?;
            if dry_run {
                let plan: SyncPlanSummary = match broker {
                    Broker::Local(s) => s.plan_sync(&admin(&m.tenant, &m.vault), &m, Utc::now())?,
                    Broker::Remote(r) => r.send(r.post("v1/sync/plan")?.json(&m)).await?,
                };
                return print_json(&plan);
            }
            let seal: ApprovalSeal =
                manifest::read_json(&approval.context("live sync requires --approval")?)?;
            let results: Vec<SyncTargetResult> = match broker {
                Broker::Local(s) => {
                    s.execute_sync(
                        &admin(&m.tenant, &m.vault),
                        &m,
                        Some(&seal),
                        false,
                        Utc::now(),
                    )
                    .await?
                }
                Broker::Remote(r) => {
                    r.send(
                        r.post("v1/sync/execute")?
                            .json(&json!({"manifest":m,"approval":seal})),
                    )
                    .await?
                }
            };
            print_json(&results)?;
            ensure!(
                results.len() == m.targets.len() && results.iter().all(|r| r.ok),
                "sync failed for one or more targets"
            );
            Ok(())
        }
        Command::Call {
            scope,
            target,
            method,
            host,
            path,
            secret,
            auth,
            body,
            approval,
        } => {
            validate_slug(&scope.tenant, "tenant")?;
            validate_slug(&scope.vault, "vault")?;
            SecretName::parse(&secret)?;
            ensure!(
                TargetRef::parse(&target)?.scheme() == "http",
                "call requires an http: target"
            );
            let auth_injection = match auth.split_once(':') {
                None if auth == "bearer" => AuthInjection::BearerHeader,
                Some(("custom", name)) if !name.is_empty() => AuthInjection::CustomHeader {
                    header_name: name.into(),
                },
                Some(("json", name)) if !name.is_empty() => AuthInjection::JsonBodyField {
                    field_name: name.into(),
                },
                _ => bail!("expected bearer, custom:Header or json:field"),
            };
            if let Some(text) = &body {
                parse_json_no_duplicates(text).map_err(|_| anyhow!("invalid JSON body"))?;
            }
            let request = CapabilityRequest {
                target,
                method: method.to_ascii_uppercase(),
                host,
                path,
                query: None,
                headers: Default::default(),
                body,
                secret_name: secret,
                auth_injection,
            };
            let seal: Option<ApprovalSeal> =
                approval.as_deref().map(manifest::read_json).transpose()?;
            let response: CapabilityResponse = match broker {
                Broker::Local(s) => {
                    s.execute_capability(
                        &admin(&scope.tenant, &scope.vault),
                        &request,
                        seal.as_ref(),
                        Utc::now(),
                    )
                    .await?
                }
                // The wire protocol obtains tenant and vault from the authenticated token.
                Broker::Remote(r) => {
                    r.send(
                        r.post("v1/call")?
                            .json(&json!({"request":request,"approval":seal})),
                    )
                    .await?
                }
            };
            print_json(&response)
        }
        _ => unreachable!("handled above"),
    }
}

fn input(stdin: bool, trim: bool) -> Result<SecretString> {
    let mut value = String::new();
    if !stdin && io::stdin().is_terminal() {
        value = rpassword::prompt_password("Secret: ")?;
    } else {
        io::stdin()
            .lock()
            .read_to_string(&mut value)
            .context("expected UTF-8 secret on stdin")?;
        if trim && value.ends_with('\n') {
            value.pop();
            if value.ends_with('\r') {
                value.pop();
            }
        }
    }
    ensure!(!value.is_empty(), "secret must not be empty");
    Ok(SecretString::new(value))
}

fn metadata(meta: &SecretMeta) -> Value {
    json!({"name":meta.name,"version":meta.version,"fingerprint":meta.fingerprint,"allowed_targets":meta.allowed_targets})
}

#[derive(Serialize)]
struct Upsert<'a> {
    tenant: &'a str,
    vault: &'a str,
    name: &'a str,
    allowed_targets: &'a [String],
    value: &'a str,
}

async fn secret(broker: Broker, cmd: Secret) -> Result<()> {
    match cmd {
        Secret::Set {
            name,
            scope,
            targets,
            stdin,
            raw,
            trim_newline,
        } => {
            let (tenant, vault) = (&scope.tenant, &scope.vault);
            SecretName::parse(&name)?;
            for t in &targets {
                TargetRef::parse(t)?;
            }
            let value = input(stdin, !raw && trim_newline)?;
            let meta: SecretMeta = match broker {
                Broker::Local(s) => s.upsert_secret(
                    &admin(tenant, vault),
                    tenant,
                    vault,
                    &name,
                    Some(value),
                    targets,
                    Utc::now(),
                )?,
                Broker::Remote(r) => {
                    r.send(r.post("v1/secrets")?.json(&Upsert {
                        tenant,
                        vault,
                        name: &name,
                        allowed_targets: &targets,
                        value: value.expose(),
                    }))
                    .await?
                }
            };
            print_json(&metadata(&meta))
        }
        Secret::List(scope) => {
            let (tenant, vault) = (&scope.tenant, &scope.vault);
            let list: Vec<SecretMeta> = match broker {
                Broker::Local(s) => {
                    s.list_secrets(&admin(tenant, vault), tenant, vault, Utc::now())?
                }
                Broker::Remote(r) => {
                    r.send(
                        r.get("v1/secrets")?
                            .query(&[("tenant", tenant), ("vault", vault)]),
                    )
                    .await?
                }
            };
            print_json(&list.iter().map(metadata).collect::<Vec<_>>())
        }
        Secret::Delete { name, scope } => {
            #[derive(Deserialize)]
            struct Deleted {
                deleted: bool,
            }
            let tenant = validate_slug(&scope.tenant, "tenant")?;
            let vault = validate_slug(&scope.vault, "vault")?;
            SecretName::parse(&name)?;
            let deleted = match broker {
                Broker::Local(s) => {
                    s.delete_secret(&admin(&tenant, &vault), &tenant, &vault, &name, Utc::now())?
                }
                Broker::Remote(r) => {
                    r.send::<Deleted>(r.delete(&format!("v1/secrets/{tenant}/{vault}/{name}"))?)
                        .await?
                        .deleted
                }
            };
            print_json(&json!({"deleted":deleted}))
        }
    }
}

async fn token(broker: Broker, cmd: Token) -> Result<()> {
    match cmd {
        Token::Mint {
            scope,
            role,
            actions,
            targets,
            ttl_secs,
            out_file,
        } => {
            #[derive(Deserialize)]
            struct Minted {
                meta: TokenMeta,
                raw_token: String,
            }
            let spec = TokenSpec {
                role,
                tenant: scope.tenant,
                vault: scope.vault,
                allowed_actions: actions,
                allowed_targets: targets,
                ttl_secs,
            };
            let file = out_file
                .as_ref()
                .map(|path| keys::stage(path, false))
                .transpose()?;
            let (meta, raw) = match broker {
                Broker::Local(s) => {
                    s.mint_token(&admin(&spec.tenant, &spec.vault), &spec, Utc::now())?
                }
                Broker::Remote(r) => {
                    let minted: Minted = r.send(r.post("v1/tokens")?.json(&spec)).await?;
                    (minted.meta, SecretString::new(minted.raw_token))
                }
            };
            if let (Some(path), Some(file)) = (out_file, file) {
                keys::publish(file, &path, raw.as_bytes(), false).with_context(|| {
                    format!(
                        "token {} was minted but could not be written; revoke it",
                        meta.token_id
                    )
                })?;
                print_json(&meta)
            } else {
                print_json(&json!({"meta":meta,"raw_token":raw.expose()}))
            }
        }
        Token::List { tenant } => {
            let list: Vec<TokenMeta> = match broker {
                Broker::Local(s) => {
                    s.list_tokens(&admin(&tenant, ""), Some(&tenant), Utc::now())?
                }
                Broker::Remote(r) => {
                    r.send(r.get("v1/tokens")?.query(&[("tenant", tenant)]))
                        .await?
                }
            };
            print_json(&list)
        }
        Token::Revoke { token_id } => {
            #[derive(Deserialize)]
            struct Revoked {
                revoked: bool,
            }
            ensure!(
                !token_id.is_empty()
                    && token_id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')),
                "invalid token ID"
            );
            let revoked = match broker {
                Broker::Local(s) => {
                    let (meta, _) = s
                        .store()
                        .get_token_with_hash(&token_id)?
                        .context("token not found")?;
                    s.revoke_token(&admin(&meta.tenant, &meta.vault), &token_id, Utc::now())?
                }
                Broker::Remote(r) => {
                    r.send::<Revoked>(r.delete(&format!("v1/tokens/{token_id}"))?)
                        .await?
                        .revoked
                }
            };
            print_json(&json!({"revoked":revoked}))
        }
    }
}

async fn audit(broker: Broker, cmd: Audit) -> Result<()> {
    match cmd {
        Audit::List { tenant, limit } => {
            let limit = limit.clamp(1, MAX_AUDIT_LIMIT);
            let entries: Vec<AuditEntry> = match broker {
                Broker::Local(s) => s.store().list_audit(tenant.as_deref(), limit)?,
                Broker::Remote(r) => {
                    r.send(
                        r.get("v1/audit")?
                            .query(&[("tenant", tenant), ("limit", Some(limit.to_string()))]),
                    )
                    .await?
                }
            };
            print_json(&entries)
        }
        Audit::Verify => {
            let report: AuditVerificationReport = match broker {
                Broker::Local(s) => s.store().verify_audit_chain()?,
                Broker::Remote(r) => r.send(r.get("v1/audit/verify")?).await?,
            };
            print_json(&report)?;
            ensure!(report.valid, "audit chain is invalid");
            Ok(())
        }
    }
}

async fn killswitch(broker: Broker, cmd: Killswitch) -> Result<()> {
    #[derive(Deserialize)]
    struct Effective {
        effective_level: u8,
    }
    match cmd {
        Killswitch::Set {
            level,
            seq,
            reason,
            key,
        } => {
            let signed = keys::signed_switch(&keys::signing_key(&key)?, level, seq, reason)?;
            let effective = match broker {
                Broker::Local(s) => s.update_killswitch(signed, "local-admin", Utc::now())?,
                Broker::Remote(r) => {
                    r.send::<Effective>(r.post("v1/killswitch")?.json(&signed))
                        .await?
                        .effective_level
                }
            };
            print_json(&json!({"effective_level":effective,"seq":seq}))
        }
        Killswitch::Status => {
            let level = match broker {
                Broker::Local(s) => {
                    let level = s.current_killswitch_level(Utc::now())?;
                    let payload = s.store().get_killswitch()?.map(|k| k.payload);
                    return print_json(&json!({"effective_level":level,"payload":payload}));
                }
                Broker::Remote(r) => {
                    let (status, body) = r.health().await?;
                    ensure!(
                        status == reqwest::StatusCode::OK,
                        "health check returned HTTP {status}"
                    );
                    serde_json::from_value::<casemate_server::HealthStatus>(body)?.killswitch_level
                }
            };
            print_json(&json!({"effective_level":level}))
        }
    }
}
