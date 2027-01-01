//! Validates every first-party capability pack in `<repo>/packs/**/*.pack.toml`
//! against `CapabilityPack::from_toml`, `validate()`, positive projection safety,
//! and negative-policy invariants.

use bulkhead_packs::{project_response_json, BodyEncoding, CapabilityPack, PackRiskClass};
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn packs_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("packs")
}

fn collect_pack_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_pack_files(&path, out);
        } else if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".pack.toml"))
        {
            out.push(path);
        }
    }
}

#[test]
fn all_repo_packs_parse_validate_and_enforce_fail_closed_invariants() {
    let root = packs_root();
    let mut files = Vec::new();
    collect_pack_files(&root, &mut files);
    files.sort();
    assert!(
        files.len() >= 8,
        "expected at least 8 canonical pack files in {}, found {}",
        root.display(),
        files.len()
    );

    let mut seen_ids = BTreeSet::new();
    for file in &files {
        let raw = fs::read_to_string(file)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", file.display()));
        let pack = CapabilityPack::from_toml(&raw)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", file.display()));
        pack.validate(&pack.origin)
            .unwrap_or_else(|e| panic!("pack {} failed validation: {e}", file.display()));
        assert!(
            seen_ids.insert(pack.id.clone()),
            "duplicate pack id '{}' in {}",
            pack.id,
            file.display()
        );
        for op in &pack.operations {
            assert!(
                op.deny_capability_urls,
                "pack '{}' op '{}' must enforce deny_capability_urls=true",
                pack.id, op.id
            );
            if matches!(
                op.risk_class,
                PackRiskClass::Destructive | PackRiskClass::MintsCredential
            ) {
                assert!(
                    op.denied_by_default && op.step_up,
                    "pack '{}' high-risk op '{}' must be denied_by_default=true and step_up=true",
                    pack.id,
                    op.id
                );
            }
            // Sensitive secret fields must never appear in response projections.
            for field in &op.response_projection {
                let lower = field.to_ascii_lowercase();
                for forbidden in ["secret", "token", "password", "private_key", "api_key"] {
                    assert!(
                        !lower.contains(forbidden),
                        "pack '{}' op '{}' projects forbidden sensitive path '{}'",
                        pack.id,
                        op.id,
                        field
                    );
                }
            }
        }
    }
}

#[test]
fn stripe_webhooks_pack_strips_signing_secret_and_projects_events_array() {
    let raw = fs::read_to_string(packs_root().join("stripe-webhooks.pack.toml")).unwrap();
    let pack = CapabilityPack::from_toml(&raw).unwrap();
    pack.validate("https://api.stripe.com").unwrap();

    let create_op = pack.operation("stripe.webhook_endpoints.create").unwrap();
    assert_eq!(create_op.body_encoding, BodyEncoding::FormUrlEncoded);
    assert!(create_op.step_up);
    let create_resp = json!({
        "id": "we_123",
        "url": "https://example.com/webhooks/stripe",
        "status": "enabled",
        "api_version": "2024-06-20",
        "livemode": false,
        "secret": "whsec_SUPER_SECRET_NEVER_EXPOSE"
    });
    let proj = project_response_json(
        &create_resp,
        &create_op.response_projection,
        create_op.deny_capability_urls,
        None,
    )
    .unwrap();
    let serialized = proj.value.to_string();
    assert!(!serialized.contains("whsec_"));
    assert_eq!(proj.value["id"], "we_123");
    assert_eq!(proj.stripped_fields_count, 1);

    let read_op = pack.operation("stripe.webhook_endpoints.read").unwrap();
    let read_resp = json!({
        "id": "we_123",
        "url": "https://example.com/webhooks/stripe",
        "status": "enabled",
        "api_version": "2024-06-20",
        "livemode": false,
        "enabled_events": ["checkout.session.completed", "charge.dispute.created"],
        "secret": "whsec_NEVER"
    });
    let proj_read = project_response_json(
        &read_resp,
        &read_op.response_projection,
        read_op.deny_capability_urls,
        None,
    )
    .unwrap();
    assert_eq!(
        proj_read.value["enabled_events"],
        json!(["checkout.session.completed", "charge.dispute.created"])
    );
    assert!(!proj_read.value.to_string().contains("whsec_"));

    // Denied destructive ops stay blocked.
    for denied in [
        "stripe.webhook_endpoints.delete",
        "stripe.payouts.create",
        "stripe.transfers.create",
    ] {
        assert!(pack.operation(denied).unwrap().denied_by_default);
    }
}

#[test]
fn cloudflare_deploy_pack_pins_secret_text_projects_json_settings_and_denies_destructive_ops() {
    let raw = fs::read_to_string(packs_root().join("cloudflare-deploy.pack.toml")).unwrap();
    let pack = CapabilityPack::from_toml(&raw).unwrap();
    pack.validate("https://api.cloudflare.com").unwrap();

    let settings_op = pack.operation("cloudflare.workers.script.settings").unwrap();
    assert_eq!(
        settings_op.path_template,
        "/client/v4/accounts/{account_id}/workers/scripts/{script_name}/settings"
    );
    let settings_resp = json!({
        "success": true,
        "result": {
            "compatibility_date": "2026-12-01",
            "logpush": false,
            "usage_model": "standard",
            "bindings": [{ "name": "SECRET_KEY", "type": "secret_text" }]
        }
    });
    let proj_settings = project_response_json(
        &settings_resp,
        &settings_op.response_projection,
        settings_op.deny_capability_urls,
        None,
    )
    .unwrap();
    assert_eq!(proj_settings.value["success"], true);
    assert_eq!(proj_settings.value["result"]["compatibility_date"], "2026-12-01");
    assert_eq!(proj_settings.value["result"]["usage_model"], "standard");
    assert!(!proj_settings.value.to_string().contains("SECRET_KEY"));

    let deployments_op = pack.operation("cloudflare.workers.deployments.list").unwrap();
    let deployments_resp = json!({
        "success": true,
        "result": {
            "deployments": [
                {
                    "id": "dep_01",
                    "source": "api",
                    "created_on": "2027-01-01T00:00:00Z",
                    "author_email": "private@example.com"
                }
            ]
        }
    });
    let proj_dep = project_response_json(
        &deployments_resp,
        &deployments_op.response_projection,
        deployments_op.deny_capability_urls,
        None,
    )
    .unwrap();
    assert_eq!(proj_dep.value["result"]["deployments"][0]["id"], "dep_01");
    assert!(!proj_dep.value.to_string().contains("private@example.com"));

    let put_secret = pack.operation("cloudflare.workers.secrets.put").unwrap();
    assert!(put_secret.step_up);
    assert_eq!(
        put_secret.pinned_body.get("type"),
        Some(&json!("secret_text"))
    );
    assert_eq!(
        put_secret.resource_template.as_deref(),
        Some("cf-worker:{account_id}/{script_name}")
    );

    let kv_write = pack.operation("cloudflare.kv.values.write").unwrap();
    assert_eq!(kv_write.body_encoding, BodyEncoding::RawText);

    for denied in [
        "cloudflare.workers.scripts.delete",
        "cloudflare.pages.projects.delete",
        "cloudflare.tokens.create",
    ] {
        assert!(pack.operation(denied).unwrap().denied_by_default);
    }
}

#[test]
fn v2_4_generic_outbound_github_org_and_capped_ads_packs_enforce_policy_bounds() {
    use bulkhead_packs::BodyPredicate;

    // 1. resend-outbound.pack.toml: strict EmailDomain on from/reply_to, scalar `to`, no cc/bcc, batch denied.
    let resend = CapabilityPack::from_toml(
        &fs::read_to_string(packs_root().join("resend-outbound.pack.toml")).unwrap(),
    )
    .unwrap();
    resend.validate("https://api.resend.com").unwrap();
    let send = resend.operation("resend.emails.send").unwrap();
    assert!(!send.allowed_body_fields.iter().any(|f| f == "cc" || f == "bcc"));
    assert!(matches!(
        send.body_predicates.get("from"),
        Some(BodyPredicate::EmailDomain { .. })
    ));
    assert!(matches!(
        send.body_predicates.get("reply_to"),
        Some(BodyPredicate::EmailDomain { .. })
    ));
    assert!(matches!(
        send.body_predicates.get("to"),
        Some(BodyPredicate::ScalarString { .. })
    ));
    assert!(resend.operation("resend.emails.batch").unwrap().denied_by_default);
    assert!(resend.operation("resend.api_keys.create").unwrap().denied_by_default);
    assert!(resend.operation("resend.domains.delete").unwrap().denied_by_default);

    // 2. github-org-publish.pack.toml: org/repo scoped writes, destructive & secret ops denied.
    let gh = CapabilityPack::from_toml(
        &fs::read_to_string(packs_root().join("github-org-publish.pack.toml")).unwrap(),
    )
    .unwrap();
    gh.validate("https://api.github.com").unwrap();
    assert_eq!(
        gh.operation("github.org.repos.create")
            .unwrap()
            .resource_template
            .as_deref(),
        Some("gh-org:{org}")
    );
    for denied in [
        "github.repo.delete",
        "github.org.members.put",
        "github.actions.secrets.put",
    ] {
        assert!(gh.operation(denied).unwrap().denied_by_default);
    }

    // 3. ads-campaign-capped.pack.toml: required end_time, pinned USD, IntRange + spend_field.
    let ads = CapabilityPack::from_toml(
        &fs::read_to_string(packs_root().join("ads-campaign-capped.pack.toml")).unwrap(),
    )
    .unwrap();
    ads.validate("https://ads-api.example.com").unwrap();
    let create = ads.operation("ads.campaigns.create").unwrap();
    assert_eq!(create.spend_field.as_deref(), Some("lifetime_budget_cents"));
    assert_eq!(create.spend_scale_div, Some(1));
    assert!(create.required_body_fields.iter().any(|f| f == "end_time"));
    assert_eq!(create.pinned_body.get("currency"), Some(&json!("USD")));
    assert!(matches!(
        create.body_predicates.get("lifetime_budget_cents"),
        Some(BodyPredicate::IntRange { min: 100, max: 5000 })
    ));
    assert!(ads.operation("ads.billing.methods.create").unwrap().denied_by_default);
    assert!(ads.operation("ads.accounts.delete").unwrap().denied_by_default);
}
