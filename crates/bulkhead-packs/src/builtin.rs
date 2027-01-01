//! Reviewed declarations. The owner still pins the origin independently.

use crate::schema::{AuthPlacement, CapabilityPack, PackOperation, PackRiskClass, PackTrustTier};
use PackRiskClass::{ExternalVisible, MintsCredential, ReadOnly};

fn registry_pack(id: &str, origin: &str, operations: Vec<PackOperation>) -> CapabilityPack {
    CapabilityPack {
        id: id.into(),
        version: "1.0.0".into(),
        trust_tier: PackTrustTier::AuditedRegistry,
        origin: origin.into(),
        auth_placement: AuthPlacement::BearerHeader,
        operations,
    }
}

fn operation(
    id: &str,
    method: &str,
    path: &str,
    risk_class: PackRiskClass,
    params: &[&str],
    fields: &[&str],
) -> PackOperation {
    PackOperation {
        id: id.into(),
        method: method.into(),
        path_template: path.into(),
        risk_class,
        step_up: risk_class != ReadOnly,
        denied_by_default: risk_class == MintsCredential,
        allowed_params: params.iter().map(|s| (*s).into()).collect(),
        response_projection: fields.iter().map(|s| (*s).into()).collect(),
        deny_capability_urls: true,
        body_encoding: Default::default(),
        query_params: Vec::new(),
        header_params: Default::default(),
        resource_template: None,
        param_prefixes: Default::default(),
        allowed_body_fields: Vec::new(),
        pinned_body: Default::default(),
        required_body_fields: Vec::new(),
        body_predicates: Default::default(),
        spend_field: None,
        spend_scale_div: None,
    }
}

pub fn builtin_github_pack() -> CapabilityPack {
    registry_pack("github", "https://api.github.com", vec![
        operation(
            "github.pr.read", "GET", "/repos/{owner}/{repo}/pulls/{pull_number}", ReadOnly,
            &["owner", "repo", "pull_number"],
            &["number", "title", "state", "user.login", "head.sha", "base.ref", "draft", "merged"],
        ),
        operation(
            "github.pr.files", "GET", "/repos/{owner}/{repo}/pulls/{pull_number}/files", ReadOnly,
            &["owner", "repo", "pull_number", "page", "per_page"],
            &["filename", "status", "additions", "deletions", "changes"],
        ),
        operation(
            "github.checks.read", "GET", "/repos/{owner}/{repo}/commits/{ref}/check-runs", ReadOnly,
            &["owner", "repo", "ref", "page", "per_page"],
            &["total_count", "check_runs[].id", "check_runs[].name", "check_runs[].status",
              "check_runs[].conclusion"],
        ),
        operation(
            "github.pr.review.submit", "POST", "/repos/{owner}/{repo}/pulls/{pull_number}/reviews",
            ExternalVisible, &["owner", "repo", "pull_number", "commit_id", "event", "body", "comments"],
            &["id", "state", "user.login", "submitted_at"],
        ),
        operation(
            "github.issues.read", "GET", "/repos/{owner}/{repo}/issues/{issue_number}", ReadOnly,
            &["owner", "repo", "issue_number"],
            &["number", "title", "state", "user.login", "labels[].name"],
        ),
        operation(
            "github.issues.create", "POST", "/repos/{owner}/{repo}/issues", ExternalVisible,
            &["owner", "repo", "title", "body", "labels"],
            &["number", "title", "state", "user.login"],
        ),
        operation(
            "github.actions.logs.download", "GET", "/repos/{owner}/{repo}/actions/runs/{run_id}/logs",
            MintsCredential, &["owner", "repo", "run_id"], &[],
        ),
    ])
}

pub fn builtin_cloudflare_pack() -> CapabilityPack {
    registry_pack("cloudflare", "https://api.cloudflare.com", vec![
        operation(
            "cloudflare.zones.list", "GET", "/client/v4/zones", ReadOnly,
            &["name", "page", "per_page"],
            &["success", "result[].id", "result[].name", "result[].status"],
        ),
        operation(
            "cloudflare.dns.records.list", "GET", "/client/v4/zones/{zone_id}/dns_records", ReadOnly,
            &["zone_id", "type", "name", "page", "per_page"],
            &["success", "result[].id", "result[].name", "result[].type", "result[].proxied"],
        ),
    ])
}

pub fn builtin_private_saas_sample_pack() -> CapabilityPack {
    CapabilityPack {
        auth_placement: AuthPlacement::Header { name: "X-API-Key".into() },
        ..registry_pack("private-saas", "https://api.private-saas.example", vec![
            operation(
                "private-saas.projects.read", "GET", "/v1/projects/{project_id}", ReadOnly,
                &["project_id"], &["id", "name", "status", "owner.name"],
            ),
        ])
    }
}
