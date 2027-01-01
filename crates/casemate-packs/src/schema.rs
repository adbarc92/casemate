use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use thiserror::Error;
use url::Url;

#[derive(Debug, Error)]
pub enum PackError {
    #[error("invalid pack TOML: {0}")]
    TomlDecode(#[from] toml::de::Error),
    #[error("could not encode pack: {0}")]
    TomlEncode(#[from] toml::ser::Error),
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid OpenAPI document: {0}")]
    InvalidOpenApi(&'static str),
    #[error("expected an HTTPS origin without credentials, path, query or fragment")]
    InvalidOrigin,
    #[error("pack origin differs from the owner-bound origin")]
    OriginMismatch,
    #[error("invalid pack: {0}")]
    InvalidPack(&'static str),
    #[error("duplicate operation ID: {0}")]
    DuplicateOperation(String),
    #[error("expected a positive response projection")]
    InvalidProjection,
    #[error("projected response contains a credential or capability URL")]
    CapabilityUrlBlocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackTrustTier {
    AuditedRegistry,
    LocalCompiled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackRiskClass {
    ReadOnly,
    Mutating,
    ExternalVisible,
    Destructive,
    MintsCredential,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AuthPlacement {
    BearerHeader,
    Header { name: String },
    BasicAuth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum BodyEncoding {
    #[default]
    Json,
    FormUrlEncoded,
    RawText,
    Multipart,
}

fn is_default_body_encoding(enc: &BodyEncoding) -> bool {
    *enc == BodyEncoding::Json
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum BodyPredicate {
    /// Strict integer range `[min, max]` (rejects floats, strings, booleans, nulls).
    IntRange { min: i64, max: i64 },
    /// Exact allowlist of scalar string values.
    OneOf { values: Vec<String> },
    /// Strict bare email address (`local@domain`) pinned to an exact lowercase domain;
    /// rejects display names, angle brackets, commas, whitespace, and control chars.
    EmailDomain { domain: String },
    /// Array length bound `1..=max` (or `0..=max` when `allow_empty = true`).
    MaxArrayLen {
        max: usize,
        #[serde(default)]
        allow_empty: bool,
    },
    /// Non-empty scalar string (never array/object/null), with optional max UTF-8 byte length.
    ScalarString {
        #[serde(default)]
        max_len: Option<usize>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackOperation {
    pub id: String,
    pub method: String,
    pub path_template: String,
    pub risk_class: PackRiskClass,
    pub step_up: bool,
    pub denied_by_default: bool,
    pub allowed_params: Vec<String>,
    pub response_projection: Vec<String>,
    pub deny_capability_urls: bool,
    #[serde(default, skip_serializing_if = "is_default_body_encoding")]
    pub body_encoding: BodyEncoding,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query_params: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub header_params: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_template: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub param_prefixes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_body_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pinned_body: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_body_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub body_predicates: BTreeMap<String, BodyPredicate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spend_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spend_scale_div: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityPack {
    pub id: String,
    pub version: String,
    pub trust_tier: PackTrustTier,
    pub origin: String,
    pub auth_placement: AuthPlacement,
    pub operations: Vec<PackOperation>,
}

impl CapabilityPack {
    /// Parse the declaration. The caller must validate it against the owner's pin before use.
    pub fn from_toml(input: &str) -> Result<Self, PackError> {
        Ok(toml::from_str(input)?)
    }

    pub fn to_toml(&self) -> Result<String, PackError> {
        Ok(toml::to_string_pretty(self)?)
    }

    pub fn operation(&self, id: &str) -> Option<&PackOperation> {
        self.operations.iter().find(|op| op.id == id)
    }

    pub fn validate(&self, owner_bound_origin: &str) -> Result<(), PackError> {
        validate_origin(&self.origin)?;
        if self.origin != owner_bound_origin {
            return Err(PackError::OriginMismatch);
        }
        if self.id.trim().is_empty() || self.id.contains('*') || self.version.trim().is_empty() {
            return Err(PackError::InvalidPack("invalid ID or version"));
        }
        if let AuthPlacement::Header { name } = &self.auth_placement {
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err(PackError::InvalidPack("invalid authentication header"));
            }
        }
        let mut ids = HashSet::new();
        for op in &self.operations {
            if op.id.trim().is_empty()
                || op.id.contains('*')
                || !matches!(
                    op.method.as_str(),
                    "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE"
                )
                || op.allowed_params.iter().any(|p| {
                    p.is_empty()
                        || p.contains('*')
                        || p.chars().any(|c| c.is_whitespace() || c.is_control())
                })
            {
                return Err(PackError::InvalidPack("expected explicit operations and parameters"));
            }
            if !ids.insert(&op.id) {
                return Err(PackError::DuplicateOperation(op.id.clone()));
            }
            if !op.path_template.starts_with('/') || op.path_template.starts_with("//")
                || op.path_template.contains(['*', '\\', '?', '#'])
                || op.path_template.chars().any(char::is_control)
            {
                return Err(PackError::InvalidPack("expected an origin-relative path"));
            }
            if !op.denied_by_default && op.response_projection.is_empty() {
                return Err(PackError::InvalidProjection);
            }
            crate::projector::validate_projection_paths(&op.response_projection)?;
            for qp in &op.query_params {
                if qp.is_empty()
                    || qp == "body"
                    || qp.contains('*')
                    || qp.chars().any(char::is_control)
                    || !op.allowed_params.iter().any(|p| p == qp)
                {
                    return Err(PackError::InvalidPack("invalid query_params entry"));
                }
            }
            for (arg, header) in &op.header_params {
                if arg.is_empty()
                    || arg == "body"
                    || !op.allowed_params.iter().any(|p| p == arg)
                    || op.query_params.iter().any(|q| q == arg)
                {
                    return Err(PackError::InvalidPack("invalid header_params key"));
                }
                if header.is_empty()
                    || !header.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    || is_forbidden_param_header(header)
                {
                    return Err(PackError::InvalidPack("forbidden or invalid header_params header"));
                }
            }
            if let Some(tmpl) = &op.resource_template {
                validate_resource_template(tmpl)?;
            }
            for (param, prefix) in &op.param_prefixes {
                if !op.allowed_params.iter().any(|p| p == param)
                    || prefix.is_empty()
                    || prefix.contains("..")
                    || prefix.contains('*')
                    || prefix.chars().any(char::is_control)
                {
                    return Err(PackError::InvalidPack("invalid param_prefixes entry"));
                }
            }
            if op.body_encoding == BodyEncoding::RawText
                && (!op.allowed_body_fields.is_empty()
                    || !op.pinned_body.is_empty()
                    || !op.required_body_fields.is_empty()
                    || !op.body_predicates.is_empty()
                    || op.spend_field.is_some()
                    || op.spend_scale_div.is_some())
            {
                return Err(PackError::InvalidPack(
                    "RawText body_encoding cannot be combined with structured body constraints",
                ));
            }
            for field in &op.allowed_body_fields {
                if field.is_empty()
                    || field.contains('*')
                    || field.chars().any(char::is_control)
                {
                    return Err(PackError::InvalidPack("invalid allowed_body_fields entry"));
                }
            }
            for field in op.pinned_body.keys() {
                if field.is_empty()
                    || field.contains('*')
                    || field.chars().any(char::is_control)
                {
                    return Err(PackError::InvalidPack("invalid pinned_body key"));
                }
            }
            if (!op.required_body_fields.is_empty()
                || !op.body_predicates.is_empty()
                || op.spend_field.is_some())
                && !matches!(op.method.as_str(), "POST" | "PUT" | "PATCH")
            {
                return Err(PackError::InvalidPack(
                    "body predicates, required_body_fields, and spend_field require POST, PUT, or PATCH",
                ));
            }
            for path in &op.required_body_fields {
                validate_body_path(path)?;
                validate_body_path_allowed(op, path)?;
            }
            for (path, pred) in &op.body_predicates {
                validate_body_path(path)?;
                validate_body_path_allowed(op, path)?;
                validate_body_predicate(pred)?;
            }
            if let Some(sf) = &op.spend_field {
                validate_body_path(sf)?;
                validate_body_path_allowed(op, sf)?;
            }
            if let Some(div) = op.spend_scale_div {
                if div == 0 || op.spend_field.is_none() {
                    return Err(PackError::InvalidPack(
                        "spend_scale_div must be >= 1 and requires spend_field",
                    ));
                }
            }
        }
        Ok(())
    }
}

pub fn is_forbidden_param_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "authorization"
            | "host"
            | "content-type"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "accept-encoding"
            | "user-agent"
            | "proxy-authorization"
            | "cookie"
    )
}

fn validate_resource_template(tmpl: &str) -> Result<(), PackError> {
    if tmpl.is_empty()
        || tmpl.contains('*')
        || tmpl.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(PackError::InvalidPack("invalid resource_template"));
    }
    let mut rest = tmpl;
    let mut seen = HashSet::new();
    let mut prev_ended_with_var = false;
    while let Some((literal, tail)) = rest.split_once('{') {
        if literal.contains('}') || (prev_ended_with_var && literal.is_empty()) {
            return Err(PackError::InvalidPack("invalid resource_template"));
        }
        let (name, next) = tail
            .split_once('}')
            .ok_or(PackError::InvalidPack("invalid resource_template"))?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || !seen.insert(name)
        {
            return Err(PackError::InvalidPack("invalid resource_template"));
        }
        prev_ended_with_var = true;
        rest = next;
    }
    if rest.contains('}') || seen.is_empty() {
        return Err(PackError::InvalidPack("invalid resource_template"));
    }
    Ok(())
}

fn validate_body_path(path: &str) -> Result<(), PackError> {
    if path.is_empty() || path.contains('*') || path.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(PackError::InvalidPack("invalid body field path"));
    }
    let parts: Vec<&str> = path.split('.').collect();
    if parts.is_empty() || parts.len() > 8 || parts.iter().any(|p| p.is_empty()) {
        return Err(PackError::InvalidPack("invalid body field path"));
    }
    Ok(())
}

fn validate_body_path_allowed(op: &PackOperation, path: &str) -> Result<(), PackError> {
    if op.allowed_body_fields.is_empty() {
        return Ok(());
    }
    let root = path.split('.').next().unwrap_or("");
    if op.allowed_body_fields.iter().any(|f| f == root) || op.pinned_body.contains_key(root) {
        Ok(())
    } else {
        Err(PackError::InvalidPack(
            "body predicate/required/spend path root not in allowed_body_fields or pinned_body",
        ))
    }
}

/// Validates a canonical lowercase DNS domain (no `@`, no trailing dot, at least two LDH labels).
pub fn is_valid_email_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// Validates a strict bare email address (`local@domain`) pinned to an exact lowercase `expected_domain`.
/// Rejects RFC 5322 display names, angle brackets, commas, quotes, whitespace, and control chars.
pub fn is_valid_email_for_domain(value: &str, expected_domain: &str) -> bool {
    let Some((local, dom)) = value.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+')
        })
    {
        return false;
    }
    dom == expected_domain && is_valid_email_domain(dom)
}

fn validate_body_predicate(pred: &BodyPredicate) -> Result<(), PackError> {
    match pred {
        BodyPredicate::IntRange { min, max } => {
            if min > max {
                return Err(PackError::InvalidPack("IntRange min must be <= max"));
            }
        }
        BodyPredicate::OneOf { values } => {
            if values.is_empty()
                || values
                    .iter()
                    .any(|v| v.is_empty() || v.chars().any(char::is_control))
            {
                return Err(PackError::InvalidPack("invalid OneOf predicate values"));
            }
        }
        BodyPredicate::EmailDomain { domain } => {
            if !is_valid_email_domain(domain) {
                return Err(PackError::InvalidPack("invalid EmailDomain domain"));
            }
        }
        BodyPredicate::MaxArrayLen { max, .. } => {
            if *max == 0 {
                return Err(PackError::InvalidPack("MaxArrayLen max must be >= 1"));
            }
        }
        BodyPredicate::ScalarString { max_len } => {
            if max_len.is_some_and(|m| m == 0) {
                return Err(PackError::InvalidPack("ScalarString max_len must be >= 1"));
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_origin(origin: &str) -> Result<(), PackError> {
    // Check the literal authority too. URL parsing alone normalizes backslashes,
    // dot segments and empty userinfo before the caller can reject them.
    let authority = origin.strip_prefix("https://").ok_or(PackError::InvalidOrigin)?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.contains(['/', '\\', '@', '*', '?', '#', '%'])
        || authority.chars().any(|c| c.is_whitespace() || c.is_control())
        || !Url::parse(origin).is_ok_and(|url| url.has_host())
    {
        return Err(PackError::InvalidOrigin);
    }
    Ok(())
}

/// A root array may be explicit (`[].id`) or implicit (`id`).
pub(crate) fn projection_path(path: &str) -> Result<&str, PackError> {
    let path = path.strip_prefix("[].").unwrap_or(path);
    for part in path.split('.') {
        let key = part.strip_suffix("[]").unwrap_or(part);
        if key.is_empty() || key.contains(['*', '[', ']'])
            || key.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(PackError::InvalidProjection);
        }
    }
    Ok(path)
}
