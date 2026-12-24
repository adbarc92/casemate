use serde::{Deserialize, Serialize};
use std::collections::HashSet;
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
            if op.id.trim().is_empty() || op.id.contains('*') || op.method.contains('*')
                || op.allowed_params.iter().any(|p| p.contains('*'))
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
            for path in &op.response_projection {
                projection_path(path)?;
            }
        }
        Ok(())
    }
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
