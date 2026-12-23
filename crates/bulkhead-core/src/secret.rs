use crate::error::{BulkheadError, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

/// Reserved secret name prefixes that cannot be written via user/admin secret endpoints.
pub const RESERVED_SECRET_PREFIXES: &[&str] = &[
    "APPROVAL_",
    "BROKER_INTERNAL_",
    "BULKHEAD_INTERNAL_",
    "KILLSWITCH_",
];

/// Zeroizing wrapper for raw secret bytes. Deliberately omits `Serialize`, `Display` plaintext,
/// and `Debug` plaintext so secrets cannot accidentally leak into JSON, logs, or audit records.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn from_slice(slice: &[u8]) -> Self {
        Self(Zeroizing::new(slice.to_vec()))
    }

    /// Explicit access boundary for secret material.
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn clone_secret(&self) -> Self {
        Self(Zeroizing::new((*self.0).clone()))
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Zeroizing wrapper for UTF-8 secret strings. Deliberately omits `Serialize`.
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(s: String) -> Self {
        Self(Zeroizing::new(s))
    }

    /// Explicit access boundary for secret material.
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn clone_secret(&self) -> Self {
        Self(Zeroizing::new((*self.0).clone()))
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Validated secret name: `^[A-Z][A-Z0-9_]{1,127}$`, rejecting reserved prefixes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SecretName(String);

impl SecretName {
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.len() < 2 || raw.len() > 128 {
            return Err(BulkheadError::InvalidInput(
                "secret name must be 2..=128 ASCII chars".into(),
            ));
        }
        let bytes = raw.as_bytes();
        if !bytes[0].is_ascii_uppercase() {
            return Err(BulkheadError::InvalidInput(
                "secret name must start with uppercase A-Z".into(),
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
        {
            return Err(BulkheadError::InvalidInput(
                "secret name may only contain A-Z, 0-9, and '_'".into(),
            ));
        }
        for prefix in RESERVED_SECRET_PREFIXES {
            if raw.starts_with(prefix) {
                return Err(BulkheadError::Forbidden(format!(
                    "secret name uses reserved internal prefix '{prefix}'"
                )));
            }
        }
        Ok(Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecretName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated tenant/vault slug: `^[a-z0-9][a-z0-9_-]{0,63}$`.
pub fn validate_slug(raw: &str, label: &str) -> Result<String> {
    if raw.is_empty() || raw.len() > 64 {
        return Err(BulkheadError::InvalidInput(format!(
            "{label} must be 1..=64 chars"
        )));
    }
    let bytes = raw.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(BulkheadError::InvalidInput(format!(
            "{label} must start with a-z or 0-9"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(BulkheadError::InvalidInput(format!(
            "{label} may only contain a-z, 0-9, '-', '_'"
        )));
    }
    Ok(raw.to_string())
}

pub const ALLOWED_TARGET_SCHEMES: &[&str] =
    &["cf-pages", "cf-worker", "fly", "gh-actions", "http"];

/// Validated target reference: `<scheme>:<name>` with strict character and traversal rules.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TargetRef(String);

impl TargetRef {
    pub fn parse(raw: &str) -> Result<Self> {
        let Some((scheme, rest)) = raw.split_once(':') else {
            return Err(BulkheadError::InvalidInput(
                "target must have '<scheme>:<name>' format".into(),
            ));
        };
        if !ALLOWED_TARGET_SCHEMES.contains(&scheme) {
            return Err(BulkheadError::Forbidden(format!(
                "target scheme '{scheme}' is not allowlisted"
            )));
        }
        if rest.is_empty() || rest.len() > 128 {
            return Err(BulkheadError::InvalidInput(
                "target name must be 1..=128 chars".into(),
            ));
        }
        if rest.contains("..") || rest.contains('/') || rest.contains('\\') || rest.contains(':') {
            return Err(BulkheadError::InvalidInput(
                "target name contains forbidden path/delimiter sequence".into(),
            ));
        }
        let bytes = rest.as_bytes();
        if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
            return Err(BulkheadError::InvalidInput(
                "target name must start with a-z or 0-9".into(),
            ));
        }
        if !bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_' || *b == b'.'
        }) {
            return Err(BulkheadError::InvalidInput(
                "target name may only contain a-z, 0-9, '-', '_', '.'".into(),
            ));
        }
        Ok(Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn scheme(&self) -> &str {
        self.0.split_once(':').map(|(s, _)| s).unwrap_or("")
    }

    pub fn name(&self) -> &str {
        self.0.split_once(':').map(|(_, n)| n).unwrap_or("")
    }
}

impl fmt::Display for TargetRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
