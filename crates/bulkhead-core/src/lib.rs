#![forbid(unsafe_code)]

pub mod canonical;
pub mod error;
pub mod secret;
pub mod types;

pub use canonical::{
    canonical_json_bytes, canonical_sha256_hex, parse_json_no_duplicates, CanonicalHost,
    CanonicalPath, HostPattern,
};
pub use error::{BulkheadError, Result};
pub use secret::{
    validate_slug, SecretBytes, SecretName, SecretString, TargetRef, ALLOWED_TARGET_SCHEMES,
    RESERVED_SECRET_PREFIXES,
};
pub use types::*;
