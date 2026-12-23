//! Streaming multi-encoding redactor, DNS-pinned egress guard, and fail-closed policy engine (Wave 1 Lane 3).

pub mod egress;
pub mod policy;
pub mod redactor;

pub use egress::{
    build_pinned_http_client, build_pinned_http_client_with_scheme, is_ip_blocked,
    resolve_and_validate, EgressPolicy, ValidatedEndpoint,
};
pub use policy::{evaluate_policy, PolicyContext, PolicyDecision};
pub use redactor::{Redactor, StreamRedactor, REDACTED_MARKER};
