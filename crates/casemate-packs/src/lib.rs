#![forbid(unsafe_code)]
//! Declarative API capabilities, positive response projection and OpenAPI import.

pub mod builtin;
pub mod compiler;
pub mod projector;
pub mod schema;

pub use builtin::{builtin_cloudflare_pack, builtin_github_pack, builtin_private_saas_sample_pack};
pub use compiler::compile_openapi_json;
pub use projector::{project_response_json, ProjectedResponse};
pub use schema::{
    is_forbidden_param_header, is_valid_email_domain, is_valid_email_for_domain, AuthPlacement,
    BodyEncoding, BodyPredicate, CapabilityPack, PackError, PackOperation, PackRiskClass,
    PackTrustTier,
};

#[cfg(test)]
mod tests;
