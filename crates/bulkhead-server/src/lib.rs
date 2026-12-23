//! Async Axum HTTP broker service: constant-time bearer auth, fail-closed kill switch,
//! Ed25519-approved sync and capability calls, and a value-free hash-chained audit log.
#![deny(unsafe_code)]

pub mod auth;
pub mod config;
pub mod error;
pub mod routes;
pub mod service;

pub use auth::{Authenticated, StrictJson, StrictJsonValue};
pub use config::{disable_core_dumps, BrokerConfig, DEFAULT_MAX_BODY_BYTES};
pub use error::ApiError;
pub use routes::{build_router, serve};
pub use service::{
    BrokerState, HealthStatus, TokenSpec, DEFAULT_AUDIT_LIMIT, GLOBAL_AUDIT_TENANT,
    MAX_AUDIT_LIMIT, MAX_SYNC_TARGETS, MAX_TOKEN_TTL_SECS,
};
