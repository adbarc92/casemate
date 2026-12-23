//! Request extractors: constant-time bearer auth and duplicate-key-rejecting JSON bodies.

use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::{header::AUTHORIZATION, request::Parts, StatusCode};
use bulkhead_core::{parse_json_no_duplicates, TokenMeta};
use chrono::Utc;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::ApiError;
use crate::service::BrokerState;

/// Authenticated caller. Rejects with `401` for missing, malformed, unknown, revoked, or
/// expired tokens without distinguishing between them.
#[derive(Debug, Clone)]
pub struct Authenticated(pub TokenMeta);

fn bearer(parts: &Parts) -> Option<&str> {
    let value = parts.headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    Some(token.trim())
}

impl FromRequestParts<BrokerState> for Authenticated {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &BrokerState,
    ) -> Result<Self, Self::Rejection> {
        // A missing header still runs the full constant-time verify against an empty token.
        let raw = bearer(parts).unwrap_or("");
        state
            .authenticate(raw, Utc::now())
            .map(Authenticated)
            .map_err(ApiError::from)
    }
}

/// Parses the body with `parse_json_no_duplicates` before typed deserialization.
pub fn parse_strict_value(bytes: &[u8]) -> Result<Value, ApiError> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        ApiError::new(StatusCode::BAD_REQUEST, "invalid_input", "body must be UTF-8 JSON")
    })?;
    parse_json_no_duplicates(text).map_err(ApiError::from)
}

pub fn from_strict_value<T: DeserializeOwned>(value: Value) -> Result<T, ApiError> {
    serde_json::from_value(value).map_err(|e| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            format!("invalid request body: {e}"),
        )
    })
}

async fn read_body<S: Send + Sync>(req: Request, state: &S) -> Result<Bytes, ApiError> {
    Bytes::from_request(req, state).await.map_err(|rejection| {
        let status = rejection.status();
        let code = if status == StatusCode::PAYLOAD_TOO_LARGE {
            "payload_too_large"
        } else {
            "invalid_body"
        };
        ApiError::new(status, code, "request body could not be read")
    })
}

/// Raw strict JSON tree, for handlers that must move fields out before typing.
pub struct StrictJsonValue(pub Value);

impl<S: Send + Sync> FromRequest<S> for StrictJsonValue {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = read_body(req, state).await?;
        parse_strict_value(&bytes).map(StrictJsonValue)
    }
}

/// Typed JSON body that rejects duplicate keys at every nesting level.
pub struct StrictJson<T>(pub T);

impl<T, S> FromRequest<S> for StrictJson<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = read_body(req, state).await?;
        let value = parse_strict_value(&bytes)?;
        from_strict_value(value).map(StrictJson)
    }
}
