//! Maps `BulkheadError` to HTTP responses with concise, value-free JSON bodies.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bulkhead_core::BulkheadError;
use serde_json::json;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

/// Status code and stable error code for each error kind.
pub fn classify(err: &BulkheadError) -> (StatusCode, &'static str) {
    use BulkheadError::*;
    match err {
        InvalidInput(_) => (StatusCode::BAD_REQUEST, "invalid_input"),
        CanonicalizationFailed(_) => (StatusCode::BAD_REQUEST, "canonicalization_failed"),
        Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
        Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
        EgressBlocked(_) => (StatusCode::FORBIDDEN, "egress_blocked"),
        ApprovalInvalid(_) => (StatusCode::FORBIDDEN, "approval_invalid"),
        ApprovalExpired(_) => (StatusCode::FORBIDDEN, "approval_expired"),
        NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
        DestinationPinRequired(_) => (StatusCode::CONFLICT, "destination_pin_required"),
        ReplayDetected(_) => (StatusCode::CONFLICT, "replay_detected"),
        KillSwitchActive(_) => (StatusCode::LOCKED, "killswitch_active"),
        QuotaExceeded(_) => (StatusCode::TOO_MANY_REQUESTS, "quota_exceeded"),
        AdapterError(_) => (StatusCode::BAD_GATEWAY, "adapter_error"),
        CryptoError(_) | StorageError(_) | AuditCorrupt(_) | Internal(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    }
}

impl From<BulkheadError> for ApiError {
    fn from(err: BulkheadError) -> Self {
        let (status, code) = classify(&err);
        // Server-side faults keep their detail in the log only.
        let message = if status == StatusCode::INTERNAL_SERVER_ERROR {
            tracing::error!(error = %err, "internal broker error");
            "internal error".to_string()
        } else {
            err.to_string()
        };
        Self {
            status,
            code,
            message,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(json!({ "error": self.code, "message": self.message })),
        )
            .into_response();
        if self.status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}
