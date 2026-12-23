//! HTTP routes. Handlers only parse, authenticate, and delegate to `BrokerState`.

use std::net::SocketAddr;

use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use bulkhead_core::{
    ApprovalSeal, AuditEntry, BulkheadError, CapabilityRequest, CapabilityResponse, Result,
    Role, SecretMeta, SecretString, SignedKillSwitch, SyncManifest, SyncPlanSummary,
    SyncTargetResult, TokenMeta,
};
use bulkhead_store::AuditVerificationReport;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::auth::{from_strict_value, Authenticated, StrictJson, StrictJsonValue};
use crate::error::ApiError;
use crate::service::{BrokerState, HealthStatus, TokenSpec};

type ApiResult<T> = std::result::Result<Json<T>, ApiError>;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpsertSecretBody {
    tenant: String,
    vault: String,
    name: String,
    #[serde(default)]
    allowed_targets: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct SecretsQuery {
    tenant: String,
    vault: String,
}

#[derive(Debug, Deserialize)]
struct TenantQuery {
    tenant: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    tenant: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Serialize)]
struct MintTokenResponse {
    meta: TokenMeta,
    raw_token: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecuteSyncBody {
    manifest: SyncManifest,
    #[serde(default)]
    approval: Option<ApprovalSeal>,
    #[serde(default)]
    dry_run: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CallBody {
    request: CapabilityRequest,
    #[serde(default)]
    approval: Option<ApprovalSeal>,
}

async fn healthz(State(state): State<BrokerState>) -> Json<HealthStatus> {
    Json(state.health(Utc::now()))
}

/// The secret value is moved out of the parsed tree into a zeroizing `SecretString`
/// without an intermediate typed copy.
async fn upsert_secret(
    State(state): State<BrokerState>,
    Authenticated(actor): Authenticated,
    StrictJsonValue(mut body): StrictJsonValue,
) -> ApiResult<SecretMeta> {
    let value = match body.as_object_mut().and_then(|o| o.remove("value")) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(SecretString::new(s)),
        Some(_) => {
            return Err(ApiError::from(BulkheadError::InvalidInput(
                "value must be a string".into(),
            )))
        }
    };
    let req: UpsertSecretBody = from_strict_value(body)?;
    let meta = state.upsert_secret(
        &actor,
        &req.tenant,
        &req.vault,
        &req.name,
        value,
        req.allowed_targets,
        Utc::now(),
    )?;
    Ok(Json(meta))
}

async fn list_secrets(
    State(state): State<BrokerState>,
    Authenticated(actor): Authenticated,
    Query(q): Query<SecretsQuery>,
) -> ApiResult<Vec<SecretMeta>> {
    Ok(Json(state.list_secrets(&actor, &q.tenant, &q.vault, Utc::now())?))
}

async fn delete_secret(
    State(state): State<BrokerState>,
    Authenticated(actor): Authenticated,
    Path((tenant, vault, name)): Path<(String, String, String)>,
) -> ApiResult<Value> {
    let deleted = state.delete_secret(&actor, &tenant, &vault, &name, Utc::now())?;
    Ok(Json(json!({ "deleted": deleted })))
}

async fn mint_token(
    State(state): State<BrokerState>,
    Authenticated(actor): Authenticated,
    StrictJson(spec): StrictJson<TokenSpec>,
) -> std::result::Result<(StatusCode, Json<MintTokenResponse>), ApiError> {
    let (meta, raw) = state.mint_token(&actor, &spec, Utc::now())?;
    Ok((
        StatusCode::CREATED,
        Json(MintTokenResponse {
            meta,
            raw_token: raw.expose().to_owned(),
        }),
    ))
}

async fn list_tokens(
    State(state): State<BrokerState>,
    Authenticated(actor): Authenticated,
    Query(q): Query<TenantQuery>,
) -> ApiResult<Vec<TokenMeta>> {
    Ok(Json(state.list_tokens(&actor, q.tenant.as_deref(), Utc::now())?))
}

async fn revoke_token(
    State(state): State<BrokerState>,
    Authenticated(actor): Authenticated,
    Path(token_id): Path<String>,
) -> ApiResult<Value> {
    let revoked = state.revoke_token(&actor, &token_id, Utc::now())?;
    Ok(Json(json!({ "revoked": revoked })))
}

async fn plan_sync(
    State(state): State<BrokerState>,
    Authenticated(actor): Authenticated,
    StrictJson(manifest): StrictJson<SyncManifest>,
) -> ApiResult<SyncPlanSummary> {
    Ok(Json(state.plan_sync(&actor, &manifest, Utc::now())?))
}

async fn execute_sync(
    State(state): State<BrokerState>,
    Authenticated(actor): Authenticated,
    StrictJson(body): StrictJson<ExecuteSyncBody>,
) -> ApiResult<Vec<SyncTargetResult>> {
    let results = state
        .execute_sync(
            &actor,
            &body.manifest,
            body.approval.as_ref(),
            body.dry_run,
            Utc::now(),
        )
        .await?;
    Ok(Json(results))
}

async fn call(
    State(state): State<BrokerState>,
    Authenticated(actor): Authenticated,
    StrictJson(body): StrictJson<CallBody>,
) -> ApiResult<CapabilityResponse> {
    let response = state
        .execute_capability(&actor, &body.request, body.approval.as_ref(), Utc::now())
        .await?;
    Ok(Json(response))
}

async fn list_audit(
    State(state): State<BrokerState>,
    Authenticated(actor): Authenticated,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Vec<AuditEntry>> {
    Ok(Json(state.list_audit(
        &actor,
        q.tenant.as_deref(),
        q.limit,
        Utc::now(),
    )?))
}

async fn verify_audit(
    State(state): State<BrokerState>,
    Authenticated(actor): Authenticated,
) -> ApiResult<AuditVerificationReport> {
    Ok(Json(state.verify_audit(&actor, Utc::now())?))
}

/// The Ed25519 signature is the authority; the bearer token only attributes the change.
async fn update_killswitch(
    State(state): State<BrokerState>,
    Authenticated(actor): Authenticated,
    StrictJson(signed): StrictJson<SignedKillSwitch>,
) -> ApiResult<Value> {
    if !matches!(actor.role, Role::Admin | Role::Approver) {
        return Err(ApiError::from(BulkheadError::Forbidden(
            "admin or approver token required".into(),
        )));
    }
    let level = state.update_killswitch(signed, &actor.token_id, Utc::now())?;
    Ok(Json(json!({ "effective_level": level })))
}

pub fn build_router(state: BrokerState) -> Router {
    let max_body_bytes = state.config().max_body_bytes;
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/secrets", post(upsert_secret).get(list_secrets))
        .route("/v1/secrets/{tenant}/{vault}/{name}", delete(delete_secret))
        .route("/v1/tokens", post(mint_token).get(list_tokens))
        .route("/v1/tokens/{token_id}", delete(revoke_token))
        .route("/v1/sync/plan", post(plan_sync))
        .route("/v1/sync/execute", post(execute_sync))
        .route("/v1/call", post(call))
        .route("/v1/audit", get(list_audit))
        .route("/v1/audit/verify", get(verify_audit))
        .route("/v1/killswitch", post(update_killswitch))
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .with_state(state)
}

pub async fn serve(bind: SocketAddr, state: BrokerState) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| BulkheadError::Internal(format!("failed to bind {bind}: {e}")))?;
    tracing::info!(%bind, "bulkhead broker listening");
    axum::serve(listener, build_router(state))
        .await
        .map_err(|e| BulkheadError::Internal(format!("server error: {e}")))
}
