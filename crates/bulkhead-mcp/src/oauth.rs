//! Vault-backed OAuth2 refresh-token lifecycle manager with pinned HTTPS egress,
//! RFC 8707 resource binding, and atomic rotated-token persistence.

use crate::McpError;
use bulkhead_core::{parse_json_no_duplicates, CanonicalHost, HostPattern, SecretString};
use bulkhead_guard::{resolve_and_validate, EgressPolicy};
use chrono::{DateTime, Duration, Utc};
use reqwest::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Mutex;
use zeroize::Zeroize;

const REFRESH_SKEW_SECS: i64 = 60;
const MIN_EXPIRES_IN_SECS: i64 = 60;
const MAX_EXPIRES_IN_SECS: i64 = 86_400;
const DEFAULT_EXPIRES_IN_SECS: i64 = 3600;
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;

/// Encrypted JSON payload stored inside a write-only Bulkhead vault secret for OAuth2 refresh.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuth2TokenRecord {
    pub token_url: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    pub refresh_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Optional RFC 8707 resource indicator to bind refreshed access tokens to one target audience.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

impl Drop for OAuth2TokenRecord {
    fn drop(&mut self) {
        self.refresh_token.zeroize();
        if let Some(s) = &mut self.client_secret {
            s.zeroize();
        }
        if let Some(s) = &mut self.access_token {
            s.zeroize();
        }
    }
}

impl std::fmt::Debug for OAuth2TokenRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuth2TokenRecord")
            .field("token_url", &self.token_url)
            .field("client_id", &self.client_id)
            .field("has_client_secret", &self.client_secret.is_some())
            .field("has_access_token", &self.access_token.is_some())
            .field("expires_at", &self.expires_at)
            .field("scope", &self.scope)
            .field("resource", &self.resource)
            .finish()
    }
}

impl OAuth2TokenRecord {
    pub fn from_secret_json(secret: &SecretString) -> Result<Self, McpError> {
        let parsed: Self = serde_json::from_str(secret.expose())
            .map_err(|_| McpError::InvalidRequest("invalid OAuth2 vault secret JSON".into()))?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn validate(&self) -> Result<(), McpError> {
        if self.client_id.trim().is_empty()
            || self.refresh_token.trim().is_empty()
            || self.token_url.trim().is_empty()
        {
            return Err(McpError::InvalidRequest(
                "OAuth2 record requires non-empty token_url, client_id, and refresh_token".into(),
            ));
        }
        Ok(())
    }

    /// Parse and strictly validate `token_url` (HTTPS + default port 443, no userinfo/query/fragment),
    /// returning the canonical lowercase host for vault destination-pin verification.
    pub fn validated_token_host(&self, allow_loopback: bool) -> Result<(Url, String), McpError> {
        let raw = self.token_url.as_str();
        if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(McpError::InvalidRequest("invalid OAuth2 token_url".into()));
        }
        let url = Url::parse(raw)
            .map_err(|_| McpError::InvalidRequest("invalid OAuth2 token_url".into()))?;
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(McpError::InvalidRequest(
                "OAuth2 token_url must not contain credentials, query, or fragment".into(),
            ));
        }
        if allow_loopback
            && (raw.starts_with("http://127.0.0.1:") || raw.starts_with("http://[::1]:"))
        {
            let host = url
                .host_str()
                .ok_or_else(|| McpError::InvalidRequest("invalid OAuth2 token_url".into()))?
                .to_owned();
            if url.port().unwrap_or(0) == 0 {
                return Err(McpError::InvalidRequest("invalid OAuth2 token_url port".into()));
            }
            return Ok((url, host));
        }
        if url.scheme() != "https" {
            return Err(McpError::InvalidRequest(
                "OAuth2 token_url must use https://".into(),
            ));
        }
        if let Some(port) = url.port() {
            if port != 443 {
                return Err(McpError::InvalidRequest(
                    "OAuth2 token_url must use default HTTPS port 443".into(),
                ));
            }
        }
        let host_raw = url
            .host_str()
            .ok_or_else(|| McpError::InvalidRequest("OAuth2 token_url missing host".into()))?;
        let canonical = CanonicalHost::parse(host_raw)
            .map_err(|_| McpError::InvalidRequest("invalid OAuth2 token_url host".into()))?;
        Ok((url, canonical.as_str().to_owned()))
    }
}

/// Callback invoked whenever an OAuth2 refresh updates `access_token` or rotates `refresh_token`.
pub type OAuth2PersistFn = Box<dyn Fn(&SecretString) -> Result<(), McpError> + Send + Sync>;

pub struct OAuth2CredentialManager {
    state: Mutex<OAuth2TokenRecord>,
    allow_loopback: bool,
    timeout_secs: u64,
    persist: Option<OAuth2PersistFn>,
}

impl OAuth2CredentialManager {
    pub fn new(
        record: OAuth2TokenRecord,
        allow_loopback: bool,
        persist: Option<OAuth2PersistFn>,
    ) -> Result<Self, McpError> {
        record.validate()?;
        let _ = record.validated_token_host(allow_loopback)?;
        Ok(Self {
            state: Mutex::new(record),
            allow_loopback,
            timeout_secs: 20,
            persist,
        })
    }

    /// Snapshot all currently sensitive OAuth2 strings for response redaction.
    pub fn redaction_secrets(&self) -> Vec<SecretString> {
        let Ok(guard) = self.state.lock() else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(3);
        out.push(SecretString::new(guard.refresh_token.clone()));
        if let Some(cs) = &guard.client_secret {
            if !cs.is_empty() {
                out.push(SecretString::new(cs.clone()));
            }
        }
        if let Some(at) = &guard.access_token {
            if !at.is_empty() {
                out.push(SecretString::new(at.clone()));
            }
        }
        out
    }

    /// Return a valid access token, refreshing via `token_url` if missing or expiring within 60s.
    pub async fn access_token(&self, now: DateTime<Utc>) -> Result<SecretString, McpError> {
        let snapshot = {
            let guard = self
                .state
                .lock()
                .map_err(|_| McpError::OperationDenied("oauth2 mutex poisoned".into()))?;
            if let (Some(token), Some(exp)) = (&guard.access_token, guard.expires_at) {
                if !token.is_empty() && exp > now + Duration::seconds(REFRESH_SKEW_SECS) {
                    return Ok(SecretString::new(token.clone()));
                }
            }
            guard.clone()
        };

        let (url, _host) = snapshot.validated_token_host(self.allow_loopback)?;
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", snapshot.refresh_token.as_str()),
            ("client_id", snapshot.client_id.as_str()),
        ];
        if let Some(cs) = snapshot.client_secret.as_deref() {
            if !cs.is_empty() {
                form.push(("client_secret", cs));
            }
        }
        if let Some(scope) = snapshot.scope.as_deref() {
            if !scope.is_empty() {
                form.push(("scope", scope));
            }
        }
        if let Some(resource) = snapshot.resource.as_deref() {
            if !resource.is_empty() {
                form.push(("resource", resource));
            }
        }
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();

        let mut builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .timeout(std::time::Duration::from_secs(self.timeout_secs))
            .user_agent("bulkhead-v2");
        if !self.allow_loopback {
            let host = CanonicalHost::parse(
                url.host_str()
                    .ok_or_else(|| McpError::InvalidRequest("invalid OAuth2 token_url".into()))?,
            )
            .map_err(|_| McpError::InvalidRequest("invalid OAuth2 token_url host".into()))?;
            let policy = EgressPolicy {
                allowed_hosts: vec![HostPattern::Exact(host.clone())],
                allow_loopback_for_tests: false,
            };
            let endpoint = resolve_and_validate(&host, url.port().unwrap_or(443), &policy)
                .await
                .map_err(|_| McpError::OperationDenied("oauth2 egress denied".into()))?;
            builder = builder
                .https_only(true)
                .resolve_to_addrs(endpoint.host.as_str(), &endpoint.pinned_addrs);
        }

        let client = builder
            .build()
            .map_err(|_| McpError::OperationDenied("oauth2 refresh client failed".into()))?;
        let mut resp = client
            .post(url)
            .header(ACCEPT_ENCODING, "identity")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|_| McpError::OperationDenied("oauth2 token refresh failed".into()))?;
        if !resp.status().is_success() {
            return Err(McpError::OperationDenied(
                "oauth2 token endpoint returned non-success status".into(),
            ));
        }
        for enc in resp.headers().get_all(CONTENT_ENCODING).iter() {
            if !enc.as_bytes().eq_ignore_ascii_case(b"identity") {
                return Err(McpError::OperationDenied(
                    "unsupported oauth2 response encoding".into(),
                ));
            }
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|_| McpError::OperationDenied("oauth2 response read failed".into()))?
        {
            if chunk.len() > MAX_TOKEN_RESPONSE_BYTES - bytes.len() {
                return Err(McpError::OperationDenied(
                    "oauth2 token response too large".into(),
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| McpError::OperationDenied("oauth2 response not utf-8".into()))?;
        let parsed = parse_json_no_duplicates(text)
            .map_err(|_| McpError::OperationDenied("oauth2 response invalid JSON".into()))?;

        let new_access = parsed
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
            .ok_or_else(|| {
                McpError::OperationDenied("oauth2 response missing valid access_token".into())
            })?
            .to_owned();
        let expires_in = parsed
            .get("expires_in")
            .and_then(Value::as_i64)
            .unwrap_or(DEFAULT_EXPIRES_IN_SECS)
            .clamp(MIN_EXPIRES_IN_SECS, MAX_EXPIRES_IN_SECS);
        let new_refresh = parsed
            .get("refresh_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
            .map(ToOwned::to_owned);

        let mut updated = snapshot;
        updated.access_token = Some(new_access.clone());
        updated.expires_at = Some(now + Duration::seconds(expires_in));
        if let Some(rotated) = new_refresh {
            updated.refresh_token = rotated;
        }

        if let Some(persist) = &self.persist {
            let serialized = serde_json::to_string(&updated).map_err(|_| {
                McpError::OperationDenied("failed to encode refreshed oauth2 record".into())
            })?;
            persist(&SecretString::new(serialized))?;
        }

        let mut guard = self
            .state
            .lock()
            .map_err(|_| McpError::OperationDenied("oauth2 mutex poisoned".into()))?;
        *guard = updated;
        Ok(SecretString::new(new_access))
    }
}
