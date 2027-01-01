//! Vault-backed OAuth2 refresh-token lifecycle manager with pinned HTTPS egress,
//! RFC 8707 resource binding, serialized refresh coordination, and crash-safe rotated-token persistence.

use crate::McpError;
use casemate_core::{parse_json_no_duplicates, CanonicalHost, HostPattern, SecretString};
use casemate_guard::{resolve_and_validate, EgressPolicy};
use chrono::{DateTime, Duration, Utc};
use reqwest::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Mutex;
use zeroize::Zeroize;

const REFRESH_SKEW_SECS: i64 = 60;
const MAX_EXPIRES_IN_SECS: i64 = 86_400;
const DEFAULT_EXPIRES_IN_SECS: i64 = 3600;
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_HISTORICAL_REDACTION_SECRETS: usize = 16;

/// Encrypted JSON payload stored inside a write-only Casemate vault secret for OAuth2 refresh.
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
    /// Optional RFC 8707 resource indicator (absolute URI without fragment) binding refreshed tokens.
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

fn validate_rfc8707_resource(raw: &str) -> Result<(), McpError> {
    if raw.is_empty()
        || !raw.is_ascii()
        || raw.contains('\\')
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(McpError::InvalidRequest(
            "OAuth2 RFC 8707 resource must be a valid ASCII absolute URI without whitespace or backslashes".into(),
        ));
    }
    let bytes = raw.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'%'
            && (i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit())
        {
            return Err(McpError::InvalidRequest(
                "OAuth2 RFC 8707 resource contains malformed percent-encoding".into(),
            ));
        }
    }
    let parsed = Url::parse(raw).map_err(|_| {
        McpError::InvalidRequest("OAuth2 RFC 8707 resource must be a valid absolute URI".into())
    })?;
    if !matches!(parsed.scheme(), "https" | "http")
        || !parsed.has_host()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(McpError::InvalidRequest(
            "OAuth2 RFC 8707 resource must be an absolute http(s) URI without fragment or credentials"
                .into(),
        ));
    }
    Ok(())
}

impl OAuth2TokenRecord {
    pub fn from_secret_json(secret: &SecretString) -> Result<Self, McpError> {
        let value = parse_json_no_duplicates(secret.expose())
            .map_err(|_| McpError::InvalidRequest("invalid OAuth2 vault secret JSON".into()))?;
        let parsed: Self = serde_json::from_value(value)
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
        if let Some(res) = self.resource.as_deref() {
            validate_rfc8707_resource(res)?;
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

/// Callback invoked under the refresh lock to reload the authoritative vault record when another
/// process may have rotated the OAuth2 credentials concurrently.
pub type OAuth2ReloadFn =
    Box<dyn Fn() -> Result<Option<OAuth2TokenRecord>, McpError> + Send + Sync>;

/// Optional cross-process lock factory coordinating refreshes across multiple broker processes.
pub type OAuth2LockGuard = Box<dyn Send>;
pub type OAuth2LockFn = Box<dyn Fn() -> Result<OAuth2LockGuard, McpError> + Send + Sync>;

struct OAuth2State {
    record: OAuth2TokenRecord,
    /// True when the token endpoint rotated/minted a newer record that has not yet been
    /// durably persisted to the vault; prevents discarding a rotated single-use refresh token.
    pending_persist: bool,
    /// Recently rotated access/refresh tokens retained strictly for response redaction.
    historical_secrets: Vec<SecretString>,
}

impl OAuth2State {
    fn remember_secret(&mut self, value: &str) {
        if value.is_empty() {
            return;
        }
        if self.historical_secrets.iter().any(|s| s.expose() == value) {
            return;
        }
        if self.historical_secrets.len() >= MAX_HISTORICAL_REDACTION_SECRETS {
            self.historical_secrets.remove(0);
        }
        self.historical_secrets
            .push(SecretString::new(value.to_owned()));
    }

    fn adopt_record(&mut self, next: OAuth2TokenRecord) {
        let prev_rt = self.record.refresh_token.clone();
        let prev_at = self.record.access_token.clone();
        let prev_cs = self.record.client_secret.clone();
        self.remember_secret(&prev_rt);
        if let Some(at) = prev_at.as_deref() {
            self.remember_secret(at);
        }
        if let Some(cs) = prev_cs.as_deref() {
            self.remember_secret(cs);
        }
        self.record = next;
    }
}

pub struct OAuth2CredentialManager {
    state: Mutex<OAuth2State>,
    refresh_lock: tokio::sync::Mutex<()>,
    allow_loopback: bool,
    timeout_secs: u64,
    persist: Option<OAuth2PersistFn>,
    reload: Option<OAuth2ReloadFn>,
    cross_process_lock: Option<OAuth2LockFn>,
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
            state: Mutex::new(OAuth2State {
                record,
                pending_persist: false,
                historical_secrets: Vec::new(),
            }),
            refresh_lock: tokio::sync::Mutex::new(()),
            allow_loopback,
            timeout_secs: 20,
            persist,
            reload: None,
            cross_process_lock: None,
        })
    }

    /// Attach optional vault reload and cross-process lock callbacks for multi-process coordination.
    pub fn with_coordination(
        mut self,
        reload: Option<OAuth2ReloadFn>,
        cross_process_lock: Option<OAuth2LockFn>,
    ) -> Self {
        self.reload = reload;
        self.cross_process_lock = cross_process_lock;
        self
    }

    /// Snapshot all currently sensitive and recently rotated OAuth2 strings for response redaction.
    pub fn redaction_secrets(&self) -> Vec<SecretString> {
        let Ok(guard) = self.state.lock() else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(3 + guard.historical_secrets.len());
        out.push(SecretString::new(guard.record.refresh_token.clone()));
        if let Some(cs) = &guard.record.client_secret {
            if !cs.is_empty() {
                out.push(SecretString::new(cs.clone()));
            }
        }
        if let Some(at) = &guard.record.access_token {
            if !at.is_empty() {
                out.push(SecretString::new(at.clone()));
            }
        }
        for prev in &guard.historical_secrets {
            if !prev.is_empty() {
                out.push(prev.clone_secret());
            }
        }
        out
    }

    fn persist_record(&self, record: &OAuth2TokenRecord) -> Result<(), McpError> {
        if let Some(persist) = &self.persist {
            let serialized = serde_json::to_string(record).map_err(|_| {
                McpError::OperationDenied("failed to encode refreshed oauth2 record".into())
            })?;
            persist(&SecretString::new(serialized))?;
        }
        Ok(())
    }

    fn is_token_fresh(record: &OAuth2TokenRecord, now: DateTime<Utc>) -> Option<SecretString> {
        let (Some(token), Some(exp)) = (&record.access_token, record.expires_at) else {
            return None;
        };
        if !token.is_empty()
            && is_valid_oauth_token_header_value(token)
            && exp > now + Duration::seconds(REFRESH_SKEW_SECS)
        {
            Some(SecretString::new(token.clone()))
        } else {
            None
        }
    }

    /// Return a valid access token, coordinating concurrent callers (and processes when configured)
    /// so only one refresh runs at a time, reloading newer vault rotations cleanly, and preserving
    /// rotated single-use refresh tokens across transient persistence failures.
    pub async fn access_token(&self, now: DateTime<Utc>) -> Result<SecretString, McpError> {
        // Fast path: non-expired cached access token with no pending persistence retry.
        {
            let guard = self
                .state
                .lock()
                .map_err(|_| McpError::OperationDenied("oauth2 mutex poisoned".into()))?;
            if !guard.pending_persist {
                if let Some(tok) = Self::is_token_fresh(&guard.record, now) {
                    return Ok(tok);
                }
            }
        }

        // Serialize refreshes so concurrent callers never submit the same single-use refresh token.
        let _refresh_guard = self.refresh_lock.lock().await;
        let _proc_lock = match &self.cross_process_lock {
            Some(lock_fn) => Some(lock_fn()?),
            None => None,
        };

        // Re-check under locks: flush any pending rotated record first, then reload from vault
        // if another process rotated the credentials concurrently, then reuse cached token if valid.
        let snapshot = {
            let (pending, rec_copy) = {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| McpError::OperationDenied("oauth2 mutex poisoned".into()))?;
                (guard.pending_persist, guard.record.clone())
            };
            if pending {
                match self.persist_record(&rec_copy) {
                    Ok(()) => {
                        let mut guard = self
                            .state
                            .lock()
                            .map_err(|_| McpError::OperationDenied("oauth2 mutex poisoned".into()))?;
                        guard.pending_persist = false;
                    }
                    Err(persist_err) => {
                        // If another process concurrently advanced the vault record, adopt it
                        // instead of staying wedged on a stale expected version.
                        if let Some(reload) = &self.reload {
                            if let Ok(Some(reloaded)) = reload() {
                                let mut guard = self.state.lock().map_err(|_| {
                                    McpError::OperationDenied("oauth2 mutex poisoned".into())
                                })?;
                                guard.adopt_record(reloaded);
                                guard.pending_persist = false;
                                if let Some(tok) = Self::is_token_fresh(&guard.record, now) {
                                    return Ok(tok);
                                }
                            } else {
                                return Err(persist_err);
                            }
                        } else {
                            return Err(persist_err);
                        }
                    }
                }
            } else if let Some(reload) = &self.reload {
                if let Some(reloaded) = reload()? {
                    let mut guard = self
                        .state
                        .lock()
                        .map_err(|_| McpError::OperationDenied("oauth2 mutex poisoned".into()))?;
                    guard.adopt_record(reloaded);
                }
            }
            let guard = self
                .state
                .lock()
                .map_err(|_| McpError::OperationDenied("oauth2 mutex poisoned".into()))?;
            if let Some(tok) = Self::is_token_fresh(&guard.record, now) {
                return Ok(tok);
            }
            guard.record.clone()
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
            .user_agent("casemate-v2");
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
            .filter(|s| is_valid_oauth_token_header_value(s))
            .ok_or_else(|| {
                McpError::OperationDenied("oauth2 response missing valid access_token".into())
            })?
            .to_owned();
        let expires_in = match parsed.get("expires_in") {
            None | Some(Value::Null) => DEFAULT_EXPIRES_IN_SECS,
            Some(v) => {
                let raw = v.as_i64().ok_or_else(|| {
                    McpError::OperationDenied("oauth2 response has invalid expires_in".into())
                })?;
                if raw <= 0 {
                    return Err(McpError::OperationDenied(
                        "oauth2 response has non-positive expires_in".into(),
                    ));
                }
                raw.min(MAX_EXPIRES_IN_SECS)
            }
        };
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

        // Install the rotated record in memory FIRST with pending_persist=true so a transient
        // vault write failure never discards a provider-rotated single-use refresh token.
        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| McpError::OperationDenied("oauth2 mutex poisoned".into()))?;
            guard.adopt_record(updated.clone());
            guard.pending_persist = self.persist.is_some();
        }

        self.persist_record(&updated)?;

        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| McpError::OperationDenied("oauth2 mutex poisoned".into()))?;
            guard.pending_persist = false;
        }

        Ok(SecretString::new(new_access))
    }
}

/// Validates that an OAuth2 access token contains only visible ASCII bytes (RFC 6750 / HTTP header safe),
/// preventing whitespace or non-ASCII characters from poisoning cached credentials.
fn is_valid_oauth_token_header_value(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    };
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[test]
    fn validates_rfc8707_resource_indicators_strictly() {
        let base = OAuth2TokenRecord {
            token_url: "https://auth.example.com/oauth/token".into(),
            client_id: "cid".into(),
            client_secret: None,
            refresh_token: "rt_1".into(),
            access_token: None,
            expires_at: None,
            scope: None,
            resource: Some("https://api.example.com/v1".into()),
        };
        assert!(base.validate().is_ok());

        for bad in [
            "",
            "/relative/path",
            "api.example.com",
            "https://api.example.com#frag",
            "https://user:pass@api.example.com",
            "ftp://api.example.com",
            "https://api.example.com/with space",
            "https://api.example.com/%ZZ",
            "https://api.example.com/%2",
            "https://api.example.com\\evil",
        ] {
            let mut r = base.clone();
            r.resource = Some(bad.into());
            assert!(r.validate().is_err(), "expected RFC 8707 rejection for {bad:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn serializes_concurrent_refreshes_and_recovers_from_transient_persist_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token_hits = Arc::new(AtomicUsize::new(0));
        let token_hits_bg = token_hits.clone();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            token_hits_bg.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(stream);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                reader.read_line(&mut head).await.unwrap();
            }
            let len: usize = head
                .to_ascii_lowercase()
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).await.unwrap();
            // Simulate small network delay so concurrent callers contend on refresh_lock.
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            let resp = serde_json::json!({
                "access_token": "at_single_flight",
                "expires_in": 3600,
                "refresh_token": "rt_rotated_once"
            })
            .to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp.len(),
                resp
            );
            reader.get_mut().write_all(http.as_bytes()).await.unwrap();
        });

        let fail_first_persist = Arc::new(AtomicBool::new(true));
        let persisted_payload = Arc::new(Mutex::new(String::new()));
        let f_flag = fail_first_persist.clone();
        let p_buf = persisted_payload.clone();
        let persist_fn: OAuth2PersistFn = Box::new(move |secret: &SecretString| {
            if f_flag.swap(false, Ordering::SeqCst) {
                return Err(McpError::OperationDenied("transient sqlite busy".into()));
            }
            *p_buf.lock().unwrap() = secret.expose().to_owned();
            Ok(())
        });

        let mgr = Arc::new(
            OAuth2CredentialManager::new(
                OAuth2TokenRecord {
                    token_url: format!("http://{addr}/oauth/token"),
                    client_id: "cid".into(),
                    client_secret: Some("csec".into()),
                    refresh_token: "rt_orig".into(),
                    access_token: None,
                    expires_at: None,
                    scope: None,
                    resource: Some("https://api.example.com".into()),
                },
                true,
                Some(persist_fn),
            )
            .unwrap(),
        );

        let now = Utc::now();
        // Two concurrent callers: the first hits the token server, fails on transient persist,
        // preserves the rotated token; the second retries persist and succeeds without hitting
        // the token server a second time!
        let (r1, r2) = tokio::join!(mgr.access_token(now), mgr.access_token(now));
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(token_hits.load(Ordering::SeqCst), 1);
        let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
        assert_eq!(ok_count, 1, "one caller fails transient persist, second retries & succeeds");
        let persisted = persisted_payload.lock().unwrap().clone();
        assert!(persisted.contains("rt_rotated_once"));
        assert!(persisted.contains("at_single_flight"));

        // Subsequent call reuses cached access_token with zero extra network hits.
        let tok3 = mgr.access_token(now).await.unwrap();
        assert_eq!(tok3.expose(), "at_single_flight");
        assert_eq!(token_hits.load(Ordering::SeqCst), 1);
    }
}
