use std::{net::Ipv4Addr, time::Duration};

use casemate_core::{CasemateError, CanonicalHost, Result, SyncTargetResult};
use casemate_guard::{
    build_pinned_http_client_with_scheme, resolve_and_validate, EgressPolicy, ValidatedEndpoint,
};
use reqwest::header::{ACCEPT_ENCODING, CONTENT_ENCODING};
use reqwest::{Client, Method, Response, Url};
use serde_json::Value;

use crate::{redaction::ResponseRedactor, AdapterEndpointConfig, ResolvedTargetSecrets};

pub(crate) async fn pinned_client(
    url: &Url,
    policy: &EgressPolicy,
    timeout: Duration,
) -> Result<Client> {
    let host = CanonicalHost::parse(url.host_str().unwrap_or_default())?;
    let https = match url.scheme() {
        "https" => true,
        "http" if policy.allow_loopback_for_tests => false,
        _ => return Err(CasemateError::EgressBlocked("HTTPS required".into())),
    };
    let port = url.port_or_known_default().unwrap_or_default();

    // Reserved .localhost names need not resolve through the OS resolver. Give
    // offline mocks a deterministic loopback pin, still subject to the allowlist.
    let endpoint = if policy.allow_loopback_for_tests && host.as_str().ends_with(".localhost") {
        if port == 0 || !policy.allowed_hosts.iter().any(|p| p.matches(&host)) {
            return Err(CasemateError::EgressBlocked("mock endpoint denied".into()));
        }
        ValidatedEndpoint {
            host,
            port,
            pinned_addrs: vec![(Ipv4Addr::LOCALHOST, port).into()],
        }
    } else {
        resolve_and_validate(&host, port, policy)
            .await
            .map_err(|_| CasemateError::EgressBlocked("destination denied or unresolved".into()))?
    };
    if !https
        && !endpoint
            .pinned_addrs
            .iter()
            .all(|addr| addr.ip().is_loopback())
    {
        return Err(CasemateError::EgressBlocked(
            "HTTP requires loopback".into(),
        ));
    }
    // The guard disables both redirects and proxies.
    build_pinned_http_client_with_scheme(&endpoint, timeout, https)
        .map_err(|_| CasemateError::AdapterError("could not build pinned client".into()))
}

// Transport errors can contain the account ID in the URL or a caller's query.
pub(crate) fn request_error(error: reqwest::Error) -> CasemateError {
    let message = if error.is_timeout() {
        "request timed out"
    } else if error.is_connect() {
        "connection failed"
    } else {
        "HTTP request failed"
    };
    CasemateError::AdapterError(message.into())
}

async fn read_limited(
    mut response: Response,
    mut remaining: usize,
    mut consume: impl FnMut(&[u8]),
) -> Result<()> {
    while let Some(chunk) = response.chunk().await.map_err(request_error)? {
        remaining = remaining
            .checked_sub(chunk.len())
            .ok_or_else(|| CasemateError::AdapterError("response exceeds size limit".into()))?;
        consume(&chunk);
    }
    Ok(())
}

pub(crate) async fn read_redacted(
    response: Response,
    redactor: &ResponseRedactor,
    limit: usize,
) -> Result<(String, usize)> {
    let mut stream = redactor.guard.stream();
    let mut output = Vec::new();
    let mut count = 0;
    read_limited(response, limit, |chunk| {
        let (bytes, n) = stream.push(chunk);
        output.extend(bytes);
        count += n;
    })
    .await?;
    let (tail, n) = stream.finish();
    output.extend(tail);
    Ok(redactor.finish((String::from_utf8_lossy(&output).into_owned(), count + n)))
}

pub(crate) struct SyncEndpoint {
    client: Client,
    url: Url,
    redactor: ResponseRedactor,
}

impl SyncEndpoint {
    pub(crate) async fn new(
        base: &str,
        path: &str,
        cfg: &AdapterEndpointConfig,
        resolved: &ResolvedTargetSecrets,
    ) -> Result<Self> {
        let invalid = || CasemateError::InvalidInput("invalid provider API base".into());
        let mut url = Url::parse(base).map_err(|_| invalid())?;
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(invalid());
        }
        url.set_path(&format!("{}{path}", url.path().trim_end_matches('/')));
        let client = pinned_client(&url, &cfg.egress_policy, cfg.timeout).await?;
        Ok(Self {
            client,
            url,
            redactor: ResponseRedactor::new(&resolved.all_secret_refs()),
        })
    }

    pub(crate) async fn send(
        &self,
        method: Method,
        token: &str,
        payload: &Value,
        result: &mut SyncTargetResult,
    ) -> Result<()> {
        let response = self
            .client
            .request(method, self.url.clone())
            .header(ACCEPT_ENCODING, "identity")
            .bearer_auth(token)
            .json(payload)
            .send()
            .await
            .map_err(request_error)?;
        for enc in response.headers().get_all(CONTENT_ENCODING) {
            let raw = enc.to_str().unwrap_or("").trim();
            if !raw.is_empty() && !raw.eq_ignore_ascii_case("identity") {
                return Err(CasemateError::AdapterError(
                    "compressed upstream sync response refused to preserve redaction".into(),
                ));
            }
        }
        let status = response.status();
        let mut body = Vec::new();
        read_limited(response, 2 * 1024 * 1024, |chunk| {
            body.extend_from_slice(chunk)
        })
        .await?;
        // Inspect the envelope before scrubbing. A secret could itself be
        // "errors" or "false", masking a provider failure on HTTP 200.
        // Require a valid JSON object envelope on HTTP 2xx so plain-text / HTML
        // proxy pages never falsely report a completed sync.
        let failed = match serde_json::from_slice::<Value>(&body) {
            Ok(json) if json.is_object() => {
                json["success"] == false
                    || json["errors"]
                        .as_array()
                        .is_some_and(|errors| !errors.is_empty())
            }
            _ => true,
        };
        result.status_code = Some(status.as_u16());
        result.ok = status.is_success() && !failed;
        result.message = if result.ok {
            "synced".into()
        } else if body.is_empty() {
            format!("provider returned {status}")
        } else {
            // Truncate only after redaction, never in the middle of a secret.
            let (text, _) = self.redactor.redact_str(&String::from_utf8_lossy(&body));
            text.trim().chars().take(256).collect()
        };
        Ok(())
    }
}
