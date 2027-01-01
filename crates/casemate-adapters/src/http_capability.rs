use std::{collections::BTreeMap, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use casemate_core::{
    parse_json_no_duplicates, AuthInjection, CasemateError, CanonicalHost, CanonicalPath,
    CapabilityRequest, CapabilityResponse, Result, SecretString, TargetRef,
};
use casemate_guard::EgressPolicy;
use http::{header::*, Method};
use reqwest::Url;
use serde_json::Value;

use crate::redaction::ResponseRedactor;
use crate::transport::{pinned_client, read_redacted, request_error};

#[derive(Clone, Debug)]
pub struct HttpCapabilityConfig {
    pub egress_policy: EgressPolicy,
    /// An empty list denies every path. Use an explicit "/" to allow all.
    pub allowed_path_prefixes: Vec<CanonicalPath>,
    pub timeout: Duration,
    pub max_response_bytes: usize,
    pub port_override_for_tests: Option<u16>,
    pub https_only: bool,
}

impl Default for HttpCapabilityConfig {
    fn default() -> Self {
        Self {
            egress_policy: EgressPolicy::default(),
            allowed_path_prefixes: Vec::new(),
            timeout: Duration::from_secs(30),
            max_response_bytes: 2 * 1024 * 1024,
            port_override_for_tests: None,
            https_only: true,
        }
    }
}

fn destination(req: &CapabilityRequest, cfg: &HttpCapabilityConfig) -> Result<Url> {
    let target = TargetRef::parse(&req.target)
        .map_err(|_| CasemateError::InvalidInput("invalid capability target".into()))?;
    if target.scheme() != "http" {
        return Err(CasemateError::Forbidden(
            "expected HTTP capability target".into(),
        ));
    }
    let host = CanonicalHost::parse(&req.host)?;
    if host.as_str() != req.host {
        return Err(CasemateError::CanonicalizationFailed(
            "host must be lowercase".into(),
        ));
    }
    let path = CanonicalPath::parse(&req.path)?;
    if !cfg
        .allowed_path_prefixes
        .iter()
        .any(|prefix| path.under_prefix(prefix))
    {
        return Err(CasemateError::Forbidden("path is not allowed".into()));
    }
    if cfg.port_override_for_tests.is_some() && !cfg.egress_policy.allow_loopback_for_tests {
        return Err(CasemateError::Forbidden(
            "port override requires test config".into(),
        ));
    }
    let scheme = if cfg.https_only { "https" } else { "http" };
    let invalid = || CasemateError::InvalidInput("invalid capability URL".into());
    let mut url = Url::parse(&format!("{scheme}://{host}")).map_err(|_| invalid())?;
    if url.host_str() != Some(host.as_str()) {
        return Err(invalid());
    }
    url.set_port(cfg.port_override_for_tests)
        .map_err(|_| invalid())?;
    url.set_path(path.as_str());
    if let Some(q) = req.query.as_deref() {
        let trimmed_q = q.strip_prefix('?').unwrap_or(q);
        for segment in trimmed_q.split(';') {
            for (k, _) in url::form_urlencoded::parse(segment.as_bytes()) {
                if k.eq_ignore_ascii_case("_method") {
                    return Err(CasemateError::Forbidden(
                        "query method override parameter is forbidden".into(),
                    ));
                }
            }
        }
    }
    url.set_query(req.query.as_deref());
    Ok(url)
}

// HeaderName normalizes case before either the caller or injection check.
fn reserved(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "host"
            | "authorization"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "accept-encoding"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "proxy-connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "upgrade"
            | "x-http-method-override"
            | "x-http-method"
            | "x-method-override"
            | "x-method"
    )
}

fn header_name(name: &str) -> Result<HeaderName> {
    HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| CasemateError::InvalidInput("invalid header name".into()))
}

fn header_value(value: &str) -> Result<HeaderValue> {
    HeaderValue::from_str(value)
        .map_err(|_| CasemateError::InvalidInput("invalid header value".into()))
}

fn inject(
    req: &CapabilityRequest,
    secret: &SecretString,
    headers: &mut HeaderMap,
    body: &mut Option<String>,
) -> Result<Option<SecretString>> {
    let mut basic = None;
    let (name, mut value) = match &req.auth_injection {
        AuthInjection::BearerHeader => (
            AUTHORIZATION,
            header_value(&format!("Bearer {}", secret.expose()))?,
        ),
        AuthInjection::BasicHeader { username } => {
            if username.contains(':') {
                return Err(CasemateError::InvalidInput("invalid Basic username".into()));
            }
            // Base64(username:password) need not contain base64(password).
            let credentials = SecretString::new(format!("{username}:{}", secret.expose()));
            let value = header_value(&format!(
                "Basic {}",
                STANDARD.encode(credentials.as_bytes())
            ))?;
            basic = Some(credentials);
            (AUTHORIZATION, value)
        }
        AuthInjection::CustomHeader { header_name: name } => {
            let name = header_name(name)?;
            if reserved(&name) {
                return Err(CasemateError::Forbidden("reserved auth header".into()));
            }
            (name, header_value(secret.expose())?)
        }
        AuthInjection::JsonBodyField { field_name } => {
            let invalid = || {
                CasemateError::InvalidInput("expected a JSON object without duplicate keys".into())
            };
            let mut json =
                parse_json_no_duplicates(body.as_deref().unwrap_or("{}")).map_err(|_| invalid())?;
            json.as_object_mut()
                .ok_or_else(invalid)?
                .insert(field_name.clone(), Value::String(secret.expose().into()));
            *body = Some(json.to_string());
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            return Ok(None);
        }
    };
    value.set_sensitive(true);
    headers.insert(name, value);
    Ok(basic)
}

pub async fn execute_http_capability(
    req: &CapabilityRequest,
    secret: &SecretString,
    extra_secrets_to_redact: &[&SecretString],
    cfg: &HttpCapabilityConfig,
) -> Result<CapabilityResponse> {
    let url = destination(req, cfg)?;
    let method = match req.method.as_str() {
        "GET" => Method::GET,
        "HEAD" => Method::HEAD,
        "POST" => Method::POST,
        "PUT" => Method::PUT,
        "PATCH" => Method::PATCH,
        "DELETE" => Method::DELETE,
        _ => return Err(CasemateError::Forbidden("HTTP method denied".into())),
    };
    let mut headers = HeaderMap::new();
    for (name, value) in &req.headers {
        let name = header_name(name)?;
        if !reserved(&name) {
            headers.insert(name, header_value(value)?);
        }
    }
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    let mut body = req.body.clone();
    let basic = inject(req, secret, &mut headers, &mut body)?;
    let mut secrets = extra_secrets_to_redact.to_vec();
    secrets.push(secret);
    secrets.extend(basic.as_ref());
    let redactor = ResponseRedactor::new(&secrets);

    let client = pinned_client(&url, &cfg.egress_policy, cfg.timeout).await?;
    let mut request = client.request(method, url).headers(headers);
    if let Some(body) = body {
        request = request.body(body);
    }
    let response = request.send().await.map_err(request_error)?;
    for enc in response.headers().get_all(CONTENT_ENCODING) {
        let raw = enc.to_str().unwrap_or("").trim();
        if !raw.is_empty() && !raw.eq_ignore_ascii_case("identity") {
            return Err(CasemateError::AdapterError(
                "compressed upstream response refused to preserve response redaction".into(),
            ));
        }
    }
    let status = response.status().as_u16();
    let mut headers = BTreeMap::new();
    let mut redactions_applied = 0;
    for (name, value) in response.headers() {
        let (name, n) = redactor.redact_str(name.as_str());
        let (value, m) = redactor.redact_str(&String::from_utf8_lossy(value.as_bytes()));
        headers.insert(name, value);
        redactions_applied += n + m;
    }
    let (body, n) = read_redacted(response, &redactor, cfg.max_response_bytes).await?;
    Ok(CapabilityResponse {
        status,
        headers,
        body,
        redactions_applied: redactions_applied + n,
    })
}
