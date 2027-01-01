//! Synchronous pack execution against one owner-pinned HTTPS origin.

use crate::{McpError, OAuth2CredentialManager, PackExecutor};
use base64::{engine::general_purpose::STANDARD, Engine};
use casemate_core::{
    parse_json_no_duplicates, CanonicalHost, CanonicalPath, HostPattern, SecretString,
};
use casemate_guard::{resolve_and_validate, EgressPolicy, Redactor};
use casemate_packs::{
    is_forbidden_param_header, is_valid_email_for_domain, AuthPlacement, BodyEncoding,
    BodyPredicate, PackOperation,
};
use chrono::Utc;
use reqwest::header::{
    HeaderName, HeaderValue, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE,
};
use reqwest::{Client, Method, Url};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

pub struct HttpPackExecutor {
    pub owner_bound_origin: String,
    pub auth_placement: AuthPlacement,
    pub credential: SecretString,
    /// Optional vault-backed OAuth2 refresh manager (takes precedence over `credential`).
    pub oauth2: Option<Arc<OAuth2CredentialManager>>,
    /// Offline E2E only. Requires a literal loopback address and an explicit port.
    pub loopback_override: Option<String>,
    pub timeout_secs: u64,
    pub max_response_bytes: usize,
}

fn invalid_path() -> McpError {
    McpError::InvalidRequest("invalid pack path or parameter".into())
}

/// Substitute each placeholder exactly once, without interpreting argument text
/// as another template or allowing URL parsing to normalize a path segment.
pub fn render_path_template(template: &str, args: &Value) -> Result<String, McpError> {
    render(template, |key| args.get(key))
}

fn render<'a>(
    template: &str,
    lookup: impl Fn(&str) -> Option<&'a Value>,
) -> Result<String, McpError> {
    let mut path = String::with_capacity(template.len());
    let mut rest = template;
    while let Some((literal, tail)) = rest.split_once('{') {
        let (name, next) = tail.split_once('}').ok_or_else(invalid_path)?;
        if literal.contains('}') || name.is_empty() || name.contains('{') {
            return Err(invalid_path());
        }
        path.push_str(literal);
        match lookup(name) {
            Some(Value::String(s)) => {
                if s.is_empty()
                    || s.chars().count() > 256
                    || s.contains("..")
                    || s.contains(['/', '\\', '%', '?', '#', '@', '{', '}'])
                    || s.chars().any(|c| c.is_whitespace() || c.is_ascii_control())
                {
                    return Err(invalid_path());
                }
                path.push_str(s);
            }
            Some(Value::Number(n)) if n.is_i64() || n.is_u64() => path.push_str(&n.to_string()),
            _ => return Err(invalid_path()),
        }
        rest = next;
    }
    if rest.contains('}') {
        return Err(invalid_path());
    }
    path.push_str(rest);
    CanonicalPath::parse(&path).map_err(|_| invalid_path())?;
    Ok(path)
}

fn invalid_origin() -> McpError {
    McpError::InvalidRequest("invalid pack origin".into())
}

fn upstream_error<T>(_: T) -> McpError {
    // Transport and parser errors can contain request URLs or response data.
    McpError::OperationDenied("upstream request failed".into())
}

impl HttpPackExecutor {
    pub fn new(
        owner_bound_origin: impl Into<String>,
        auth_placement: AuthPlacement,
        credential: SecretString,
    ) -> Self {
        Self {
            owner_bound_origin: owner_bound_origin.into(),
            auth_placement,
            credential,
            oauth2: None,
            loopback_override: None,
            timeout_secs: 30,
            max_response_bytes: 4 * 1024 * 1024,
        }
    }

    pub fn with_oauth2(
        owner_bound_origin: impl Into<String>,
        auth_placement: AuthPlacement,
        oauth2: Arc<OAuth2CredentialManager>,
    ) -> Self {
        Self {
            owner_bound_origin: owner_bound_origin.into(),
            auth_placement,
            credential: SecretString::new(String::new()),
            oauth2: Some(oauth2),
            loopback_override: None,
            timeout_secs: 30,
            max_response_bytes: 4 * 1024 * 1024,
        }
    }

    fn origin(&self) -> Result<Url, McpError> {
        // Validate the literal authority before URL normalization (including
        // alternate IPv4 spellings, empty userinfo and dot segments).
        let origin = if let Some(raw) = self.loopback_override.as_deref() {
            let port = raw
                .strip_prefix("http://127.0.0.1:")
                .or_else(|| raw.strip_prefix("http://[::1]:"))
                .ok_or_else(invalid_origin)?;
            if !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().unwrap_or(0) == 0 {
                return Err(invalid_origin());
            }
            raw
        } else {
            let raw = self.owner_bound_origin.as_str();
            let authority = raw.strip_prefix("https://").ok_or_else(invalid_origin)?;
            let authority = authority.strip_suffix('/').unwrap_or(authority);
            if authority.is_empty()
                || authority.contains(['/', '\\', '@', '*', '?', '#', '%'])
                || authority
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(invalid_origin());
            }
            raw
        };
        Url::parse(origin).map_err(|_| invalid_origin())
    }

    fn auth_header(&self, cred: &SecretString) -> Result<(HeaderName, HeaderValue), McpError> {
        let invalid = || McpError::InvalidRequest("invalid authentication header".into());
        let (name, value) = match &self.auth_placement {
            AuthPlacement::BearerHeader => (
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {}", cred.expose())),
            ),
            AuthPlacement::BasicAuth => (
                AUTHORIZATION,
                HeaderValue::from_str(&format!(
                    "Basic {}",
                    STANDARD.encode(cred.as_bytes())
                )),
            ),
            AuthPlacement::Header { name } => {
                let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid())?;
                if matches!(
                    name.as_str(),
                    "host"
                        | "content-length"
                        | "transfer-encoding"
                        | "connection"
                        | "accept-encoding"
                        | "user-agent"
                        | "proxy-authorization"
                ) {
                    return Err(invalid());
                }
                (name, HeaderValue::from_bytes(cred.as_bytes()))
            }
        };
        let mut value = value.map_err(|_| invalid())?;
        value.set_sensitive(true);
        Ok((name, value))
    }

    async fn send(
        &self,
        op: &PackOperation,
        method: Method,
        url: Url,
        args: &Value,
    ) -> Result<Value, McpError> {
        let refreshed_cred = match &self.oauth2 {
            Some(mgr) => Some(mgr.access_token(Utc::now()).await?),
            None => None,
        };
        let active_cred = refreshed_cred.as_ref().unwrap_or(&self.credential);
        let (name, value) = self.auth_header(active_cred)?;
        let extra_headers = build_param_headers(op, args)?;
        let prepared_body = if matches!(method, Method::POST | Method::PUT | Method::PATCH) {
            prepare_request_body(op, args)?
        } else {
            None
        };
        let mut builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .timeout(Duration::from_secs(self.timeout_secs))
            .user_agent("casemate-v2");
        if self.loopback_override.is_none() {
            let host = CanonicalHost::parse(url.host_str().ok_or_else(invalid_origin)?)
                .map_err(|_| invalid_origin())?;
            let policy = EgressPolicy {
                allowed_hosts: vec![HostPattern::Exact(host.clone())],
                allow_loopback_for_tests: false,
            };
            let endpoint = resolve_and_validate(&host, url.port().unwrap_or(443), &policy)
                .await
                .map_err(|_| McpError::OperationDenied("egress denied".into()))?;
            builder = builder
                .https_only(true)
                .resolve_to_addrs(endpoint.host.as_str(), &endpoint.pinned_addrs);
        }

        let client = builder.build().map_err(upstream_error)?;
        let is_head = method == Method::HEAD;
        let mut request = client
            .request(method, url)
            .header(ACCEPT_ENCODING, "identity")
            .header(name, value);
        for (hname, hval) in extra_headers {
            request = request.header(hname, hval);
        }
        if let Some(body) = prepared_body {
            match body {
                EncodedBody::Json(val) => {
                    request = request.json(&val);
                }
                EncodedBody::FormUrlEncoded(encoded) => {
                    request = request
                        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(encoded);
                }
                EncodedBody::RawText(text) => {
                    request = request
                        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                        .body(text);
                }
                EncodedBody::Multipart { boundary, bytes } => {
                    let ct = format!("multipart/form-data; boundary={boundary}");
                    request = request.header(CONTENT_TYPE, ct).body(bytes);
                }
            }
        }
        let mut response = request.send().await.map_err(upstream_error)?;
        let status = response.status();
        if !status.is_success() {
            return Err(McpError::OperationDenied(
                "upstream returned non-success status".into(),
            ));
        }
        for encoding in response.headers().get_all(CONTENT_ENCODING).iter() {
            if !encoding.as_bytes().eq_ignore_ascii_case(b"identity") {
                return Err(McpError::OperationDenied(
                    "unsupported response encoding".into(),
                ));
            }
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(upstream_error)? {
            if chunk.len() > self.max_response_bytes - bytes.len() {
                return Err(McpError::OperationDenied("response too large".into()));
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.is_empty() && (is_head || status == reqwest::StatusCode::NO_CONTENT) {
            return Ok(Value::Null);
        }
        let mut parsed =
            parse_json_no_duplicates(std::str::from_utf8(&bytes).map_err(upstream_error)?)
                .map_err(upstream_error)?;
        let mut secret_buf: Vec<SecretString> = Vec::new();
        if let Some(mgr) = &self.oauth2 {
            secret_buf.extend(mgr.redaction_secrets());
        }
        if !self.credential.is_empty() {
            secret_buf.push(self.credential.clone_secret());
        }
        if !secret_buf.is_empty() {
            let refs: Vec<&SecretString> = secret_buf.iter().collect();
            let redactor = Redactor::from_secrets(&refs);
            redact_json_value(&mut parsed, &redactor)?;
        }
        Ok(parsed)
    }
}

fn redact_json_value(val: &mut Value, redactor: &Redactor) -> Result<(), McpError> {
    match val {
        Value::String(s) => {
            let (redacted, count) = redactor.redact_str(s);
            if count > 0 {
                *s = redacted;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value(item, redactor)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            let taken = std::mem::take(map);
            let mut next = Map::with_capacity(taken.len());
            for (k, mut v) in taken {
                let (clean_key, _) = redactor.redact_str(&k);
                redact_json_value(&mut v, redactor)?;
                if next.insert(clean_key, v).is_some() {
                    return Err(McpError::OperationDenied(
                        "redacted response key collision".into(),
                    ));
                }
            }
            *map = next;
            Ok(())
        }
        _ => Ok(()),
    }
}

enum EncodedBody {
    Json(Value),
    FormUrlEncoded(String),
    RawText(String),
    Multipart { boundary: String, bytes: Vec<u8> },
}

fn validate_path_segment_value(s: &str) -> Result<(), McpError> {
    if s.is_empty()
        || s.chars().count() > 256
        || s.contains("..")
        || s.contains(['/', '\\', '%', '?', '#', '@', '{', '}'])
        || s.chars().any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        return Err(invalid_path());
    }
    Ok(())
}

pub(crate) fn extract_resource_bindings(
    template: &str,
    resource: &str,
) -> Result<BTreeMap<String, String>, McpError> {
    let mut literals: Vec<&str> = Vec::new();
    let mut vars: Vec<&str> = Vec::new();
    let mut rest = template;
    while let Some((lit, tail)) = rest.split_once('{') {
        let (var, next) = tail.split_once('}').ok_or_else(invalid_path)?;
        if lit.contains('}') || var.is_empty() {
            return Err(invalid_path());
        }
        literals.push(lit);
        vars.push(var);
        rest = next;
    }
    if rest.contains('}') || vars.is_empty() {
        return Err(invalid_path());
    }
    literals.push(rest);

    let mut rem = resource.strip_prefix(literals[0]).ok_or_else(invalid_path)?;
    let mut bindings = BTreeMap::new();
    for (idx, var) in vars.iter().enumerate() {
        let next_lit = literals[idx + 1];
        let val = if idx + 1 == vars.len() {
            if next_lit.is_empty() {
                let v = rem;
                rem = "";
                v
            } else {
                let v = rem.strip_suffix(next_lit).ok_or_else(invalid_path)?;
                rem = "";
                v
            }
        } else {
            let (v, after) = rem.split_once(next_lit).ok_or_else(invalid_path)?;
            rem = after;
            v
        };
        validate_path_segment_value(val)?;
        bindings.insert((*var).to_owned(), val.to_owned());
    }
    if !rem.is_empty() {
        return Err(invalid_path());
    }
    Ok(bindings)
}

pub(crate) fn enforce_resource_and_prefixes(
    op: &PackOperation,
    resource: &str,
    args: &Value,
) -> Result<BTreeMap<String, Value>, McpError> {
    let mut bound = BTreeMap::new();
    if let Some(tmpl) = op.resource_template.as_deref() {
        let extracted = extract_resource_bindings(tmpl, resource)?;
        for (key, expected) in extracted {
            if args
                .get(&key)
                .is_some_and(|v| v.as_str() != Some(expected.as_str()))
            {
                return Err(McpError::OperationDenied("resource mismatch".into()));
            }
            bound.insert(key, Value::String(expected));
        }
    } else if op.id.starts_with("github.") {
        let (owner, repo) = resource
            .strip_prefix("repo:")
            .unwrap_or(resource)
            .split_once('/')
            .ok_or_else(invalid_path)?;
        for (key, expected) in [("owner", owner), ("repo", repo)] {
            if args.get(key).is_some_and(|v| v.as_str() != Some(expected)) {
                return Err(McpError::OperationDenied("repository mismatch".into()));
            }
            bound.insert(key.into(), Value::String(expected.into()));
        }
    }

    for (param, prefix) in &op.param_prefixes {
        let val = bound
            .get(param)
            .or_else(|| args.get(param))
            .and_then(Value::as_str)
            .ok_or_else(|| McpError::OperationDenied("parameter prefix denied".into()))?;
        if !val.starts_with(prefix.as_str()) {
            return Err(McpError::OperationDenied("parameter prefix denied".into()));
        }
    }
    Ok(bound)
}

fn effective_args(args: &Value, bound: &BTreeMap<String, Value>) -> Value {
    if bound.is_empty() {
        return args.clone();
    }
    let mut map = args.as_object().cloned().unwrap_or_default();
    for (k, v) in bound {
        map.entry(k.clone()).or_insert_with(|| v.clone());
    }
    Value::Object(map)
}

#[cfg(test)]
fn operation_path(op: &PackOperation, resource: &str, args: &Value) -> Result<String, McpError> {
    let bound = enforce_resource_and_prefixes(op, resource, args)?;
    render(&op.path_template, |key| {
        bound.get(key).or_else(|| args.get(key))
    })
}

fn apply_query_params(op: &PackOperation, args: &Value, url: &mut Url) -> Result<(), McpError> {
    if op.query_params.is_empty() {
        return Ok(());
    }
    let mut pairs: Vec<(&str, String)> = Vec::new();
    for qp in &op.query_params {
        let Some(val) = args.get(qp) else {
            continue;
        };
        let rendered = match val {
            Value::String(s) => {
                if s.len() > 1024 || s.chars().any(char::is_control) {
                    return Err(invalid_path());
                }
                s.clone()
            }
            Value::Number(n) if n.is_i64() || n.is_u64() => n.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => return Err(invalid_path()),
        };
        pairs.push((qp.as_str(), rendered));
    }
    if !pairs.is_empty() {
        let mut ser = url.query_pairs_mut();
        for (k, v) in pairs {
            ser.append_pair(k, &v);
        }
    }
    Ok(())
}

fn build_param_headers(
    op: &PackOperation,
    args: &Value,
) -> Result<Vec<(HeaderName, HeaderValue)>, McpError> {
    let mut headers = Vec::new();
    for (arg_name, header_name) in &op.header_params {
        let Some(raw) = args.get(arg_name) else {
            continue;
        };
        let s = raw.as_str().ok_or_else(invalid_path)?;
        if s.is_empty()
            || s.len() > 256
            || !s.bytes().all(|b| (0x20..=0x7E).contains(&b))
            || is_forbidden_param_header(header_name)
        {
            return Err(invalid_path());
        }
        let hname = HeaderName::from_bytes(header_name.as_bytes()).map_err(|_| invalid_path())?;
        let hval = HeaderValue::from_str(s).map_err(|_| invalid_path())?;
        headers.push((hname, hval));
    }
    Ok(headers)
}

const MAX_FORM_DEPTH: usize = 8;
const MAX_FORM_PAIRS: usize = 512;

fn is_safe_form_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && !key
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'[' | b']' | b'=' | b'&'))
}

fn flatten_form_value(
    prefix: &str,
    value: &Value,
    depth: usize,
    out: &mut Vec<(String, String)>,
) -> Result<(), McpError> {
    if depth > MAX_FORM_DEPTH {
        return Err(invalid_path());
    }
    match value {
        Value::Object(map) => {
            if map.is_empty() {
                return Err(invalid_path());
            }
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for key in keys {
                if !is_safe_form_key(key) {
                    return Err(invalid_path());
                }
                let next_key = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}[{key}]")
                };
                flatten_form_value(&next_key, &map[key], depth + 1, out)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            if prefix.is_empty() || items.is_empty() {
                return Err(invalid_path());
            }
            for (idx, item) in items.iter().enumerate() {
                let next_key = format!("{prefix}[{idx}]");
                flatten_form_value(&next_key, item, depth + 1, out)?;
            }
            Ok(())
        }
        Value::String(s) => {
            if prefix.is_empty() || out.len() >= MAX_FORM_PAIRS {
                return Err(invalid_path());
            }
            out.push((prefix.to_owned(), s.clone()));
            Ok(())
        }
        Value::Number(n) => {
            if prefix.is_empty() || out.len() >= MAX_FORM_PAIRS {
                return Err(invalid_path());
            }
            out.push((prefix.to_owned(), n.to_string()));
            Ok(())
        }
        Value::Bool(b) => {
            if prefix.is_empty() || out.len() >= MAX_FORM_PAIRS {
                return Err(invalid_path());
            }
            out.push((prefix.to_owned(), b.to_string()));
            Ok(())
        }
        Value::Null => Err(invalid_path()),
    }
}

fn lookup_dot_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = root;
    for seg in path.split('.') {
        cur = cur.as_object()?.get(seg)?;
    }
    Some(cur)
}

fn check_body_predicate(val: &Value, pred: &BodyPredicate) -> Result<(), McpError> {
    match pred {
        BodyPredicate::IntRange { min, max } => {
            let n = val
                .as_i64()
                .ok_or_else(|| McpError::OperationDenied("body integer predicate failed".into()))?;
            if n < *min || n > *max {
                return Err(McpError::OperationDenied(
                    "body integer out of allowed range".into(),
                ));
            }
            Ok(())
        }
        BodyPredicate::OneOf { values } => {
            let s = val
                .as_str()
                .ok_or_else(|| McpError::OperationDenied("body enum predicate failed".into()))?;
            if !values.iter().any(|allowed| allowed == s) {
                return Err(McpError::OperationDenied(
                    "body field value not in allowlist".into(),
                ));
            }
            Ok(())
        }
        BodyPredicate::EmailDomain { domain } => {
            let s = val
                .as_str()
                .ok_or_else(|| McpError::OperationDenied("body email predicate failed".into()))?;
            if !is_valid_email_for_domain(s, domain) {
                return Err(McpError::OperationDenied(
                    "body email address does not match pinned domain".into(),
                ));
            }
            Ok(())
        }
        BodyPredicate::MaxArrayLen { max, allow_empty } => {
            let arr = val
                .as_array()
                .ok_or_else(|| McpError::OperationDenied("body array predicate failed".into()))?;
            if (!*allow_empty && arr.is_empty()) || arr.len() > *max {
                return Err(McpError::OperationDenied(
                    "body array length out of allowed bounds".into(),
                ));
            }
            Ok(())
        }
        BodyPredicate::ScalarString { max_len } => {
            let s = val
                .as_str()
                .ok_or_else(|| McpError::OperationDenied("body string predicate failed".into()))?;
            if s.is_empty() || max_len.is_some_and(|m| s.len() > m) {
                return Err(McpError::OperationDenied(
                    "body string length out of allowed bounds".into(),
                ));
            }
            Ok(())
        }
    }
}

fn build_effective_body(op: &PackOperation, args: &Value) -> Result<Option<Value>, McpError> {
    let raw_body = args.get("body");
    let has_structured_constraints = !op.allowed_body_fields.is_empty()
        || !op.pinned_body.is_empty()
        || !op.required_body_fields.is_empty()
        || !op.body_predicates.is_empty()
        || op.spend_field.is_some();

    let effective_value = if has_structured_constraints {
        let mut map = match raw_body {
            Some(Value::Object(m)) => m.clone(),
            None if !op.pinned_body.is_empty() => Map::new(),
            _ => return Err(invalid_path()),
        };
        if !op.allowed_body_fields.is_empty() {
            for k in map.keys() {
                if !op.allowed_body_fields.iter().any(|allowed| allowed == k)
                    && !op.pinned_body.contains_key(k)
                {
                    return Err(McpError::OperationDenied("body field not allowed".into()));
                }
            }
        }
        for (k, expected) in &op.pinned_body {
            if map.get(k).is_some_and(|v| v != expected) {
                return Err(McpError::OperationDenied(
                    "pinned body field mismatch".into(),
                ));
            }
            map.insert(k.clone(), expected.clone());
        }
        Some(Value::Object(map))
    } else {
        raw_body.cloned()
    };
    Ok(effective_value)
}

fn validate_effective_body(op: &PackOperation, body: Option<&Value>) -> Result<u64, McpError> {
    let needs_body = !op.required_body_fields.is_empty()
        || !op.body_predicates.is_empty()
        || op.spend_field.is_some();
    if !needs_body {
        return Ok(0);
    }
    let obj = body
        .filter(|v| v.is_object())
        .ok_or_else(|| McpError::OperationDenied("structured request body required".into()))?;

    for req_path in &op.required_body_fields {
        match lookup_dot_path(obj, req_path) {
            Some(v) if !v.is_null() => {}
            _ => {
                return Err(McpError::OperationDenied(
                    "required body field missing".into(),
                ));
            }
        }
    }
    for (pred_path, pred) in &op.body_predicates {
        if let Some(val) = lookup_dot_path(obj, pred_path) {
            check_body_predicate(val, pred)?;
        }
    }
    if let Some(spend_path) = &op.spend_field {
        let raw_units = lookup_dot_path(obj, spend_path)
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                McpError::OperationDenied("missing or invalid integer spend field".into())
            })?;
        let div = op.spend_scale_div.unwrap_or(1);
        if div == 0 {
            return Err(McpError::OperationDenied("invalid spend_scale_div".into()));
        }
        // Round up (div_ceil) so fractional sub-cent units can never under-count spend.
        return Ok(raw_units.div_ceil(div));
    }
    Ok(0)
}

/// Validates header params, request body encoding, body constraints (`allowed_body_fields`,
/// `pinned_body`, `required_body_fields`, `body_predicates`), and extracts monetary spend in
/// cents (rounded up) before any durable quota or local budget is claimed.
pub(crate) fn validate_request_inputs(
    op: &PackOperation,
    args: &Value,
) -> Result<u64, McpError> {
    let _ = build_param_headers(op, args)?;
    let effective = build_effective_body(op, args)?;
    let spend = validate_effective_body(op, effective.as_ref())?;
    if matches!(op.method.as_str(), "POST" | "PUT" | "PATCH") {
        let _ = encode_prepared_body(op, effective)?;
    }
    Ok(spend)
}

fn prepare_request_body(
    op: &PackOperation,
    args: &Value,
) -> Result<Option<EncodedBody>, McpError> {
    let effective_value = build_effective_body(op, args)?;
    let _ = validate_effective_body(op, effective_value.as_ref())?;
    encode_prepared_body(op, effective_value)
}

fn encode_prepared_body(
    op: &PackOperation,
    effective_value: Option<Value>,
) -> Result<Option<EncodedBody>, McpError> {
    let Some(val) = effective_value else {
        return Ok(None);
    };
    match op.body_encoding {
        BodyEncoding::Json => Ok(Some(EncodedBody::Json(val))),
        BodyEncoding::FormUrlEncoded => {
            if !val.is_object() {
                return Err(invalid_path());
            }
            let mut pairs = Vec::new();
            flatten_form_value("", &val, 0, &mut pairs)?;
            let encoded = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                .finish();
            Ok(Some(EncodedBody::FormUrlEncoded(encoded)))
        }
        BodyEncoding::RawText => {
            let s = val.as_str().ok_or_else(invalid_path)?;
            Ok(Some(EncodedBody::RawText(s.to_owned())))
        }
        BodyEncoding::Multipart => {
            let obj = val.as_object().ok_or_else(invalid_path)?;
            let (boundary, bytes) = encode_multipart_body(obj)?;
            Ok(Some(EncodedBody::Multipart { boundary, bytes }))
        }
    }
}

const MAX_MULTIPART_PARTS: usize = 64;
const MAX_MULTIPART_BYTES: usize = 1024 * 1024;

fn is_safe_multipart_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_safe_multipart_content_type(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 || s.chars().any(char::is_control) {
        return false;
    }
    let main = s.split(';').next().unwrap_or("").trim();
    let Some((ty, sub)) = main.split_once('/') else {
        return false;
    };
    let valid_token = |t: &str| {
        !t.is_empty()
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
    };
    if !valid_token(ty) || !valid_token(sub) {
        return false;
    }
    for param in s.split(';').skip(1) {
        let trimmed = param.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            return false;
        };
        if !k.eq_ignore_ascii_case("charset")
            || v.is_empty()
            || !v
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return false;
        }
    }
    true
}

struct MultipartPart {
    name: String,
    filename: Option<String>,
    content_type: Option<String>,
    body: Vec<u8>,
}

fn encode_multipart_body(obj: &Map<String, Value>) -> Result<(String, Vec<u8>), McpError> {
    if obj.is_empty() || obj.len() > MAX_MULTIPART_PARTS {
        return Err(invalid_path());
    }
    let mut keys: Vec<&String> = obj.keys().collect();
    keys.sort();
    let mut parts: Vec<MultipartPart> = Vec::with_capacity(keys.len());
    let mut payload_total = 0usize;

    for key in keys {
        if !is_safe_multipart_name(key) {
            return Err(invalid_path());
        }
        let val = &obj[key];
        let part = match val {
            Value::String(s) => MultipartPart {
                name: key.clone(),
                filename: None,
                content_type: None,
                body: s.as_bytes().to_vec(),
            },
            Value::Number(n) => MultipartPart {
                name: key.clone(),
                filename: None,
                content_type: None,
                body: n.to_string().into_bytes(),
            },
            Value::Bool(b) => MultipartPart {
                name: key.clone(),
                filename: None,
                content_type: None,
                body: b.to_string().into_bytes(),
            },
            Value::Object(m)
                if m.contains_key("content")
                    && m.keys()
                        .all(|k| matches!(k.as_str(), "content" | "filename" | "content_type")) =>
            {
                let content = m
                    .get("content")
                    .and_then(Value::as_str)
                    .ok_or_else(invalid_path)?;
                let filename = match m.get("filename") {
                    Some(v) => {
                        let f = v.as_str().ok_or_else(invalid_path)?;
                        if !is_safe_multipart_name(f) {
                            return Err(invalid_path());
                        }
                        Some(f.to_owned())
                    }
                    None => None,
                };
                let content_type = match m.get("content_type") {
                    Some(v) => {
                        let ct = v.as_str().ok_or_else(invalid_path)?;
                        if !is_safe_multipart_content_type(ct) {
                            return Err(invalid_path());
                        }
                        Some(ct.to_owned())
                    }
                    None => None,
                };
                MultipartPart {
                    name: key.clone(),
                    filename,
                    content_type,
                    body: content.as_bytes().to_vec(),
                }
            }
            Value::Object(_) | Value::Array(_) => MultipartPart {
                name: key.clone(),
                filename: None,
                content_type: Some("application/json".into()),
                body: serde_json::to_vec(val).map_err(|_| invalid_path())?,
            },
            Value::Null => return Err(invalid_path()),
        };
        payload_total = payload_total.saturating_add(part.body.len());
        if payload_total > MAX_MULTIPART_BYTES {
            return Err(McpError::InvalidRequest("multipart body exceeds 1 MiB".into()));
        }
        parts.push(part);
    }

    let boundary = (0..4)
        .map(|_| format!("----casemate-{}", uuid::Uuid::new_v4().simple()))
        .find(|cand| {
            let needle = cand.as_bytes();
            parts
                .iter()
                .all(|p| !p.body.windows(needle.len()).any(|w| w == needle))
        })
        .ok_or_else(|| McpError::OperationDenied("multipart boundary generation failed".into()))?;

    let mut out = Vec::with_capacity(payload_total + parts.len() * 160 + 64);
    for p in &parts {
        out.extend_from_slice(b"--");
        out.extend_from_slice(boundary.as_bytes());
        out.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
        out.extend_from_slice(p.name.as_bytes());
        out.push(b'"');
        if let Some(fname) = &p.filename {
            out.extend_from_slice(b"; filename=\"");
            out.extend_from_slice(fname.as_bytes());
            out.push(b'"');
        }
        out.extend_from_slice(b"\r\n");
        if let Some(ct) = &p.content_type {
            out.extend_from_slice(b"Content-Type: ");
            out.extend_from_slice(ct.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&p.body);
        out.extend_from_slice(b"\r\n");
        if out.len() > MAX_MULTIPART_BYTES {
            return Err(McpError::InvalidRequest("multipart body exceeds 1 MiB".into()));
        }
    }
    out.extend_from_slice(b"--");
    out.extend_from_slice(boundary.as_bytes());
    out.extend_from_slice(b"--\r\n");
    if out.len() > MAX_MULTIPART_BYTES {
        return Err(McpError::InvalidRequest("multipart body exceeds 1 MiB".into()));
    }
    Ok((boundary, out))
}

impl PackExecutor for HttpPackExecutor {
    fn execute(&self, op: &PackOperation, resource: &str, args: &Value) -> Result<Value, McpError> {
        let method = Method::from_bytes(op.method.as_bytes())
            .map_err(|_| McpError::InvalidRequest("invalid HTTP method".into()))?;
        let bound = enforce_resource_and_prefixes(op, resource, args)?;
        let merged = effective_args(args, &bound);
        let mut url = self.origin()?;
        url.set_path(&render(&op.path_template, |key| merged.get(key))?);
        apply_query_params(op, &merged, &mut url)?;

        let run = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(self.send(op, method, url, &merged))
        };
        match tokio::runtime::Handle::try_current() {
            Err(_) => run(),
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(run)
            }
            // A current-thread runtime can't be nested or use block_in_place.
            Ok(_) => std::thread::scope(|scope| {
                std::thread::Builder::new()
                    .spawn_scoped(scope, run)?
                    .join()
                    .map_err(|_| McpError::OperationDenied("executor failed".into()))?
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use casemate_packs::builtin_github_pack;
    use serde_json::json;

    fn executor() -> HttpPackExecutor {
        HttpPackExecutor::new(
            "https://api.example.com",
            AuthPlacement::BearerHeader,
            SecretString::new("test:only".into()),
        )
    }

    #[test]
    fn renders_strings_and_integers_and_rejects_path_injection() {
        assert_eq!(
            render_path_template("/v1/{name}/{id}/{name}", &json!({"name":"a.b", "id":42}))
                .unwrap(),
            "/v1/a.b/42/a.b"
        );
        for input in [
            "",
            ".",
            "../admin",
            "a..b",
            "a/b",
            "a\\b",
            "foo?x=1",
            "bar#frag",
            "%2e%2e",
            "user@evil",
            "a b",
            "x\u{2003}",
            "\0",
            "\n",
            "\u{1f}",
            "\u{7f}",
        ] {
            assert!(matches!(
                render_path_template("/items/{id}", &json!({"id": input})),
                Err(McpError::InvalidRequest(_))
            ));
        }
        assert!(render_path_template("/{x}", &json!({"x": "x".repeat(256)})).is_ok());
        for args in [
            json!({}),
            json!({"x": "x".repeat(257)}),
            json!({"x": 0.5}),
            json!({"x": true}),
            json!({"x": null}),
            json!({"x": []}),
        ] {
            assert!(render_path_template("/{x}", &args).is_err());
        }
        for template in [
            "/{",
            "/}",
            "/{}",
            "/{x}}",
            "/{{x}",
            "//evil.com",
            "/../admin",
        ] {
            assert!(render_path_template(template, &json!({"x": 1})).is_err());
        }
    }

    #[test]
    fn only_explicit_loopback_can_use_http() {
        let mut exec = executor();
        assert_eq!(exec.timeout_secs, 30);
        assert_eq!(exec.max_response_bytes, 4 * 1024 * 1024);
        for origin in [
            "http://evil.com",
            "http://127.0.0.1:80",
            "https://a.com@b.com",
            "https://a.com/../",
            "https://a.com?x=1",
        ] {
            exec.owner_bound_origin = origin.into();
            assert!(exec.origin().is_err());
        }
        for origin in [
            "http://evil.com",
            "http://localhost:80",
            "http://127.0.0.1",
            "http://127.0.0.1:80@evil.com",
            "http://127.1:80",
            "http://[::1]:0",
            "http://127.0.0.1:70000",
            "http://127.0.0.1:80/other",
        ] {
            exec.loopback_override = Some(origin.into());
            assert!(exec.origin().is_err());
        }
        for origin in ["http://127.0.0.1:80", "http://[::1]:8080"] {
            exec.loopback_override = Some(origin.into());
            assert!(exec.origin().is_ok());
        }
    }

    #[test]
    fn credentials_use_sensitive_headers() {
        let mut exec = executor();
        exec.auth_placement = AuthPlacement::BasicAuth;
        let (name, value) = exec.auth_header(&exec.credential).unwrap();
        assert_eq!(name, AUTHORIZATION);
        assert_eq!(value, "Basic dGVzdDpvbmx5");
        assert!(value.is_sensitive());
        exec.auth_placement = AuthPlacement::Header {
            name: "X-API-Key".into(),
        };
        let (name, value) = exec.auth_header(&exec.credential).unwrap();
        assert_eq!(name, "x-api-key");
        assert_eq!(value, "test:only");
        assert!(value.is_sensitive());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_enforces_request_and_response_contract() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let mut exec = executor();
        exec.timeout_secs = 5;
        exec.max_response_bytes = 13;
        let pack = builtin_github_pack();
        let op = pack.operation("github.pr.review.submit").unwrap();
        let args = json!({"pull_number": 7, "body": {"x":1}});
        assert!(operation_path(op, "a/b", &json!({"owner":"c","pull_number":7})).is_err());
        for (status, headers, body, success) in [
            (
                "200 OK",
                "Content-Encoding: identity\r\n",
                r#"{"ok":true}"#,
                true,
            ),
            (
                "200 OK",
                "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
                "{}",
                false,
            ),
            ("200 OK", "", r#"{"x":1,"x":2}"#, false),
            ("200 OK", "", r#"{"long":12345}"#, false),
            ("200 OK", "", "test-error", false),
            ("403 Forbidden", "", "test-error", false),
            ("302 Found", "Location: /other\r\n", "{}", false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            exec.loopback_override = Some(format!("http://{}", listener.local_addr().unwrap()));
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut request = String::new();
                while !request.ends_with("\r\n\r\n") {
                    assert_ne!(reader.read_line(&mut request).await.unwrap(), 0);
                }
                assert!(request.starts_with("POST /repos/a/b/pulls/7/reviews HTTP/1.1\r\n"));
                let request = request.to_ascii_lowercase();
                for line in [
                    "authorization: bearer test:only",
                    "accept-encoding: identity",
                    "user-agent: casemate-v2",
                    "content-type: application/json",
                    "content-length: 7",
                ] {
                    assert!(request.lines().any(|l| l == line));
                }
                let mut data = [0; 7];
                reader.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, br#"{"x":1}"#);
                let reply =
                    format!("HTTP/1.1 {status}\r\n{headers}Connection: close\r\n\r\n{body}");
                reader.get_mut().write_all(reply.as_bytes()).await.unwrap();
            });
            let result = exec.execute(op, "repo:a/b", &args);
            tokio::time::timeout(Duration::from_secs(5), server)
                .await
                .unwrap()
                .unwrap();
            if success {
                assert_eq!(result.unwrap(), json!({"ok":true}));
            } else {
                assert!(!result.unwrap_err().to_string().contains("test-error"));
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn supports_form_encoding_query_headers_resource_template_and_pinned_body() {
        use casemate_packs::{CapabilityPack, PackRiskClass, PackTrustTier};
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let pack = CapabilityPack::from_toml(
            r#"
id = "stripe-cf-test"
version = "1.0.0"
trust_tier = "LocalCompiled"
origin = "https://api.example.com"
auth_placement = "BearerHeader"

[[operations]]
id = "stripe.payment_links.create"
method = "POST"
path_template = "/v1/payment_links"
risk_class = "ExternalVisible"
step_up = false
denied_by_default = false
allowed_params = ["body", "idempotency_key"]
response_projection = ["id"]
deny_capability_urls = true
body_encoding = "FormUrlEncoded"
header_params = { idempotency_key = "Idempotency-Key" }
allowed_body_fields = ["line_items", "metadata"]

[[operations]]
id = "stripe.payment_links.deactivate"
method = "POST"
path_template = "/v1/payment_links/{payment_link_id}"
risk_class = "Mutating"
step_up = false
denied_by_default = false
allowed_params = ["payment_link_id", "body"]
response_projection = ["id", "active"]
deny_capability_urls = true
body_encoding = "FormUrlEncoded"
allowed_body_fields = ["active"]
pinned_body = { active = false }

[[operations]]
id = "stripe.sessions.list"
method = "GET"
path_template = "/v1/checkout/sessions"
risk_class = "ReadOnly"
step_up = false
denied_by_default = false
allowed_params = ["limit", "status", "starting_after"]
query_params = ["limit", "status", "starting_after"]
response_projection = ["has_more"]
deny_capability_urls = true

[[operations]]
id = "cf.kv.write"
method = "PUT"
path_template = "/accounts/{account_id}/namespaces/{namespace_id}/values/{key_name}"
risk_class = "ExternalVisible"
step_up = false
denied_by_default = false
allowed_params = ["account_id", "namespace_id", "key_name", "body"]
response_projection = ["success"]
deny_capability_urls = true
resource_template = "cf-kv:{account_id}/{namespace_id}"
param_prefixes = { key_name = "probe:" }
"#,
        )
        .unwrap();
        pack.validate("https://api.example.com").unwrap();
        assert_eq!(pack.trust_tier, PackTrustTier::LocalCompiled);

        // 1. Forbidden body field rejected (`transfer_data` not in allowed_body_fields).
        let create_op = pack.operation("stripe.payment_links.create").unwrap();
        assert!(prepare_request_body(
            create_op,
            &json!({"body": {"transfer_data": {"destination": "acct_evil"}}})
        )
        .is_err());

        // 2. Pinned body rejects override (`active: true`) and fills `active: false` when omitted.
        let deact_op = pack.operation("stripe.payment_links.deactivate").unwrap();
        assert!(prepare_request_body(deact_op, &json!({"body": {"active": true}})).is_err());
        match prepare_request_body(deact_op, &json!({})).unwrap().unwrap() {
            EncodedBody::FormUrlEncoded(s) => assert_eq!(s, "active=false"),
            _ => panic!("expected FormUrlEncoded"),
        }

        // 3. Resource template + param_prefixes block mismatched account/namespace or non-probe key.
        let kv_op = pack.operation("cf.kv.write").unwrap();
        assert_eq!(
            operation_path(
                kv_op,
                "cf-kv:acc1/ns2",
                &json!({"account_id": "acc1", "namespace_id": "ns2", "key_name": "probe:demo:index.html"})
            )
            .unwrap(),
            "/accounts/acc1/namespaces/ns2/values/probe:demo:index.html"
        );
        assert!(operation_path(
            kv_op,
            "cf-kv:acc1/ns2",
            &json!({"account_id": "accEVIL", "namespace_id": "ns2", "key_name": "probe:demo:index.html"})
        )
        .is_err());
        assert!(operation_path(
            kv_op,
            "cf-kv:acc1/ns2",
            &json!({"account_id": "acc1", "namespace_id": "ns2", "key_name": "metrics:demo"})
        )
        .is_err());

        // 4. Live loopback POST sends FormUrlEncoded + Idempotency-Key.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut exec = executor();
        exec.loopback_override = Some(format!("http://{}", listener.local_addr().unwrap()));
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut req = String::new();
            while !req.ends_with("\r\n\r\n") {
                reader.read_line(&mut req).await.unwrap();
            }
            assert!(req.starts_with("POST /v1/payment_links HTTP/1.1\r\n"));
            let low = req.to_ascii_lowercase();
            assert!(low.lines().any(|l| l == "idempotency-key: idem-123"));
            assert!(low.lines().any(|l| l == "content-type: application/x-www-form-urlencoded"));
            let len: usize = low
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            let mut body_bytes = vec![0u8; len];
            reader.read_exact(&mut body_bytes).await.unwrap();
            let form = String::from_utf8(body_bytes).unwrap();
            assert!(form.contains("line_items%5B0%5D%5Bprice%5D=price_1"));
            assert!(form.contains("metadata%5Bproject_id%5D=demo"));
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"id\":\"plink_1\"}")
                .await
                .unwrap();
        });
        let out = exec
            .execute(
                create_op,
                "stripe:stage1",
                &json!({
                    "idempotency_key": "idem-123",
                    "body": {
                        "line_items": [{"price": "price_1", "quantity": 1}],
                        "metadata": {"project_id": "demo"}
                    }
                }),
            )
            .unwrap();
        server.await.unwrap();
        assert_eq!(out, json!({"id": "plink_1"}));

        // 5. Live loopback GET encodes query_params cleanly.
        let list_op = pack.operation("stripe.sessions.list").unwrap();
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        exec.loopback_override = Some(format!("http://{}", listener2.local_addr().unwrap()));
        let server2 = tokio::spawn(async move {
            let (stream, _) = listener2.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut req = String::new();
            while !req.ends_with("\r\n\r\n") {
                reader.read_line(&mut req).await.unwrap();
            }
            assert!(
                req.starts_with("GET /v1/checkout/sessions?limit=50&status=complete&starting_after=cs_1 HTTP/1.1\r\n"),
                "unexpected request line: {req}"
            );
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"has_more\":false}")
                .await
                .unwrap();
        });
        let out2 = exec
            .execute(
                list_op,
                "stripe:stage1",
                &json!({"limit": 50, "status": "complete", "starting_after": "cs_1"}),
            )
            .unwrap();
        server2.await.unwrap();
        assert_eq!(out2, json!({"has_more": false}));

        // 6. Pack validation rejects forbidden header_params (`Authorization`).
        let bad_pack = CapabilityPack::from_toml(
            r#"
id = "bad"
version = "1.0.0"
trust_tier = "LocalCompiled"
origin = "https://api.example.com"
auth_placement = "BearerHeader"

[[operations]]
id = "op.bad"
method = "GET"
path_template = "/x"
risk_class = "ReadOnly"
step_up = false
denied_by_default = false
allowed_params = ["auth"]
header_params = { auth = "Authorization" }
response_projection = ["id"]
deny_capability_urls = true
"#,
        )
        .unwrap();
        assert!(bad_pack.validate("https://api.example.com").is_err());
        let _ = PackRiskClass::ReadOnly;
    }
}
