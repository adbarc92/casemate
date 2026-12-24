//! Synchronous pack execution against one owner-pinned HTTPS origin.

use crate::{McpError, PackExecutor};
use base64::{engine::general_purpose::STANDARD, Engine};
use bulkhead_core::{
    parse_json_no_duplicates, CanonicalHost, CanonicalPath, HostPattern, SecretString,
};
use bulkhead_guard::{resolve_and_validate, EgressPolicy};
use bulkhead_packs::{AuthPlacement, PackOperation};
use reqwest::header::{HeaderName, HeaderValue, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING};
use reqwest::{Client, Method, Url};
use serde_json::Value;
use std::time::Duration;

pub struct HttpPackExecutor {
    pub owner_bound_origin: String,
    pub auth_placement: AuthPlacement,
    pub credential: SecretString,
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

    fn auth_header(&self) -> Result<(HeaderName, HeaderValue), McpError> {
        let invalid = || McpError::InvalidRequest("invalid authentication header".into());
        let (name, value) = match &self.auth_placement {
            AuthPlacement::BearerHeader => (
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {}", self.credential.expose())),
            ),
            AuthPlacement::BasicAuth => (
                AUTHORIZATION,
                HeaderValue::from_str(&format!(
                    "Basic {}",
                    STANDARD.encode(self.credential.as_bytes())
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
                (name, HeaderValue::from_bytes(self.credential.as_bytes()))
            }
        };
        let mut value = value.map_err(|_| invalid())?;
        value.set_sensitive(true);
        Ok((name, value))
    }

    async fn send(&self, method: Method, url: Url, args: &Value) -> Result<Value, McpError> {
        let (name, value) = self.auth_header()?;
        let mut builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .timeout(Duration::from_secs(self.timeout_secs))
            .user_agent("bulkhead-v2");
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
        let with_body = matches!(method, Method::POST | Method::PUT | Method::PATCH);
        let mut request = client
            .request(method, url)
            .header(ACCEPT_ENCODING, "identity")
            .header(name, value);
        if with_body {
            if let Some(body) = args.get("body") {
                request = request.json(body);
            }
        }
        let mut response = request.send().await.map_err(upstream_error)?;
        if !response.status().is_success() {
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
        parse_json_no_duplicates(std::str::from_utf8(&bytes).map_err(upstream_error)?)
            .map_err(upstream_error)
    }
}

fn operation_path(op: &PackOperation, resource: &str, args: &Value) -> Result<String, McpError> {
    if !op.id.starts_with("github.") {
        return render_path_template(&op.path_template, args);
    }
    // GitHub callers can omit owner/repo. Bind both to the authorized resource.
    let (owner, repo) = resource
        .strip_prefix("repo:")
        .unwrap_or(resource)
        .split_once('/')
        .ok_or_else(invalid_path)?;
    for (key, expected) in [("owner", owner), ("repo", repo)] {
        if args.get(key).is_some_and(|v| v.as_str() != Some(expected)) {
            return Err(McpError::OperationDenied("repository mismatch".into()));
        }
    }
    let owner = Value::String(owner.into());
    let repo = Value::String(repo.into());
    render(&op.path_template, |key| match key {
        "owner" => Some(&owner),
        "repo" => Some(&repo),
        _ => args.get(key),
    })
}

impl PackExecutor for HttpPackExecutor {
    fn execute(&self, op: &PackOperation, resource: &str, args: &Value) -> Result<Value, McpError> {
        let method = Method::from_bytes(op.method.as_bytes())
            .map_err(|_| McpError::InvalidRequest("invalid HTTP method".into()))?;
        let mut url = self.origin()?;
        url.set_path(&operation_path(op, resource, args)?);

        let run = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(self.send(method, url, args))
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
    use bulkhead_packs::builtin_github_pack;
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
        let (name, value) = exec.auth_header().unwrap();
        assert_eq!(name, AUTHORIZATION);
        assert_eq!(value, "Basic dGVzdDpvbmx5");
        assert!(value.is_sensitive());
        exec.auth_placement = AuthPlacement::Header {
            name: "X-API-Key".into(),
        };
        let (name, value) = exec.auth_header().unwrap();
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
                    "user-agent: bulkhead-v2",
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
}
