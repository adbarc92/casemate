use crate::*;
use axum::http::StatusCode;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use casemate_core::{AuthInjection::*, CasemateError, CapabilityRequest};

const KEY: &str = "pa/ss+word";

#[tokio::test]
async fn short_values_and_large_streamed_echo() {
    let prefix = ".".repeat(131_069);
    let mock = Mock::start(vec![
        ([("location", "a+b")], "a+b,YSti,612b62,a%2Bb").into_response(),
        format!("{prefix}{KEY}{prefix}").into_response(),
    ])
    .await;
    let cfg = mock.http_config();
    let short = execute_http_capability(&request(), &secret("a+b"), &[], &cfg)
        .await
        .unwrap();
    assert_eq!(short.body, ["[REDACTED]"; 4].join(","));
    assert_eq!(short.headers["location"], "[REDACTED]");
    assert_eq!(short.redactions_applied, 5);
    let long = execute_http_capability(&request(), &secret(KEY), &[], &cfg)
        .await
        .unwrap();
    assert_eq!(long.body, format!("{prefix}[REDACTED]{prefix}"));
    assert_eq!(long.redactions_applied, 1);
}

fn request() -> CapabilityRequest {
    CapabilityRequest {
        target: "http:service".into(),
        method: "POST".into(),
        host: HOST.into(),
        path: "/v1/items".into(),
        query: Some("page=2".into()),
        headers: Default::default(),
        body: Some(r#"{"id":1}"#.into()),
        secret_name: "API_SECRET".into(),
        auth_injection: BearerHeader,
    }
}

#[tokio::test]
async fn bearer_strips_untrusted_headers_and_redacts_redirect_without_following() {
    let echo = format!(
        "{KEY},{},70612f73732b776f7264,pa%2Fss%2Bword,extra-key",
        STANDARD.encode(KEY)
    );
    let reply = (
        StatusCode::TEMPORARY_REDIRECT,
        [("location", format!("/v1/{echo}"))],
        echo,
    );
    let mut mock = Mock::start(vec![reply.into_response()]).await;
    let mut req = request();
    let forbidden = [
        "X-HTTP-Method-Override",
        "x-METHOD-override",
        "X-Method",
        "Proxy-Authorization",
        "Transfer-Encoding",
        "Connection",
        "Upgrade",
    ];
    for name in forbidden
        .into_iter()
        .chain(["Host", "Authorization", "Content-Length"])
    {
        req.headers.insert(name.into(), "DELETE".into());
    }
    req.headers.insert("X-Trace".into(), "kept".into());
    let result = execute_http_capability(
        &req,
        &secret(KEY),
        &[&secret("extra-key")],
        &mock.http_config(),
    )
    .await
    .unwrap();
    let clean = ["[REDACTED]"; 5].join(",");
    assert_eq!(result.status, 307);
    assert_eq!(result.body, clean);
    assert_eq!(result.headers["location"], format!("/v1/{clean}"));
    assert_eq!(result.redactions_applied, 10);
    let call = mock.next();
    assert_eq!(call.method, Method::POST);
    assert_eq!(call.uri, "/v1/items?page=2");
    assert_eq!(call.headers["host"], format!("{HOST}:{}", mock.port));
    assert_eq!(call.headers["content-length"], "8");
    assert_eq!(call.headers["authorization"], format!("Bearer {KEY}"));
    assert_eq!(call.headers["x-trace"], "kept");
    for name in forbidden {
        assert!(!call.headers.contains_key(name), "{name}");
    }
    assert!(mock.calls.is_empty());
}

#[tokio::test]
async fn basic_and_custom_headers_and_json_body() {
    let basic = format!("Basic {}", STANDARD.encode(format!("user:{KEY}")));
    let mut mock = Mock::start(vec![
        basic.clone().into_response(),
        KEY.into_response(),
        KEY.into_response(),
    ])
    .await;
    let cfg = mock.http_config();
    let mut req = request();
    req.auth_injection = BasicHeader {
        username: "user".into(),
    };
    let response = execute_http_capability(&req, &secret(KEY), &[], &cfg)
        .await
        .unwrap();
    assert_eq!(mock.next().headers["authorization"], basic);
    assert_eq!(response.body, "Basic [REDACTED]");
    assert_eq!(response.redactions_applied, 1);

    req.headers.insert("authorization".into(), "caller".into());
    req.headers.insert("x-api-key".into(), "caller".into());
    req.auth_injection = CustomHeader {
        header_name: "X-Api-Key".into(),
    };
    let response = execute_http_capability(&req, &secret(KEY), &[], &cfg)
        .await
        .unwrap();
    let call = mock.next();
    assert_eq!(call.headers["x-api-key"], KEY);
    assert!(!call.headers.contains_key("authorization"));
    assert_eq!(response.body, "[REDACTED]");

    req.auth_injection = JsonBodyField {
        field_name: "token".into(),
    };
    req.body = Some(r#"{"id":1,"token":"old"}"#.into());
    let response = execute_http_capability(&req, &secret(KEY), &[], &cfg)
        .await
        .unwrap();
    let call = mock.next();
    assert_eq!(call.headers["content-type"], "application/json");
    assert_eq!(call.json(), json!({"id":1,"token":KEY}));
    assert_eq!(response.body, "[REDACTED]");
}

#[tokio::test]
async fn reject_invalid_requests_before_sending() {
    let mock = Mock::start(vec![]).await;
    let cfg = mock.http_config();
    let config = &cfg;
    let denied = |req: CapabilityRequest| async move {
        assert!(execute_http_capability(&req, &secret(KEY), &[], config)
            .await
            .is_err());
    };
    for path in [
        "/v1/../admin",
        "/v1/%2e%2E/admin",
        "/v1/a%2fb",
        "/v1//admin",
        "/v10",
    ] {
        denied(CapabilityRequest {
            path: path.into(),
            ..request()
        })
        .await;
    }
    for host in [
        "adapter.localhost.",
        "127.0.0.1",
        "user@adapter.localhost",
        "other.localhost",
    ] {
        denied(CapabilityRequest {
            host: host.into(),
            ..request()
        })
        .await;
    }
    for method in ["CONNECT", "TRACE", "post"] {
        denied(CapabilityRequest {
            method: method.into(),
            ..request()
        })
        .await;
    }
    denied(CapabilityRequest {
        target: "fly:app".into(),
        ..request()
    })
    .await;
    for name in [
        "HOST",
        "Connection",
        "te",
        "Proxy-Authorization",
        "Transfer-Encoding",
        "X-Method",
        "X-Bad\nValue",
    ] {
        denied(CapabilityRequest {
            auth_injection: CustomHeader {
                header_name: name.into(),
            },
            ..request()
        })
        .await;
    }
    for body in [r#"{"k":{"x":1,"x":2}}"#, "[]", "null", "invalid"] {
        denied(CapabilityRequest {
            auth_injection: JsonBodyField {
                field_name: "token".into(),
            },
            body: Some(body.into()),
            ..request()
        })
        .await;
    }
    for query in [
        "_method=DELETE",
        "%5fmethod=DELETE",
        "%5Fmethod=DELETE",
        "a=1&_method=DELETE",
        "a=1;_method=DELETE",
        "?_method=DELETE",
        "x=1&%5fmethod=PUT",
    ] {
        denied(CapabilityRequest {
            query: Some(query.into()),
            ..request()
        })
        .await;
    }
    let mut cfg = cfg;
    cfg.allowed_path_prefixes.clear();
    assert!(matches!(
        execute_http_capability(&request(), &secret(KEY), &[], &cfg).await,
        Err(CasemateError::Forbidden(_))
    ));
    cfg.allowed_path_prefixes
        .push(CanonicalPath::parse("/").unwrap());
    cfg.egress_policy.allow_loopback_for_tests = false;
    assert!(execute_http_capability(&request(), &secret(KEY), &[], &cfg)
        .await
        .is_err());
    assert!(mock.calls.is_empty());
}

#[tokio::test]
async fn cap_counts_wire_bytes_before_redaction() {
    let mock = Mock::start(vec![KEY.into_response(), format!("{KEY}!").into_response()]).await;
    let mut cfg = mock.http_config();
    cfg.allowed_path_prefixes = vec![CanonicalPath::parse("/").unwrap()];
    cfg.max_response_bytes = KEY.len();
    let req = CapabilityRequest {
        path: "/anything".into(),
        ..request()
    };
    let result = execute_http_capability(&req, &secret(KEY), &[], &cfg)
        .await
        .unwrap();
    assert_eq!(result.body, "[REDACTED]");
    let error = execute_http_capability(&req, &secret(KEY), &[], &cfg)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("size limit"));
    assert!(!error.to_string().contains(KEY));
}
