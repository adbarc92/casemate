use crate::*;
use axum::http::StatusCode;
use casemate_core::{CasemateError, TargetRef};

const TOKEN: &str = "deploy-token";
const ACCOUNT: &str = "abc123-acct";
const LEAK: &str = "deploy-token abc123-acct some/password other-value extra-auth";
const CLEAN: &str = "[REDACTED] [REDACTED] [REDACTED] [REDACTED] [REDACTED]";

#[tokio::test]
async fn provider_status_survives_redaction_and_loopback_is_opt_in() {
    let mut data = resolved();
    data.auth_secrets.insert("unused".into(), secret("false"));
    let mock = Mock::start(vec![
        r#"{"success":false,"message":"deploy-token"}"#.into_response()
    ])
    .await;
    let mut cfg = mock.sync_config();
    cfg.egress_policy.allow_loopback_for_tests = false;
    assert!(matches!(
        sync_cloudflare_pages("app", "production", &data, false, &cfg).await,
        Err(CasemateError::EgressBlocked(_))
    ));
    assert!(mock.calls.is_empty());
    let bad = sync_cloudflare_pages("app", "production", &data, false, &mock.sync_config())
        .await
        .unwrap();
    assert!(!bad.ok);
    assert!(!bad.message.contains("deploy-token"));
    assert!(!bad.message.contains("false"));
}

fn resolved() -> ResolvedTargetSecrets {
    ResolvedTargetSecrets {
        auth_secrets: [
            ("api_token".into(), secret(TOKEN)),
            ("account_id".into(), secret(ACCOUNT)),
            ("unused".into(), secret("extra-auth")),
        ]
        .into(),
        secrets: [
            ("PASSWORD".into(), (secret("some/password"), "fp1".into())),
            ("TOKEN".into(), (secret("other-value"), "fp2".into())),
        ]
        .into(),
        plain_vars: [("ORIGIN".into(), "public".into())].into(),
    }
}

#[tokio::test]
async fn pages_patch_and_failed_response() {
    let mut mock = Mock::start(vec![
        json!({"success":true, "result": LEAK})
            .to_string()
            .into_response(),
        (StatusCode::INTERNAL_SERVER_ERROR, LEAK).into_response(),
    ])
    .await;
    let cfg = mock.sync_config();
    let target = TargetRef::parse("cf-pages:my-site").unwrap();
    let result = execute_target_sync(&target, "preview", &resolved(), false, &cfg)
        .await
        .unwrap();
    assert!(result.ok && !result.dry_run);
    assert_eq!(result.target, "cf-pages:my-site");
    assert_eq!(result.environment, "preview");
    assert_eq!(result.status_code, Some(200));
    assert_eq!(result.synced_secret_keys, ["PASSWORD", "TOKEN"]);
    assert_eq!(result.secret_fingerprints["PASSWORD"], "fp1");
    assert_eq!(result.synced_plain_keys, ["ORIGIN"]);
    assert_eq!(result.message, "synced");

    let call = mock.next();
    assert_eq!(call.method, Method::PATCH);
    assert_eq!(
        call.uri,
        "/client/v4/accounts/abc123-acct/pages/projects/my-site"
    );
    assert_eq!(call.headers["authorization"], "Bearer deploy-token");
    assert_eq!(
        call.json(),
        json!({
            "deployment_configs": {"preview": {"env_vars": {
                "PASSWORD": {"type":"secret_text", "value":"some/password"},
                "TOKEN": {"type":"secret_text", "value":"other-value"},
                "ORIGIN": {"type":"plain_text", "value":"public"}
            }}}
        })
    );

    let bad = sync_cloudflare_pages("my-site", "production", &resolved(), false, &cfg)
        .await
        .unwrap();
    assert!(!bad.ok);
    assert_eq!(bad.status_code, Some(500));
    assert_eq!(bad.message, CLEAN);
    assert!(bad.synced_secret_keys.is_empty() && bad.synced_plain_keys.is_empty());
    assert!(mock.next().json()["deployment_configs"]["production"].is_object());
}

#[tokio::test]
async fn worker_one_put_per_key_and_partial_failure() {
    let mut mock = Mock::start(vec![
        r#"{"success":true}"#.into_response(),
        r#"{"success":true}"#.into_response(),
        r#"{"success":true}"#.into_response(),
        (StatusCode::BAD_REQUEST, LEAK).into_response(),
    ])
    .await;
    let cfg = mock.sync_config();
    let result = sync_cloudflare_worker("edge", &resolved(), false, &cfg)
        .await
        .unwrap();
    assert!(result.ok);
    assert_eq!(result.synced_secret_keys, ["PASSWORD", "TOKEN"]);
    assert_eq!(result.secret_fingerprints["TOKEN"], "fp2");
    assert!(result.synced_plain_keys.is_empty());
    for (key, value) in [("PASSWORD", "some/password"), ("TOKEN", "other-value")] {
        let call = mock.next();
        assert_eq!(call.method, Method::PUT);
        assert_eq!(
            call.uri,
            "/client/v4/accounts/abc123-acct/workers/scripts/edge/secrets"
        );
        assert_eq!(call.headers["authorization"], "Bearer deploy-token");
        assert_eq!(
            call.json(),
            json!({"name":key, "text":value, "type":"secret_text"})
        );
    }

    let bad = sync_cloudflare_worker("edge", &resolved(), false, &cfg)
        .await
        .unwrap();
    assert!(!bad.ok);
    assert_eq!(bad.status_code, Some(400));
    assert_eq!(bad.message, CLEAN);
    assert_eq!(bad.synced_secret_keys, ["PASSWORD"]);
    assert_eq!(bad.secret_fingerprints.len(), 1);
}

#[tokio::test]
async fn fly_mutation_and_graphql_errors() {
    let mut mock = Mock::start(vec![
        json!({"data":{"setSecrets":{"release":{"id":"id","version":2}}}})
            .to_string()
            .into_response(),
        json!({"errors":[{"message":LEAK}]})
            .to_string()
            .into_response(),
        (StatusCode::BAD_GATEWAY, LEAK).into_response(),
    ])
    .await;
    let cfg = mock.sync_config();
    let result = sync_fly_secrets("app", &resolved(), false, &cfg)
        .await
        .unwrap();
    assert!(result.ok);
    assert!(result.synced_plain_keys.is_empty());
    assert_eq!(result.synced_secret_keys, ["PASSWORD", "TOKEN"]);
    let call = mock.next();
    assert_eq!(call.method, Method::POST);
    assert_eq!(call.uri, "/graphql");
    assert_eq!(call.headers["authorization"], "Bearer deploy-token");
    assert_eq!(
        call.json(),
        json!({
            "query":"mutation($input: SetSecretsInput!) { setSecrets(input: $input) { release { id version } } }",
            "variables":{"input":{"appId":"app", "secrets":[
                {"key":"PASSWORD", "value":"some/password"},
                {"key":"TOKEN", "value":"other-value"}
            ]}}
        })
    );
    for status in [200, 502] {
        let bad = sync_fly_secrets("app", &resolved(), false, &cfg)
            .await
            .unwrap();
        assert!(!bad.ok);
        assert_eq!(bad.status_code, Some(status));
        assert!(bad.message.contains(CLEAN));
        assert!(bad.synced_secret_keys.is_empty());
    }
}

#[tokio::test]
async fn dry_runs_validate_and_dispatch_without_http() {
    let mock = Mock::start(vec![]).await;
    let cfg = mock.sync_config();
    let mut data = resolved();
    for scheme in ["cf-pages", "cf-worker", "fly"] {
        let target = TargetRef::parse(&format!("{scheme}:app")).unwrap();
        let plan = execute_target_sync(&target, "production", &data, true, &cfg)
            .await
            .unwrap();
        assert!(plan.dry_run && plan.ok);
        assert_eq!(plan.target, target.as_str());
        assert_eq!(plan.status_code, None);
        assert_eq!(plan.synced_secret_keys, ["PASSWORD", "TOKEN"]);
        assert_eq!(plan.secret_fingerprints["TOKEN"], "fp2");
        assert_eq!(plan.synced_plain_keys.is_empty(), scheme != "cf-pages");
        assert!(
            execute_target_sync(&target, "production", &Default::default(), true, &cfg)
                .await
                .is_err()
        );
    }
    for name in ["http:app", "gh-actions:app"] {
        let target = TargetRef::parse(name).unwrap();
        assert!(matches!(
            execute_target_sync(&target, "production", &data, true, &cfg).await,
            Err(CasemateError::Forbidden(_))
        ));
    }
    assert!(sync_cloudflare_pages("app", "staging", &data, true, &cfg)
        .await
        .is_err());
    assert!(sync_fly_secrets("../bad", &data, true, &cfg).await.is_err());
    assert!(sync_cloudflare_worker("bad/path", &data, true, &cfg)
        .await
        .is_err());
    data.plain_vars.insert("TOKEN".into(), "oops".into());
    assert!(sync_cloudflare_pages("app", "preview", &data, true, &cfg)
        .await
        .is_err());
    for account in ["acct/other", "acct?", "acct..other", "acct%2f", ""] {
        data.auth_secrets
            .insert("account_id".into(), secret(account));
        assert!(sync_cloudflare_worker("app", &data, true, &cfg)
            .await
            .is_err());
    }
    assert!(mock.calls.is_empty());
}

#[tokio::test]
async fn sync_rejects_non_json_or_compressed_200_responses() {
    let mock = Mock::start(vec![
        "not-json".into_response(),
        (
            StatusCode::OK,
            [("content-encoding", "gzip")],
            r#"{"success":true}"#,
        )
            .into_response(),
    ])
    .await;
    let cfg = mock.sync_config();
    let non_json = sync_cloudflare_pages("my-site", "preview", &resolved(), false, &cfg)
        .await
        .unwrap();
    assert!(!non_json.ok);
    assert_eq!(non_json.status_code, Some(200));
    assert_eq!(non_json.message, "not-json");

    let compressed = sync_cloudflare_pages("my-site", "preview", &resolved(), false, &cfg)
        .await
        .unwrap_err();
    assert!(compressed.to_string().contains("compressed"));
}
