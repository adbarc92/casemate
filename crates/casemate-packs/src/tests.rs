use super::*;
use casemate_core::SecretString;
use casemate_guard::Redactor;
use serde_json::json;

fn paths(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn strict_toml_round_trip() {
    let mut basic = builtin_cloudflare_pack();
    basic.auth_placement = AuthPlacement::BasicAuth;
    for pack in [builtin_github_pack(), builtin_private_saas_sample_pack(), basic] {
        let toml = pack.to_toml().unwrap();
        assert_eq!(CapabilityPack::from_toml(&toml).unwrap(), pack);
        assert!(CapabilityPack::from_toml(&format!("extra = true\n{toml}")).is_err());
        assert!(CapabilityPack::from_toml(&format!("{toml}\nextra = true")).is_err());
    }
    assert!(serde_json::from_value::<AuthPlacement>(json!({
        "Header": {"name": "X-Auth", "extra": 1}
    })).is_err());
}

#[test]
fn owner_pin_is_literal_and_must_be_an_https_origin() {
    let mut pack = builtin_github_pack();
    for pin in ["https://example.org", "https://api.github.com/", "https://api.github.com:443"] {
        assert!(matches!(pack.validate(pin), Err(PackError::OriginMismatch)));
    }
    for origin in [
        "http://api.github.com", "https://*.github.com", "https://api.github.com@evil.example",
        "https://api.github.com/path", "https://api.github.com/a/..", "https://example.org?x",
        "https://example.org#x", "https://", "https:///example.org", "https://example.org\\other",
    ] {
        pack.origin = origin.into();
        assert!(matches!(pack.validate(origin), Err(PackError::InvalidOrigin)), "{origin}");
    }
    pack.origin = "https://example.org:8443".into();
    pack.validate(&pack.origin).unwrap();
}

#[test]
fn operations_are_unique_origin_relative_and_positive() {
    let mut pack = builtin_github_pack();
    pack.operations.push(pack.operations[0].clone());
    assert!(matches!(pack.validate(&pack.origin), Err(PackError::DuplicateOperation(_))));
    pack.operations.pop();
    for bad in ["*", "user.*", "items[].", "items[0]", "a..b", "", " "] {
        pack.operations[0].response_projection = paths(&[bad]);
        assert!(matches!(pack.validate(&pack.origin), Err(PackError::InvalidProjection)));
    }
    pack.operations[0].response_projection.clear();
    assert!(pack.validate(&pack.origin).is_err());
    pack.operations[0].denied_by_default = true;
    pack.validate(&pack.origin).unwrap();
    for bad in ["https://example.org", "//example.org", "/\\example.org", "/repos/*"] {
        pack.operations[0].path_template = bad.into();
        assert!(pack.validate(&pack.origin).is_err());
    }
}

#[test]
fn projection_merges_siblings_and_counts_omitted_members() {
    let raw = json!({
        "user": {"login": "a", "email": "a@example.org"},
        "items": [
            {"id": 1, "author": {"id": 3, "login": "b"}, "extra": true},
            {"id": 2, "author": {"login": "c", "private_key": "hidden"}}
        ],
        "ignored": {"access_token": "secret", "url": "?sig=secret"}
    });
    let allowed = paths(&["user.login", "items[].id", "items[].author.id", "items[].author.login"]);
    let result = project_response_json(&raw, &allowed, true, None).unwrap();
    assert_eq!(result.stripped_fields_count, 4);
    assert_eq!(result.redacted_count, 0);
    assert_eq!(result.value, json!({
        "user": {"login":"a"},
        "items": [{"id":1,"author":{"id":3,"login":"b"}},{"id":2,"author":{"login":"c"}}]
    }));
}

#[test]
fn root_arrays_and_changed_field_shapes_do_not_expose_subtrees() {
    let raw = json!([
        {"id": 1, "tags": ["a", "b"], "more": 3},
        {"id": {"unexpected": 2}, "tags": [{"hidden": 3}]}
    ]);
    for id in ["id", "[].id"] {
        let result = project_response_json(&raw, &paths(&[id, "tags[]"]), true, None).unwrap();
        assert_eq!(result.value, json!([{"id":1,"tags":["a","b"]},{"tags":[]}]));
        assert_eq!(result.stripped_fields_count, 2);
    }
    assert!(project_response_json(&raw, &paths(&["*"]), true, None).is_err());
}

#[test]
fn blocks_capability_markers_in_values_and_keys() {
    for marker in [
        "X-Amz-Signature", "X-Amz-Security-Token", "sig=", "token=", "access_token=", "sas=",
        "se=", "download_url", "signed_url", "access_token", "refresh_token", "client_secret",
        "api_key", "private_key",
    ] {
        let key = marker.to_ascii_uppercase();
        let url = format!("https://example.org/object?{key}abc");
        let raw = json!({"items":[{"link":url}]});
        let allowed = paths(&["items[].link"]);
        assert!(matches!(
            project_response_json(&raw, &allowed, true, None),
            Err(PackError::CapabilityUrlBlocked)
        ), "{marker}");
        assert_eq!(project_response_json(&raw, &allowed, false, None).unwrap().value, raw);
        let raw = json!({(key.clone()): {"id": 1}});
        assert!(matches!(
            project_response_json(&raw, &[format!("{key}.id")], true, None),
            Err(PackError::CapabilityUrlBlocked)
        ), "{marker}");
    }
}

#[test]
fn redaction_only_counts_retained_strings() {
    let token = "sensitive-value-928412";
    let secret = SecretString::new(token.to_owned());
    let redactor = Redactor::from_secrets(&[&secret]);
    let raw = json!({"items":[{"text":token},{"text":format!("hello {token}")}],"other":token});
    let result = project_response_json(&raw, &paths(&["items[].text"]), true, Some(&redactor)).unwrap();
    assert_eq!(result.redacted_count, 2);
    assert_eq!(result.stripped_fields_count, 1);
    assert!(!result.value.to_string().contains(token));
    assert!(result.value["items"][1]["text"].as_str().unwrap().starts_with("hello "));
}

#[test]
fn builtins_pin_origins_and_gate_github_actions() {
    let github = builtin_github_pack();
    for (pack, pin) in [
        (&github, "https://api.github.com"),
        (&builtin_cloudflare_pack(), "https://api.cloudflare.com"),
        (&builtin_private_saas_sample_pack(), "https://api.private-saas.example"),
    ] {
        assert_eq!(pack.trust_tier, PackTrustTier::AuditedRegistry);
        pack.validate(pin).unwrap();
        assert!(!pack.operations.is_empty());
        assert!(pack.operations.iter().all(|op| op.deny_capability_urls));
    }
    for id in ["github.pr.read", "github.pr.files", "github.checks.read", "github.issues.read"] {
        let op = github.operation(id).unwrap();
        assert_eq!(op.risk_class, PackRiskClass::ReadOnly);
        assert!(!op.step_up && !op.denied_by_default);
    }
    for id in ["github.pr.review.submit", "github.issues.create"] {
        let op = github.operation(id).unwrap();
        assert_eq!(op.risk_class, PackRiskClass::ExternalVisible);
        assert!(op.step_up && !op.denied_by_default);
    }
    let logs = github.operation("github.actions.logs.download").unwrap();
    assert_eq!(logs.risk_class, PackRiskClass::MintsCredential);
    assert!(logs.step_up && logs.denied_by_default);
    assert!(github.operation("github.unknown").is_none());
}

#[test]
fn body_predicate_and_spend_field_validation_fails_closed() {
    assert!(is_valid_email_for_domain("ops@mail.example.com", "mail.example.com"));
    for bad in [
        "Ops <ops@mail.example.com>",
        "ops@sub.mail.example.com",
        "ops@MAIL.EXAMPLE.COM",
        "ops@other.example",
        "a,b@mail.example.com",
        "ops@mail.example.com\r\nBcc: evil@example.com",
        ".leading@mail.example.com",
        "two..dots@mail.example.com",
        "@mail.example.com",
        "plain-without-at",
    ] {
        assert!(!is_valid_email_for_domain(bad, "mail.example.com"), "accepted {bad:?}");
    }

    let mut pack = builtin_github_pack();
    // GET op cannot carry body_predicates or spend_field.
    pack.operations[0].spend_field = Some("amount_cents".into());
    assert!(pack.validate(&pack.origin).is_err());
    pack.operations[0].spend_field = None;

    // POST op with invalid IntRange (min > max), empty OneOf, invalid EmailDomain, or orphan spend_scale_div fails.
    let post_idx = pack
        .operations
        .iter()
        .position(|o| o.method == "POST")
        .unwrap();
    pack.operations[post_idx].spend_scale_div = Some(100);
    assert!(pack.validate(&pack.origin).is_err());
    pack.operations[post_idx].spend_scale_div = None;

    pack.operations[post_idx].body_predicates.insert(
        "budget".into(),
        BodyPredicate::IntRange { min: 500, max: 100 },
    );
    assert!(pack.validate(&pack.origin).is_err());
    pack.operations[post_idx].body_predicates.insert(
        "budget".into(),
        BodyPredicate::EmailDomain {
            domain: "BAD_DOMAIN".into(),
        },
    );
    assert!(pack.validate(&pack.origin).is_err());
    pack.operations[post_idx].body_predicates.clear();
    pack.validate(&pack.origin).unwrap();
}

#[test]
fn capability_url_se_boundary_gcs_cloudfront_and_projection_tree_validation() {
    // Ordinary words ending in `se=` must NOT trigger false positives.
    let benign = json!({"note": "phase=done case=1 response=ok"});
    let ok = project_response_json(&benign, &paths(&["note"]), true, None).unwrap();
    assert_eq!(ok.value, benign);

    // GCS, CloudFront, percent-encoded, and real query `se=` capability URLs MUST block.
    for url in [
        "https://storage.googleapis.com/b/o?X-Goog-Signature=abc",
        "https://d111.cloudfront.net/x?Key-Pair-Id=K1&Signature=abc",
        "https://s3.amazonaws.com/b/o?X-Amz-Credential=abc",
        "https://example.org/x?a=1&se=2027-01-01",
        "https://example.org/x%3Fse=2027-01-01",
        "https://example.org/x?X-Amz-Signature%3Dabc",
    ] {
        let raw = json!({"link": url});
        assert!(
            matches!(
                project_response_json(&raw, &paths(&["link"]), true, None),
                Err(PackError::CapabilityUrlBlocked)
            ),
            "expected block for {url}"
        );
    }

    // Conflicting object/array projection paths must fail during pack.validate().
    let mut pack = builtin_github_pack();
    pack.operations[0].response_projection = paths(&["items.id", "items[].name"]);
    assert!(matches!(
        pack.validate(&pack.origin),
        Err(PackError::InvalidProjection)
    ));

    // OpenAPI compiler preserves `in: query` parameters and rejects duplicate JSON keys.
    let openapi = json!({
        "openapi": "3.0.3",
        "servers": [{"url": "https://api.query.example"}],
        "paths": {
            "/items": {
                "get": {
                    "operationId": "items.list",
                    "parameters": [{"name": "limit", "in": "query"}, {"name": "Authorization", "in": "header"}],
                    "responses": {"200": {}}
                }
            }
        }
    });
    let compiled = compile_openapi_json("q", &openapi.to_string()).unwrap();
    let op = compiled.operation("items.list").unwrap();
    assert_eq!(op.query_params, vec!["limit"]);
    assert!(!op.header_params.contains_key("Authorization"));

    let dup_openapi = r#"{"openapi":"3.0.3","servers":[{"url":"https://api.q.example"}],"paths":{"/a":{"get":{"responses":{"200":{}}}},"/a":{"get":{"responses":{"200":{}}}}}}"#;
    assert!(compile_openapi_json("dup", dup_openapi).is_err());

    // Ambiguous OpenAPI parameter names declared in multiple locations must fail closed.
    let ambig_openapi = json!({
        "openapi": "3.0.3",
        "servers": [{"url": "https://api.query.example"}],
        "paths": {
            "/items": {
                "get": {
                    "operationId": "items.ambig",
                    "parameters": [
                        {"name": "version", "in": "query"},
                        {"name": "version", "in": "header"}
                    ],
                    "responses": {"200": {}}
                }
            }
        }
    });
    assert!(matches!(
        compile_openapi_json("ambig", &ambig_openapi.to_string()),
        Err(PackError::InvalidOpenApi(_))
    ));
}
