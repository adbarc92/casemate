use casemate_core::SecretString;
use casemate_guard::REDACTED_MARKER;
use casemate_lease::{
    CustodyContract, DeterministicTestApprover, LeaseEvaluator, LeaseSpec, OperationRule,
    ReceiptJournal, RiskClass, SignedLease,
};
use casemate_mcp::{
    validate_pinned_command, HttpPackExecutor, McpError, McpServer, OAuth2CredentialManager,
    OAuth2TokenRecord, PackExecutor, PinnedCommandSpec,
};
use casemate_packs::{AuthPlacement, BodyEncoding, BodyPredicate, CapabilityPack, PackOperation};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::{io::ErrorKind, net::TcpListener, sync::Arc};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const MIB: usize = 1 << 20;
const ORIGIN: &str = "https://api.example.test";
const RESOURCE: &str = "fixture";

fn pack() -> CapabilityPack {
    CapabilityPack::from_toml(
        r#"
        id = "fixture"
        version = "1.0.0"
        trust_tier = "AuditedRegistry"
        origin = "https://api.example.test"
        auth_placement = "BearerHeader"
        [[operations]]
        id = "fixture.submit"
        method = "POST"
        path_template = "/submit"
        risk_class = "ExternalVisible"
        step_up = false
        denied_by_default = false
        allowed_params = ["body"]
        response_projection = ["ok"]
        deny_capability_urls = true
    "#,
    )
    .unwrap()
}

fn operation(encoding: BodyEncoding) -> PackOperation {
    let mut op = pack().operations.remove(0);
    op.body_encoding = encoding;
    op
}

fn endpoint() -> (TcpListener, HttpPackExecutor) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut exec = HttpPackExecutor::new(
        ORIGIN,
        AuthPlacement::BearerHeader,
        SecretString::new("synthetic-fixture".into()),
    );
    exec.loopback_override = Some(format!("http://{}", listener.local_addr().unwrap()));
    exec.timeout_secs = 3;
    (listener, exec)
}

struct Request {
    path: String,
    content_type: String,
    body: String,
}

async fn respond(listener: &tokio::net::TcpListener, reply: Value) -> Request {
    let (socket, _) = listener.accept().await.unwrap();
    let mut input = BufReader::new(socket);
    let mut line = String::new();
    input.read_line(&mut line).await.unwrap();
    let path = line
        .strip_prefix("POST ")
        .unwrap()
        .strip_suffix(" HTTP/1.1\r\n")
        .unwrap()
        .to_owned();
    let mut len = None;
    let mut content_type = None;
    loop {
        line.clear();
        assert_ne!(input.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.trim_end().split_once(':').unwrap();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => assert!(len
                .replace(value.trim().parse::<usize>().unwrap())
                .is_none()),
            "content-type" => assert!(content_type.replace(value.trim().to_owned()).is_none()),
            _ => {}
        }
    }
    let mut body = vec![0; len.unwrap()];
    input.read_exact(&mut body).await.unwrap();
    let json = reply.to_string();
    let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}", json.len());
    input
        .get_mut()
        .write_all(response.as_bytes())
        .await
        .unwrap();
    Request {
        path,
        content_type: content_type.unwrap(),
        body: String::from_utf8(body).unwrap(),
    }
}

// The executor is synchronous. Run it on a blocking thread so the listener
// can make progress even when the entire 1 MiB body won't fit in a socket buffer.
fn exchange(
    listener: TcpListener,
    exec: HttpPackExecutor,
    op: PackOperation,
    body: Value,
    replies: Vec<Value>,
) -> (Vec<Request>, Value) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let server = tokio::spawn(async move {
                let mut requests = Vec::new();
                for reply in replies {
                    requests.push(respond(&listener, reply).await);
                }
                requests
            });
            let result = tokio::task::spawn_blocking(move || {
                exec.execute(&op, RESOURCE, &json!({"body":body}))
            })
            .await
            .unwrap()
            .unwrap();
            let requests = tokio::time::timeout(std::time::Duration::from_secs(3), server)
                .await
                .unwrap()
                .unwrap();
            (requests, result)
        })
}

fn post(op: PackOperation, body: Value) -> Request {
    let (listener, exec) = endpoint();
    let (mut requests, result) = exchange(listener, exec, op, body, vec![json!({"ok":true})]);
    assert_eq!(result, json!({"ok":true}));
    let req = requests.pop().unwrap();
    assert_eq!(req.path, "/submit");
    req
}

fn invalid(encoding: BodyEncoding, body: Value) {
    let (listener, exec) = endpoint();
    let result = exec.execute(&operation(encoding), RESOURCE, &json!({"body":body}));
    assert!(
        matches!(result, Err(McpError::InvalidRequest(_))),
        "{encoding:?}: {result:?}"
    );
    assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
}

fn multipart(body: Value) -> (String, String) {
    let req = post(operation(BodyEncoding::Multipart), body);
    let boundary = req
        .content_type
        .strip_prefix("multipart/form-data; boundary=")
        .unwrap();
    let suffix = boundary.strip_prefix("----casemate-").unwrap();
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|b| b.is_ascii_hexdigit()));
    (boundary.to_owned(), req.body)
}

fn part(boundary: &str, name: &str, headers: &str, data: &str) -> String {
    format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n{headers}\r\n{data}\r\n")
}

fn at_limit() -> String {
    let b = format!("----casemate-{}", "0".repeat(32));
    let overhead = part(&b, "data", "", "").len() + format!("--{b}--\r\n").len();
    "x".repeat(MIB - overhead)
}

#[test]
fn multipart_exact_mib_includes_closing_delimiter() {
    let data = at_limit();
    let (b, wire) = multipart(json!({"data":data}));
    assert_eq!(wire.len(), MIB);
    let expected = part(&b, "data", "", &data) + &format!("--{b}--\r\n");
    assert!(wire == expected, "incorrect multipart framing or payload");
}

#[test]
fn multipart_one_byte_over_mib_is_rejected() {
    invalid(BodyEncoding::Multipart, json!({"data":at_limit() + "x"}));
}

#[test]
fn multipart_part_limit() {
    let mut fields = json!({});
    for i in 0..64 {
        fields[format!("f{i:02}")] = json!(i);
    }
    let (b, wire) = multipart(fields.clone());
    let mut expected = String::new();
    for i in 0..64 {
        expected += &part(&b, &format!("f{i:02}"), "", &i.to_string());
    }
    assert_eq!(wire, expected + &format!("--{b}--\r\n"));
    fields["f64"] = json!(64);
    invalid(BodyEncoding::Multipart, fields);
}

#[test]
fn multipart_preserves_prefix_and_nested_json() {
    let data = "one\r\n----casemate-\r\ntwo";
    let (b, wire) = multipart(json!({
        "file":{"content":data,"filename":"a.txt","content_type":"text/plain"},
        "items":[1,true,{"x":null}], "metadata":{"a":{"b":2}}
    }));
    let json_header = "Content-Type: application/json\r\n";
    let expected = format!("--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\n{data}\r\n")
        + &part(&b, "items", json_header, r#"[1,true,{"x":null}]"#)
        + &part(&b, "metadata", json_header, r#"{"a":{"b":2}}"#)
        + &format!("--{b}--\r\n");
    assert_eq!(wire, expected);
}

#[test]
fn multipart_invalid_names_types_and_null_parts() {
    use BodyEncoding::Multipart;
    for bad in ["a\r\nb", "a\"b", "a\0b", "a..b", "a/b", "a\\b"] {
        invalid(Multipart, json!({(bad): "v"}));
        invalid(Multipart, json!({"f":{"content":"v","filename":bad}}));
    }
    for bad in [
        "text/a\r\nb",
        "text/\"a\"",
        "text/a\0b",
        "..",
        "text/a/b",
        "text/a\\b",
    ] {
        invalid(Multipart, json!({"f":{"content":"v","content_type":bad}}));
    }
    invalid(Multipart, json!({"f":null}));
    invalid(Multipart, json!({"f":{"content":null}}));
}

fn form(body: Value) -> String {
    let req = post(operation(BodyEncoding::FormUrlEncoded), body);
    assert_eq!(req.content_type, "application/x-www-form-urlencoded");
    req.body
}

#[test]
fn form_empty_keys_and_containers() {
    for body in [json!({"":"v"}), json!({}), json!({"a":{}}), json!({"a":[]})] {
        invalid(BodyEncoding::FormUrlEncoded, body);
    }
}

#[test]
fn form_depth_limit() {
    let depth_eight = (0..8).fold(json!("a + b"), |v, _| json!({"k":v}));
    assert_eq!(
        form(depth_eight.clone()),
        format!("k{}=a+%2B+b", "%5Bk%5D".repeat(7))
    );
    invalid(BodyEncoding::FormUrlEncoded, json!({"k":depth_eight}));
}

#[test]
fn form_pair_limit_counts_array_elements() {
    let values: Vec<_> = (0..512).collect();
    let wire = form(json!({"a":values}));
    let expected: Vec<_> = (0..512).map(|i| format!("a%5B{i}%5D={i}")).collect();
    assert_eq!(wire, expected.join("&"));
    invalid(BodyEncoding::FormUrlEncoded, json!({"a":values,"b":true}));
}

#[test]
fn form_nested_object_and_array_paths_are_distinct() {
    let wire = form(json!({"metadata":{"a":{"b":"v1"}}, "a":["v2"]}));
    assert_eq!(wire, "a%5B0%5D=v2&metadata%5Ba%5D%5Bb%5D=v1");
}

struct NoCalls;
impl PackExecutor for NoCalls {
    fn execute(&self, _: &PackOperation, _: &str, _: &Value) -> Result<Value, McpError> {
        panic!("preflight and initialize must never invoke the executor")
    }
}

type Server = McpServer<NoCalls, DeterministicTestApprover>;

fn now() -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).unwrap()
}

fn server(configure: impl FnOnce(&mut PackOperation)) -> Server {
    let mut pack = pack();
    configure(&mut pack.operations[0]);
    pack.validate(ORIGIN).unwrap();
    let spec = LeaseSpec {
        lease_id: "fixture-lease".into(),
        principal: "fixture".into(),
        issued_at: now() - Duration::minutes(1),
        expires_at: now() + Duration::hours(1),
        policy_version: "v2".into(),
        contract: CustodyContract::Brokered,
        delegable: false,
        max_delegation_depth: 0,
        rules: vec![OperationRule {
            operation: pack.operations[0].id.clone(),
            resources: vec![RESOURCE.into()],
            max_calls: 1,
            step_up: false,
            risk_class: RiskClass::ExternalVisible,
            max_calls_per_window: None,
            max_spend_cents: None,
        }],
    };
    let key = |n| SigningKey::from_bytes(&[n; 32]);
    let signed = SignedLease::issue_root(spec, &key(1), &key(2).verifying_key()).unwrap();
    Server {
        pack,
        evaluator: LeaseEvaluator::new(signed.verify(&key(1).verifying_key(), now()).unwrap()),
        journal: ReceiptJournal::new(key(3)),
        executor: NoCalls,
        approver: DeterministicTestApprover::new(false),
        redactor: None,
        kill_switch: None,
        quota_gate: None,
        canary_guard: None,
    }
}

fn rpc(s: &mut Server, line: &str) -> Value {
    serde_json::from_str(
        &s.handle_jsonrpc_line(line, now())
            .expect("missing RPC reply"),
    )
    .unwrap()
}

// Pass the body as wire text to keep 1e2, 100.0 and 100 distinct.
fn preflight(s: &mut Server, body: &str, cents: Option<u64>) {
    let line = r#"{"jsonrpc":"2.0","id":7,"method":"tools/preflight","params":{"name":"fixture.submit","arguments":{"resource":"fixture","body":BODY}}}"#.replace("BODY",body);
    let denial = if cents.is_none() {
        Some("body_policy_denied")
    } else {
        None
    };
    assert_eq!(
        rpc(s, &line),
        json!({"jsonrpc":"2.0","id":7,"result":{
            "allowed": cents.is_some(), "estimated_spend_cents": cents.unwrap_or(0),
            "denial_code":denial, "step_up_required":false, "digest_sha256":null
        }}),
        "body {body}"
    );
    assert!(s.journal.receipts().is_empty());
}

#[test]
fn int_range_includes_signed_endpoints_and_requires_integer_syntax() {
    let mut s = server(|op| {
        op.body_predicates.insert(
            "n".into(),
            BodyPredicate::IntRange {
                min: i64::MIN,
                max: i64::MAX,
            },
        );
    });
    for n in [i64::MIN, -1, 0, 100, i64::MAX] {
        preflight(&mut s, &json!({"n":n}).to_string(), Some(0));
    }
    preflight(&mut s, &json!({"n":u64::MAX}).to_string(), None);
    for body in [r#"{"n":100.0}"#, r#"{"n":1e2}"#] {
        preflight(&mut s, body, None);
    }
}

fn spend(op: &mut PackOperation) {
    op.spend_field = Some("budget.units".into());
    op.spend_scale_div = Some(100);
}

#[test]
fn spend_rounds_up_without_overflow() {
    let mut s = server(spend);
    for n in [
        0_u64,
        1,
        99,
        100,
        101,
        i64::MAX as u64,
        u64::MAX - 1,
        u64::MAX,
    ] {
        // Count partial cents separately so even u64::MAX never needs an adjustment before division.
        let cents = n / 100 + u64::from(!n.is_multiple_of(100));
        preflight(
            &mut s,
            &json!({"budget":{"units":n}}).to_string(),
            Some(cents),
        );
    }
}

#[test]
fn spend_rejects_signed_negative_and_floating_point_units() {
    let mut s = server(spend);
    for n in [
        i64::MIN.to_string(),
        "-1".into(),
        "100.0".into(),
        "1e2".into(),
    ] {
        preflight(&mut s, &format!(r#"{{"budget":{{"units":{n}}}}}"#), None);
    }
}

#[test]
fn pinned_body_applies_to_predicates_spend_and_wire() {
    let mut s = server(|op| {
        spend(op);
        op.required_body_fields.push("budget.units".into());
        op.body_predicates.insert(
            "budget.units".into(),
            BodyPredicate::IntRange { min: 1, max: 101 },
        );
        op.pinned_body.insert("budget".into(), json!({"units":101}));
    });
    preflight(&mut s, "{}", Some(2));
    preflight(&mut s, r#"{"budget":{"units":101}}"#, Some(2));
    preflight(&mut s, r#"{"budget":{"units":100}}"#, None);
    let req = post(s.pack.operations.remove(0), json!({}));
    assert_eq!(req.content_type, "application/json");
    assert_eq!(req.body, r#"{"budget":{"units":101}}"#);
}

#[test]
fn email_domain_requires_bare_ascii_address() {
    let mut s = server(|op| {
        op.body_predicates.insert(
            "from".into(),
            BodyPredicate::EmailDomain {
                domain: "example.test".into(),
            },
        );
    });
    preflight(&mut s, r#"{"from":"box+tag@example.test"}"#, Some(0));
    for from in [
        "δ@example.test",
        "box@éxample.test",
        "Fixture <box@example.test>",
        "box(comment)@example.test",
        "box@example.test (note)",
    ] {
        preflight(&mut s, &json!({"from":from}).to_string(), None);
    }
}

#[test]
fn duplicate_json_keys_are_parse_errors() {
    let mut s = server(|_| {});
    for line in [
        r#"{"jsonrpc":"2.0","id":1,"id":2,"method":"initialize"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/preflight","params":{"name":"fixture.submit","arguments":{"resource":"fixture","body":{"n":1,"n":2}}}}"#,
    ] {
        assert_eq!(
            rpc(&mut s, line),
            json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}})
        );
    }
}

const INIT: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"initialize\"}\n";

fn stdio(input: &[u8]) -> Vec<Value> {
    let mut output = Vec::new();
    let mut s = server(|_| {});
    let reader = std::io::BufReader::with_capacity(4093, input);
    s.serve_stdio(reader, &mut output).unwrap();
    assert_eq!(output.last(), Some(&b'\n'));
    String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn init_reply() -> Value {
    json!({"jsonrpc":"2.0","id":42,"result":{"protocolVersion":"2024-11-05",
        "serverInfo":{"name":"casemate","version":env!("CARGO_PKG_VERSION")},"capabilities":{"tools":{}}}})
}

fn oversized_reply() -> Value {
    json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Request exceeds 1 MiB limit"}})
}

#[test]
fn stdio_two_mib_unterminated_at_eof() {
    assert_eq!(stdio(&vec![b'x'; 2 * MIB]), [oversized_reply()]);
}

#[test]
fn stdio_recovers_only_after_line_delimiter() {
    let mut bytes = vec![b'x'; 2 * MIB];
    // Without a delimiter the first JSON suffix belongs to the same line.
    bytes.extend_from_slice(INIT);
    bytes.extend_from_slice(INIT);
    assert_eq!(stdio(&bytes), [oversized_reply(), init_reply()]);
    bytes.truncate(2 * MIB);
    bytes.push(b'\n');
    bytes.extend_from_slice(INIT);
    assert_eq!(stdio(&bytes), [oversized_reply(), init_reply()]);
}

#[test]
fn stdio_invalid_utf8_then_initialize() {
    let mut bytes = b"\xff\x80\r\n".to_vec();
    bytes.extend_from_slice(INIT);
    assert_eq!(
        stdio(&bytes),
        [
            json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Invalid UTF-8"}}),
            init_reply()
        ]
    );
}

#[test]
fn oauth_refresh_redacts_current_values_in_nested_response() {
    let (listener, mut exec) = endpoint();
    let record = OAuth2TokenRecord {
        token_url: format!("{}/token", exec.loopback_override.as_ref().unwrap()),
        client_id: "fixture-client".into(),
        client_secret: None,
        refresh_token: "fixture-before".into(),
        access_token: None,
        expires_at: None,
        scope: None,
        resource: None,
    };
    exec.oauth2 = Some(Arc::new(
        OAuth2CredentialManager::new(record, true, None).unwrap(),
    ));
    let replies = vec![
        json!({"access_token":"fixture-access","refresh_token":"fixture-after","expires_in":3600}),
        json!({"data":[{"text":"active fixture-access"},"fixture-after"],"ok":true}),
    ];
    let (requests, result) = exchange(
        listener,
        exec,
        operation(BodyEncoding::Json),
        json!({}),
        replies,
    );
    assert_eq!(requests[0].path, "/token");
    assert_eq!(
        requests[0].content_type,
        "application/x-www-form-urlencoded"
    );
    assert_eq!(requests[1].path, "/submit");
    assert_eq!(
        result,
        json!({"data":[{"text":format!("active {REDACTED_MARKER}")},REDACTED_MARKER],"ok":true})
    );
}

#[test]
fn pinned_command_requires_explicit_opt_in() {
    let mut spec = PinnedCommandSpec {
        executable: std::env::current_exe().unwrap(),
        cwd: std::env::current_dir().unwrap(),
        args: vec![],
        env_allowlist: vec![],
        explicit_root_disclosed_opt_in: false,
    };
    assert!(matches!(
        validate_pinned_command(&spec),
        Err(McpError::RootDisclosedOptInRequired)
    ));
    spec.explicit_root_disclosed_opt_in = true;
    validate_pinned_command(&spec).unwrap();
}

#[test]
fn form_rejects_colliding_bracket_and_delimiter_keys() {
    for body in [
        json!({"a[0]": "v1", "a": ["v2"]}),
        json!({"metadata": {"a][b": "v1", "a": {"b": "v2"}}}),
        json!({"a=b": "1"}),
        json!({"a&b": "1"}),
        json!({"a b": "1"}),
    ] {
        invalid(BodyEncoding::FormUrlEncoded, body);
    }
}

#[test]
fn oauth_redacts_object_keys_and_previously_rotated_tokens_and_rejects_bad_tokens() {
    let (listener, mut exec) = endpoint();
    let record = OAuth2TokenRecord {
        token_url: format!("{}/token", exec.loopback_override.as_ref().unwrap()),
        client_id: "fixture-client".into(),
        client_secret: None,
        refresh_token: "rt_before_rotation".into(),
        access_token: Some("at_old_expired".into()),
        expires_at: Some(Utc::now() - Duration::minutes(5)),
        scope: None,
        resource: None,
    };
    exec.oauth2 = Some(Arc::new(
        OAuth2CredentialManager::new(record, true, None).unwrap(),
    ));
    let replies = vec![
        json!({"access_token":"at_fresh_token","refresh_token":"rt_after_rotation","expires_in":3600}),
        json!({
            "at_fresh_token": "value_key_echo",
            "old_rt": "rt_before_rotation",
            "old_at": "at_old_expired",
            "ok": true
        }),
    ];
    let (_, result) = exchange(
        listener,
        exec,
        operation(BodyEncoding::Json),
        json!({}),
        replies,
    );
    let rendered = result.to_string();
    for secret in [
        "at_fresh_token",
        "rt_after_rotation",
        "rt_before_rotation",
        "at_old_expired",
    ] {
        assert!(!rendered.contains(secret), "leaked {secret} in {rendered}");
    }
    assert_eq!(result[REDACTED_MARKER], json!("value_key_echo"));
    assert_eq!(result["old_rt"], json!(REDACTED_MARKER));
    assert_eq!(result["old_at"], json!(REDACTED_MARKER));

    // Rejects non-positive expires_in and header-unsafe access_token.
    for bad_reply in [
        json!({"access_token": "at_ok", "expires_in": 0}),
        json!({"access_token": "at_ok", "expires_in": -60}),
        json!({"access_token": "bad token with space", "expires_in": 3600}),
        json!({"access_token": "non\u{00A0}ascii", "expires_in": 3600}),
    ] {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let _ = respond(&listener, bad_reply).await;
            });
            let mgr = OAuth2CredentialManager::new(
                OAuth2TokenRecord {
                    token_url: format!("http://{addr}/token"),
                    client_id: "cid".into(),
                    client_secret: None,
                    refresh_token: "rt_1".into(),
                    access_token: None,
                    expires_at: None,
                    scope: None,
                    resource: None,
                },
                true,
                None,
            )
            .unwrap();
            assert!(mgr.access_token(Utc::now()).await.is_err());
            srv.await.unwrap();
        });
    }
}

#[test]
fn oauth_reloads_concurrent_vault_rotation_without_hitting_idp_or_wedging() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let reloaded_record = OAuth2TokenRecord {
            token_url: "http://127.0.0.1:9/token".into(),
            client_id: "cid".into(),
            client_secret: None,
            refresh_token: "rt_v2".into(),
            access_token: Some("at_from_peer_process".into()),
            expires_at: Some(Utc::now() + Duration::hours(1)),
            scope: None,
            resource: None,
        };
        let reloads = Arc::new(AtomicUsize::new(0));
        let reloads_bg = reloads.clone();
        let rec_bg = reloaded_record.clone();
        let mgr = OAuth2CredentialManager::new(
            OAuth2TokenRecord {
                token_url: "http://127.0.0.1:9/token".into(),
                client_id: "cid".into(),
                client_secret: None,
                refresh_token: "rt_v1".into(),
                access_token: None,
                expires_at: None,
                scope: None,
                resource: None,
            },
            true,
            None,
        )
        .unwrap()
        .with_coordination(
            Some(Box::new(move || {
                reloads_bg.fetch_add(1, Ordering::SeqCst);
                Ok(Some(rec_bg.clone()))
            })),
            None,
        );

        let tok = mgr.access_token(Utc::now()).await.unwrap();
        assert_eq!(tok.expose(), "at_from_peer_process");
        assert_eq!(reloads.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn delete_204_no_content_succeeds_cleanly() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            sock.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let _ = sock.shutdown().await;
        });
        let mut exec = HttpPackExecutor::new(
            ORIGIN,
            AuthPlacement::BearerHeader,
            SecretString::new("synthetic".into()),
        );
        exec.loopback_override = Some(format!("http://{addr}"));
        let mut op = operation(BodyEncoding::Json);
        op.method = "DELETE".into();
        let res = tokio::task::spawn_blocking(move || exec.execute(&op, RESOURCE, &json!({})))
            .await
            .unwrap()
            .unwrap();
        srv.await.unwrap();
        assert_eq!(res, Value::Null);
    });
}

#[test]
fn pinned_body_satisfies_required_and_spend_when_body_omitted() {
    let mut s = server(|op| {
        op.required_body_fields.push("currency".into());
        op.spend_field = Some("cents".into());
        op.pinned_body.insert("currency".into(), json!("USD"));
        op.pinned_body.insert("cents".into(), json!(250));
    });
    let line = r#"{"jsonrpc":"2.0","id":9,"method":"tools/preflight","params":{"name":"fixture.submit","arguments":{"resource":"fixture"}}}"#;
    let reply = rpc(&mut s, line);
    assert_eq!(reply["result"]["allowed"], json!(true));
    assert_eq!(reply["result"]["estimated_spend_cents"], json!(250));
}

#[test]
fn malformed_form_body_does_not_claim_quota_and_jsonrpc_ids_validated() {
    use casemate_mcp::{QuotaClaimRequest, QuotaGate};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountGate(Arc<AtomicUsize>);
    impl QuotaGate for CountGate {
        fn claim(&self, _req: &QuotaClaimRequest<'_>) -> Result<(), McpError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let claims = Arc::new(AtomicUsize::new(0));
    let mut s = server(|op| {
        op.body_encoding = BodyEncoding::FormUrlEncoded;
    });
    s.quota_gate = Some(Box::new(CountGate(claims.clone())));

    let bad_call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fixture.submit","arguments":{"resource":"fixture","body":{"items":[]}}}}"#;
    let reply = rpc(&mut s, bad_call);
    assert_eq!(reply["error"]["code"], json!(-32602));
    assert_eq!(claims.load(Ordering::SeqCst), 0, "malformed body must not burn quota");

    // Notification WITH an `id` is a request, not silently dropped.
    let notif_with_id = r#"{"jsonrpc":"2.0","id":1,"method":"notifications/initialized"}"#;
    assert_eq!(rpc(&mut s, notif_with_id)["error"]["code"], json!(-32601));

    // Fractional / non-integer JSON-RPC numeric IDs are rejected.
    let float_id = r#"{"jsonrpc":"2.0","id":1.5,"method":"initialize"}"#;
    assert_eq!(rpc(&mut s, float_id)["error"]["code"], json!(-32600));
}

#[test]
fn pinned_command_blocks_attached_bundled_eval_flags_and_allows_python_uppercase_e() {
    let make = |exe: &str, args: &[&str]| PinnedCommandSpec {
        executable: exe.into(),
        args: args.iter().map(|s| (*s).to_owned()).collect(),
        cwd: std::env::current_dir().unwrap(),
        env_allowlist: vec![],
        explicit_root_disclosed_opt_in: true,
    };

    for (exe, args) in [
        ("python3", &["-cimport os"][..]),
        ("python3", &["-Ic", "print(1)"][..]),
        ("python3.12", &["-c", "print(1)"][..]),
        ("node", &["--eval=1+1"][..]),
        ("node", &["-p", "process.env"][..]),
        ("node", &["--require", "evil.js"][..]),
        ("perl", &["-E", "say 1"][..]),
        ("ruby", &["-eputs 1"][..]),
        ("wsl.exe", &["echo", "hi"][..]),
    ] {
        assert!(
            matches!(
                validate_pinned_command(&make(exe, args)),
                Err(McpError::InterpreterBlocked(_))
            ),
            "expected InterpreterBlocked for {exe} {args:?}"
        );
    }

    // Legitimate interpreter options and script arguments must NOT be false-blocked.
    for (exe, args) in [
        ("python3", &["-E", "script.py"][..]),
        ("python3", &["-Wonce", "script.py"][..]),
        ("python3", &["-W", "once", "script.py"][..]),
        ("python3", &["script.py", "-config", "-c"][..]),
        ("node", &["app.js", "--eval", "-e"][..]),
        ("perl", &["-I/usr/local/lib/ext", "script.pl"][..]),
    ] {
        validate_pinned_command(&make(exe, args))
            .unwrap_or_else(|e| panic!("unexpected block for {exe} {args:?}: {e}"));
    }

    // Eval flag AFTER an option taking an operand MUST still be blocked.
    assert!(matches!(
        validate_pinned_command(&make("python3", &["-W", "once", "-c", "print(1)"])),
        Err(McpError::InterpreterBlocked(_))
    ));
    assert!(matches!(
        validate_pinned_command(&make("deno", &["eval", "console.log(1)"])),
        Err(McpError::InterpreterBlocked(_))
    ));
}
