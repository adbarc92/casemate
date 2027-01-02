use super::*;
use casemate_core::SecretString;
use casemate_guard::{Redactor, REDACTED_MARKER};
use casemate_lease::*;
use casemate_packs::{builtin_github_pack, PackOperation};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::{cell::Cell, fs, path::PathBuf};

const REPO: &str = "acme/widget";
const READ: &str = "github.pr.read";
const REVIEW: &str = "github.pr.review.submit";
const LOGS: &str = "github.actions.logs.download";
const ROLE: &str = "arn:aws:iam::123456789012:role/demo";
const STS: &str = "aws.sts.assume_role";
const SECRET: &str = "sample-secret-183";

fn key(n: u8) -> SigningKey { SigningKey::from_bytes(&[n;32]) }

fn evaluator(now: DateTime<Utc>, contract: CustodyContract, rules: &[(&str,&str,bool)]) -> LeaseEvaluator {
    let spec = LeaseSpec {
        lease_id: "job-7".into(), principal: "alice".into(), issued_at: now - Duration::minutes(1),
        expires_at: now + Duration::hours(1), policy_version: "v2".into(), contract,
        delegable: false, max_delegation_depth: 0,
        rules: rules.iter().map(|&(operation,resource,step_up)| OperationRule {
            operation: operation.into(), resources: vec![resource.into()], max_calls: 2, step_up,
            risk_class: if step_up { RiskClass::ExternalVisible } else { RiskClass::ReadOnly },
            max_calls_per_window: None, max_spend_cents: None,
        }).collect(),
    };
    let signed = SignedLease::issue_root(spec,&key(1),&key(2).verifying_key()).unwrap();
    LeaseEvaluator::new(signed.verify(&key(1).verifying_key(),now).unwrap())
}

fn check_chain(journal: &ReceiptJournal, decisions: &[ActionDecision]) {
    let receipts = journal.receipts();
    assert_eq!(receipts.iter().map(|r|r.decision).collect::<Vec<_>>(),decisions);
    assert!(!serde_json::to_string(receipts).unwrap().contains(SECRET));
    verify_receipt_chain(receipts,&key(3).verifying_key(),Some(&journal.checkpoint())).unwrap();
}

struct Github(Cell<usize>);
impl PackExecutor for Github {
    fn execute(&self, op: &PackOperation, resource: &str, args: &Value) -> Result<Value,McpError> {
        assert_eq!(resource, REPO);
        self.0.set(self.0.get()+1);
        match op.id.as_str() {
            READ if args["pull_number"] == 13 => Ok(json!({"title":"https://example.org/?X-Amz-Signature=private"})),
            READ if args["pull_number"] == 14 => Err(McpError::InvalidRequest(SECRET.into())),
            READ => Ok(json!({"number":args["pull_number"],"title":SECRET,"user":{"login":"alice","token":SECRET},"extra":"omit"})),
            REVIEW => Ok(json!({"id":9,"state":"APPROVED","body":SECRET})),
            _ => panic!("unexpected execution"),
        }
    }
}

type Server = McpServer<Github,DeterministicTestApprover>;
fn server(now: DateTime<Utc>, approve: bool) -> Server {
    McpServer {
        pack: builtin_github_pack(),
        evaluator: evaluator(now,CustodyContract::Brokered,&[(READ,REPO,false),(REVIEW,REPO,true),(LOGS,REPO,false)]),
        journal: ReceiptJournal::new(key(3)), executor: Github(Cell::new(0)),
        approver: DeterministicTestApprover::new(approve),
        redactor: Some(Redactor::from_secrets(&[&SecretString::new(SECRET.into())])),
        kill_switch: None,
        quota_gate: None,
        canary_guard: None,
    }
}

fn call(server: &mut Server, now: DateTime<Utc>, name: &str, arguments: Value) -> Value {
    let req=json!({"jsonrpc":"2.0","method":"tools/call","id":"req","params":{"name":name,"arguments":arguments}});
    let line=server.handle_jsonrpc_line(&req.to_string(),now).unwrap();
    assert!(!line.contains(SECRET));
    let reply: Value=serde_json::from_str(&line).unwrap();
    assert_eq!(reply["id"],"req");
    reply
}

#[test]
fn canary_guard_revokes_all_owners_and_the_active_lease() {
    let issuer = CanaryIssuer::new(CanaryKey::generate());
    let hex = issuer.mint("owner-1", CanaryStyle::Hex).unwrap().token;
    let uuid = issuer.mint("owner-2", CanaryStyle::Uuid).unwrap().token;
    let guard = InMemoryCanaryGuard::new(issuer);
    let params = json!({(hex): [{"nested": format!("input\n{uuid}")}]});
    let hits = guard.inspect_and_revoke("active", &params, Utc::now()).unwrap();
    assert_eq!(hits.len(), 2);
    for lease in ["active", "owner-1", "owner-2"] {
        assert!(guard.check_revoked(lease).unwrap());
    }
    assert!(!guard.check_revoked("other").unwrap());
}

struct NoDownstreamChecks;

impl KillSwitchGate for NoDownstreamChecks {
    fn check_operation(&self, _: &PackOperation, _: DateTime<Utc>) -> Result<(), McpError> {
        panic!("canary denial must precede the kill switch")
    }
}

impl QuotaGate for NoDownstreamChecks {
    fn claim(&self, _: &QuotaClaimRequest<'_>) -> Result<(), McpError> {
        panic!("canary denial must not claim quota")
    }
}

#[test]
fn canary_calls_are_signed_and_denied_before_other_gates() {
    let now = Utc::now();
    let mut s = server(now, true);
    let issuer = CanaryIssuer::new(CanaryKey::generate());
    let token = issuer.mint("owner", CanaryStyle::Hex).unwrap().token;
    s.canary_guard = Some(Box::new(InMemoryCanaryGuard::new(issuer)));
    let args = json!({"resource": REPO, "pull_number": 7});
    let preflight = json!({"jsonrpc":"2.0", "id":1, "method":"tools/preflight",
        "params":{"name":READ, "arguments":args}}).to_string();
    s.kill_switch = Some(Box::new(NoDownstreamChecks));
    s.quota_gate = Some(Box::new(NoDownstreamChecks));
    let tripped = call(&mut s, now, READ, json!({"resource":REPO, "pull_number":token}));
    assert_eq!(tripped["error"], json!({
        "code":-32005, "message":"Canary token tripped; lease revoked"
    }));
    let result = s.handle_jsonrpc_line(&preflight, now).unwrap();
    let reply = serde_json::from_str::<Value>(&result).unwrap();
    assert_eq!(reply["result"]["denial_code"], "canary_revoked");
    assert_eq!(reply["result"]["allowed"], false);
    assert_eq!(call(&mut s, now, READ, args), tripped);
    assert_eq!(s.executor.0.get(), 0);
    check_chain(&s.journal, &[ActionDecision::Denied; 2]);
    let receipts = s.journal.receipts();
    assert_eq!(receipts[0].outcome, "canary_tripped");
    assert_eq!(receipts[0].flow_labels, [FlowLabel::Untrusted("canary_stray_in".into())]);
    assert_eq!(receipts[1].outcome, "canary_revoked");
    assert!(receipts[1].flow_labels.is_empty());
    assert!(!serde_json::to_string(receipts).unwrap().contains(&token));
}

#[test]
fn canary_guard_allows_clean_calls_and_preflight_never_trips() {
    let now = Utc::now();
    let mut s = server(now, true);
    let issuer = CanaryIssuer::new(CanaryKey::generate());
    let token = issuer.mint("owner", CanaryStyle::Hex).unwrap().token;
    s.canary_guard = Some(Box::new(InMemoryCanaryGuard::new(issuer)));
    let preflight = json!({
        "jsonrpc":"2.0", "id":1, "method":"tools/preflight",
        "params":{"name":READ, "arguments":{"resource":REPO, "pull_number":token}}
    });
    let reply = s.handle_jsonrpc_line(&preflight.to_string(), now).unwrap();
    assert!(!reply.contains(&token));
    assert!(s.journal.receipts().is_empty());
    assert!(!s.canary_guard.as_ref().unwrap().check_revoked("owner").unwrap());
    let result = call(&mut s, now, READ, json!({"resource":REPO, "pull_number":7}));
    assert!(result["result"].is_object());
    assert_eq!(s.executor.0.get(), 1);
    check_chain(&s.journal, &[ActionDecision::Allowed]);
}

#[test]
fn canary_guard_failures_deny_without_echoing_the_error() {
    struct BrokenGuard { fail_check: bool }
    impl CanaryGuard for BrokenGuard {
        fn check_revoked(&self, _: &str) -> Result<bool, McpError> {
            if self.fail_check {
                Err(McpError::InvalidRequest(SECRET.into()))
            } else {
                Ok(false)
            }
        }

        fn inspect_and_revoke(
            &self, _: &str, _: &Value, _: DateTime<Utc>,
        ) -> Result<Vec<VerifiedCanary>, McpError> {
            assert!(!self.fail_check);
            Err(McpError::InvalidRequest(SECRET.into()))
        }
    }

    let now = Utc::now();
    let mut s = server(now, true);
    for fail_check in [true, false] {
        s.canary_guard = Some(Box::new(BrokenGuard { fail_check }));
        if fail_check {
            let preflight = json!({"jsonrpc":"2.0","id":1,"method":"tools/preflight"});
            let result = s.handle_jsonrpc_line(&preflight.to_string(), now).unwrap();
            assert!(!result.contains(SECRET));
            let reply = serde_json::from_str::<Value>(&result).unwrap();
            assert_eq!(reply["result"]["denial_code"], "canary_revoked");
        }
        let reply = call(&mut s, now, READ, json!({"resource":REPO, "pull_number":7}));
        assert_eq!(reply["error"]["code"], -32005);
    }
    assert_eq!(s.executor.0.get(), 0);
    check_chain(&s.journal, &[ActionDecision::Denied; 2]);
    assert!(s.journal.receipts().iter().all(|r| r.outcome == "canary_revoked"));
}

#[test]
fn canary_in_tool_name_trips_even_without_arguments() {
    let now = Utc::now();
    let mut s = server(now, true);
    let issuer = CanaryIssuer::new(CanaryKey::generate());
    let token = issuer.mint("owner", CanaryStyle::Hex).unwrap().token;
    s.canary_guard = Some(Box::new(InMemoryCanaryGuard::new(issuer)));
    let reply = call(&mut s, now, &token, Value::Null);
    assert_eq!(reply["error"]["code"], -32005);
    assert!(!reply.to_string().contains(&token));
    check_chain(&s.journal, &[ActionDecision::Denied]);
    assert_eq!(s.journal.receipts()[0].operation, "[unlisted]");
    assert!(!serde_json::to_string(s.journal.receipts()).unwrap().contains(&token));
}

#[test]
fn stdio_session_lists_only_permitted_tools_and_projects_signed_results() {
    let now=Utc::now();
    let mut s=server(now,true);
    let input = r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"github.pr.read","arguments":{"resource":"acme/widget","pull_number":7}}}
"#;
    let mut output=Vec::new();
    s.serve_stdio(input.as_bytes(),&mut output).unwrap();
    let wire=String::from_utf8(output).unwrap();
    assert!(!wire.contains(SECRET));
    let replies:Vec<Value>=wire.lines().map(|l|serde_json::from_str(l).unwrap()).collect();
    assert_eq!(replies.len(),3);
    assert_eq!(replies[0]["result"],json!({"protocolVersion":"2024-11-05","serverInfo":{"name":"casemate","version":env!("CARGO_PKG_VERSION")},"capabilities":{"tools":{}}}));
    let tools=replies[1]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(),2);
    assert_eq!(tools[0]["name"],READ);
    assert_eq!(tools[1]["name"],REVIEW);
    let result=&replies[2]["result"];
    let projected:Value=serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(projected,json!({"number":7,"title":REDACTED_MARKER,"user":{"login":"alice"}}));
    let first=&s.journal.receipts()[0];
    assert_eq!(result["receipt_id"],first.receipt_id);
    assert_eq!(result["receipt_signature_b64"],first.signature_b64);
    let review=call(&mut s,now,REVIEW,json!({"resource":REPO,"params":{"event":"APPROVE","body":SECRET}}));
    assert!(review["result"]["content"][0]["text"].as_str().unwrap().contains("APPROVED"));
    assert_eq!(s.executor.0.get(),2);
    check_chain(&s.journal,&[ActionDecision::Allowed,ActionDecision::StepUpApproved]);
}

#[test]
fn denials_are_signed_without_forwarding_agent_input() {
    let now=Utc::now();
    let mut s=server(now,false);
    for (op,args) in [
        (REVIEW,json!({"resource":REPO})), (READ,json!({"resource":SECRET})),
        (LOGS,json!({"resource":REPO})), (SECRET,json!({"resource":REPO})),
        (READ,json!({"resource":REPO,"repo":"other","owner":"acme"})),
        (READ,json!({"resource":REPO,"origin":SECRET})),
        (READ,json!({"resource":REPO})),
    ] {
        let time=if args==json!({"resource":REPO}) && op==READ {now+Duration::hours(2)} else {now};
        assert!(call(&mut s,time,op,args)["error"].is_object());
    }
    assert_eq!(s.executor.0.get(),0);
    check_chain(&s.journal,&[ActionDecision::Denied;7]);
}

#[test]
fn failed_projection_and_executor_never_echo_sensitive_data_and_spend_budget() {
    let now=Utc::now();
    let mut s=server(now,true);
    for n in [13,14,15] {
        let reply=call(&mut s,now,READ,json!({"resource":REPO,"pull_number":n}));
        assert!(reply["error"].is_object());
        assert!(!reply.to_string().contains("Signature=private"));
    }
    assert_eq!(s.executor.0.get(),2);
    check_chain(&s.journal,&[ActionDecision::Denied;3]);
}

#[test]
fn malformed_lines_and_notifications_do_not_execute() {
    let now=Utc::now();
    let mut s=server(now,true);
    for (req,code) in [("{",-32700),("{}",-32600),(r#"{"jsonrpc":"2.0","method":"unknown","id":2}"#,-32601),
        (r#"{"jsonrpc":"2.0","method":"tools/call","id":2}"#,-32602)] {
        let reply:Value=serde_json::from_str(&s.handle_jsonrpc_line(req,now).unwrap()).unwrap();
        assert_eq!(reply["error"]["code"],code);
    }
    assert!(s.handle_jsonrpc_line(r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"github.pr.read","arguments":{"resource":"acme/widget"}}}"#,now).is_none());
    assert_eq!(s.executor.0.get(),0);
}

struct Minter(Cell<usize>);
impl StsMinter for Minter {
    fn mint(&self,role:&str,session:&str,duration:u32)->Result<AwsCredentialProcessOutput,McpError>{
        assert_eq!((role,session,duration),(ROLE,"job",900));
        self.0.set(self.0.get()+1);
        Ok(AwsCredentialProcessOutput{version:1,access_key_id:"test-id".into(),secret_access_key:SECRET.into(),
            session_token:"test-token".into(),expiration:"2030-01-01T00:00:00Z".into()})
    }
}

#[test]
fn credential_process_is_scoped_and_kill_switch_blocks_future_mints() {
    let now=Utc::now();
    let mut broker=AwsDerivedBroker{minter:Minter(Cell::new(0)),evaluator:evaluator(now,CustodyContract::DerivedDisclosed,&[(STS,ROLE,false)]),
        journal:ReceiptJournal::new(key(3)),kill_switch_active:false};
    let output=broker.credential_process(ROLE,"job",900,now).unwrap();
    assert_eq!(serde_json::to_value(output).unwrap(),json!({"Version":1,"AccessKeyId":"test-id","SecretAccessKey":SECRET,"SessionToken":"test-token","Expiration":"2030-01-01T00:00:00Z"}));
    assert!(broker.credential_process(SECRET,"job",900,now).is_err());
    broker.kill_switch_active=true;
    assert!(matches!(broker.credential_process(ROLE,"job",900,now),Err(McpError::KillSwitchActive)));
    broker.kill_switch_active=false;
    broker.evaluator=evaluator(now,CustodyContract::Brokered,&[(STS,ROLE,false)]);
    assert!(broker.credential_process(ROLE,"job",900,now).is_err());
    broker.evaluator=evaluator(now,CustodyContract::DerivedDisclosed,&[(STS,ROLE,true)]);
    assert!(matches!(broker.credential_process(ROLE,"job",900,now),Err(McpError::StepUpRequired{..})));
    assert_eq!(broker.minter.0.get(),1);
    use ActionDecision::*;
    check_chain(&broker.journal,&[Allowed,Denied,Denied,Denied,Denied]);
}

fn command(executable:PathBuf)->PinnedCommandSpec {
    PinnedCommandSpec{executable,args:vec![],cwd:std::env::current_dir().unwrap(),
        env_allowlist:vec!["SystemRoot".into()],explicit_root_disclosed_opt_in:true}
}

#[test]
fn refuses_shells_eval_and_implicit_root_access() {
    let mut spec=command(std::env::current_exe().unwrap());
    spec.explicit_root_disclosed_opt_in=false;
    assert!(matches!(validate_pinned_command(&spec),Err(McpError::RootDisclosedOptInRequired)));
    for (exe,arg) in [("sh","-c"),("/bin/bash",""),(r"C:\Windows\PwSh.ExE",""),("cmd.exe","/c"),("python","-c"),("python3.exe","-c"),("node","--eval"),("perl","-e"),("ruby","-e")] {
        let mut spec=command(exe.into());
        spec.args.push(arg.into());
        assert!(matches!(validate_pinned_command(&spec),Err(McpError::InterpreterBlocked(_))));
    }
}

#[test]
fn child_print() {
    if let Ok(value)=std::env::var("CASEMATE_TEST_CHILD_SECRET") {
        assert!(std::env::var_os("PATH").is_none());
        println!("stdout={value}");
        eprintln!("stderr={value}");
    }
}

#[test]
fn child_output_is_scrubbed_on_both_streams() {
    let mut spec=command(std::env::current_exe().unwrap());
    spec.args=vec!["--exact".into(),"tests::child_print".into(),"--nocapture".into()];
    let result=run_pinned_redacted(&spec,&[("CASEMATE_TEST_CHILD_SECRET".into(),SecretString::new(SECRET.into()))]).unwrap();
    assert_eq!(result.status_code,0);
    assert!(result.stdout.contains("stdout=[REDACTED]"));
    assert!(result.stderr.contains("stderr=[REDACTED]"));
    assert!(!result.stdout.contains(SECRET) && !result.stderr.contains(SECRET));
    assert_eq!(result.custody_notice,"RootDisclosed (accident-proof zero-transcript defense-in-depth only)");
}

#[test]
fn adopt_reports_names_and_posture_only() {
    let dir=std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    fs::create_dir(&dir).unwrap();
    fs::create_dir(dir.join(".cursor")).unwrap();
    assert_eq!(scan_workspace_for_secrets(&dir).unwrap().brokered_pct,0);
    fs::write(dir.join(".env"),format!("# SECRET=ignored\nexport GITHUB_TOKEN={SECRET}\nPORT=80\nAWS_ACCESS_KEY_ID={SECRET}")).unwrap();
    fs::write(dir.join(".env.local"),format!("DATABASE_URL={SECRET}\nCUSTOM_PASSWORD={SECRET}")).unwrap();
    for (file,key) in [(".cursor/mcp.json","OPENAI_API_KEY"),("claude_desktop_config.json","AWS_SECRET_ACCESS_KEY"),(".mcp.json","SLACK_BOT_TOKEN")] {
        fs::write(dir.join(file),json!({"mcpServers":{"demo":{"env":{(key):SECRET}}}}).to_string()).unwrap();
    }
    let report=scan_workspace_for_secrets(&dir).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!((report.brokered_count,report.derived_count,report.legacy_count),(3,2,2));
    assert_eq!((report.brokered_pct,report.derived_pct,report.legacy_pct),(43,29,29));
    assert!(!format!("{report:?}").contains(SECRET));
    let config:Value=serde_json::from_str(&report.suggested_mcp_config_json).unwrap();
    assert_eq!(config["mcpServers"]["casemate"],json!({"command":"casemate","args":["mcp","serve"]}));
}

#[test]
fn mcp_kill_switch_gate_blocks_dynamically_by_risk_class_and_preserves_budget() {
    use casemate_packs::PackRiskClass;
    use std::sync::{
        atomic::{AtomicU8, Ordering},
        Arc,
    };

    struct LevelGate(Arc<AtomicU8>);
    impl KillSwitchGate for LevelGate {
        fn check_operation(&self, op: &PackOperation, _now: DateTime<Utc>) -> Result<(), McpError> {
            let lvl = self.0.load(Ordering::SeqCst);
            let is_read = op.risk_class == PackRiskClass::ReadOnly
                && matches!(op.method.as_str(), "GET" | "HEAD");
            let block_level = if is_read { 2 } else { 1 };
            if lvl >= block_level {
                return Err(McpError::KillSwitchActive);
            }
            Ok(())
        }
    }

    let now = Utc::now();
    let level = Arc::new(AtomicU8::new(0));
    let mut s = server(now, true);
    s.kill_switch = Some(Box::new(LevelGate(level.clone())));

    // Level 0: read succeeds.
    let ok_read = call(&mut s, now, READ, json!({"resource": REPO, "pull_number": 7}));
    assert_eq!(ok_read["result"]["isError"], false);
    assert_eq!(s.executor.0.get(), 1);

    // Level 1: writes blocked (-32003), reads still allowed.
    level.store(1, Ordering::SeqCst);
    let blocked_write = call(&mut s, now, REVIEW, json!({"resource": REPO, "params": {"event": "APPROVE", "body": "ok"}}));
    assert_eq!(blocked_write["error"]["code"], -32003);
    assert_eq!(s.executor.0.get(), 1);
    let allowed_read = call(&mut s, now, READ, json!({"resource": REPO, "pull_number": 8}));
    assert_eq!(allowed_read["result"]["isError"], false);
    assert_eq!(s.executor.0.get(), 2);

    // Level 2: reads also blocked (-32003); does not spend budget or call executor.
    level.store(2, Ordering::SeqCst);
    let blocked_read = call(&mut s, now, READ, json!({"resource": REPO, "pull_number": 9}));
    assert_eq!(blocked_read["error"]["code"], -32003);
    assert_eq!(s.executor.0.get(), 2);

    // Lowering back to 0 allows the write (proving level-1 block did not burn its budget).
    level.store(0, Ordering::SeqCst);
    let ok_write = call(&mut s, now, REVIEW, json!({"resource": REPO, "params": {"event": "APPROVE", "body": "ok"}}));
    assert_eq!(ok_write["result"]["isError"], false);
    assert_eq!(s.executor.0.get(), 3);

    check_chain(
        &s.journal,
        &[
            ActionDecision::Allowed,
            ActionDecision::Denied,
            ActionDecision::Allowed,
            ActionDecision::Denied,
            ActionDecision::StepUpApproved,
        ],
    );
}

#[test]
fn body_predicates_spend_scaling_and_durable_quota_gate_fail_closed() {
    use casemate_packs::{CapabilityPack, PackOperation};
    use std::sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    };

    let pack = CapabilityPack::from_toml(
        r#"
id = "pred-spend-test"
version = "1.0.0"
trust_tier = "AuditedRegistry"
origin = "https://api.example.com"
auth_placement = "BearerHeader"

[[operations]]
id = "campaign.create"
method = "POST"
path_template = "/v1/campaigns"
risk_class = "ExternalVisible"
step_up = false
denied_by_default = false
allowed_params = ["body"]
response_projection = ["id"]
deny_capability_urls = true
allowed_body_fields = ["from", "status", "tags", "budget"]
required_body_fields = ["from", "status", "budget.amount_micros"]
spend_field = "budget.amount_micros"
spend_scale_div = 10000

[operations.body_predicates.from]
type = "EmailDomain"
domain = "mail.example.com"

[operations.body_predicates.status]
type = "OneOf"
values = ["PAUSED", "ACTIVE"]

[operations.body_predicates.tags]
type = "MaxArrayLen"
max = 2

[operations.body_predicates."budget.amount_micros"]
type = "IntRange"
min = 10000
max = 50000000
"#,
    )
    .unwrap();
    pack.validate("https://api.example.com").unwrap();

    struct OkExec(Cell<usize>);
    impl PackExecutor for OkExec {
        fn execute(&self, _op: &PackOperation, _resource: &str, _args: &Value) -> Result<Value, McpError> {
            self.0.set(self.0.get() + 1);
            Ok(json!({"id": "cmp_1"}))
        }
    }

    struct SpendGate {
        spent: Arc<AtomicU64>,
        cap: u64,
    }
    impl QuotaGate for SpendGate {
        fn claim(&self, req: &QuotaClaimRequest<'_>) -> Result<(), McpError> {
            let prev = self.spent.load(Ordering::SeqCst);
            let next = prev.saturating_add(req.spend_cents);
            if next > self.cap {
                return Err(McpError::QuotaExceeded("spend exceeded".into()));
            }
            self.spent.store(next, Ordering::SeqCst);
            Ok(())
        }
    }

    let now = Utc::now();
    let spec = LeaseSpec {
        lease_id: "spend-lease".into(),
        principal: "agent".into(),
        issued_at: now - Duration::minutes(1),
        expires_at: now + Duration::hours(1),
        policy_version: "v2.4".into(),
        contract: CustodyContract::Brokered,
        delegable: false,
        max_delegation_depth: 0,
        rules: vec![OperationRule {
            operation: "campaign.create".into(),
            resources: vec!["ad-account:1".into()],
            max_calls: 2,
            step_up: false,
            risk_class: RiskClass::ExternalVisible,
            max_calls_per_window: Some(CallWindowQuota {
                limit: 10,
                window_secs: 86_400,
            }),
            max_spend_cents: Some(500),
        }],
    };
    let signed = SignedLease::issue_root(spec, &key(1), &key(2).verifying_key()).unwrap();
    let eff = signed.verify(&key(1).verifying_key(), now).unwrap();

    // Missing quota_gate on a spend/window-capped lease MUST fail closed!
    let mut no_gate_srv = McpServer {
        pack: pack.clone(),
        evaluator: LeaseEvaluator::new(eff.clone()),
        journal: ReceiptJournal::new(key(3)),
        executor: OkExec(Cell::new(0)),
        approver: DeterministicTestApprover::new(false),
        redactor: None,
        kill_switch: None,
        quota_gate: None,
        canary_guard: None,
    };
    let valid_call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "campaign.create",
            "arguments": {
                "resource": "ad-account:1",
                "body": {
                    "from": "ops@mail.example.com",
                    "status": "PAUSED",
                    "tags": ["a"],
                    "budget": { "amount_micros": 2500001 }
                }
            }
        }
    });
    let r = serde_json::from_str::<Value>(
        &no_gate_srv.handle_jsonrpc_line(&valid_call.to_string(), now).unwrap(),
    )
    .unwrap();
    assert_eq!(r["error"]["code"], -32000);
    assert_eq!(no_gate_srv.executor.0.get(), 0);

    // Attach SpendGate (500 cents cap).
    let spent = Arc::new(AtomicU64::new(0));
    let mut srv = McpServer {
        pack,
        evaluator: LeaseEvaluator::new(eff),
        journal: ReceiptJournal::new(key(3)),
        executor: OkExec(Cell::new(0)),
        approver: DeterministicTestApprover::new(false),
        redactor: None,
        kill_switch: None,
        quota_gate: Some(Box::new(SpendGate {
            spent: spent.clone(),
            cap: 500,
        })),
        canary_guard: None,
    };

    // Negative predicate tests: spoofed email display name, wrong domain, bad enum, >max array, out-of-range int, float.
    for bad_body in [
        json!({"from": "Owner <ops@mail.example.com>", "status": "PAUSED", "budget": {"amount_micros": 10000}}),
        json!({"from": "ops@evil.example", "status": "PAUSED", "budget": {"amount_micros": 10000}}),
        json!({"from": "ops@mail.example.com", "status": "DELETED", "budget": {"amount_micros": 10000}}),
        json!({"from": "ops@mail.example.com", "status": "PAUSED", "tags": ["a","b","c"], "budget": {"amount_micros": 10000}}),
        json!({"from": "ops@mail.example.com", "status": "PAUSED", "budget": {"amount_micros": 99999999}}),
        json!({"from": "ops@mail.example.com", "status": "PAUSED", "budget": {"amount_micros": 10000.5}}),
        json!({"from": "ops@mail.example.com", "status": "PAUSED"}),
    ] {
        let req = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "campaign.create", "arguments": { "resource": "ad-account:1", "body": bad_body } }
        });
        let resp: Value = serde_json::from_str(&srv.handle_jsonrpc_line(&req.to_string(), now).unwrap()).unwrap();
        assert!(resp["error"].is_object(), "expected rejection for {bad_body}");
    }
    assert_eq!(srv.executor.0.get(), 0);
    assert_eq!(spent.load(Ordering::SeqCst), 0);

    // Valid call with 2,500,001 micros -> div_ceil(10_000) == 251 cents (rounds UP!).
    let ok1: Value = serde_json::from_str(&srv.handle_jsonrpc_line(&valid_call.to_string(), now).unwrap()).unwrap();
    assert_eq!(ok1["result"]["isError"], false);
    assert_eq!(spent.load(Ordering::SeqCst), 251);

    // Second identical call (251 + 251 = 502 > 500) -> blocked with -32004!
    let over: Value = serde_json::from_str(&srv.handle_jsonrpc_line(&valid_call.to_string(), now).unwrap()).unwrap();
    assert_eq!(over["error"]["code"], -32004);
    assert_eq!(srv.executor.0.get(), 1);

    // Rejected durable quota claim MUST NOT consume local call budget: a subsequent smaller call
    // (200 cents; 251 + 200 = 451 <= 500) succeeds in the SAME running McpServer process!
    let smaller_call = json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {
            "name": "campaign.create",
            "arguments": {
                "resource": "ad-account:1",
                "body": {
                    "from": "ops@mail.example.com",
                    "status": "PAUSED",
                    "budget": { "amount_micros": 2000000 }
                }
            }
        }
    });
    let ok2: Value = serde_json::from_str(&srv.handle_jsonrpc_line(&smaller_call.to_string(), now).unwrap()).unwrap();
    assert_eq!(ok2["result"]["isError"], false);
    assert_eq!(spent.load(Ordering::SeqCst), 451);
    assert_eq!(srv.executor.0.get(), 2);
}
