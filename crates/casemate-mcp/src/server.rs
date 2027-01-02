pub use crate::canary::{inspect_canaries, CanaryGuard, InMemoryCanaryGuard};
use crate::{audit, McpError};
use casemate_core::{canonical_json_bytes, parse_json_no_duplicates};
use casemate_guard::Redactor;
use casemate_lease::{
    ActionDecision, ApprovalDigest, ApprovalVerifier, AuthDecision, CallWindowQuota,
    CustodyContract, FlowLabel, LeaseEvaluator, ReceiptJournal,
};
use casemate_packs::{project_response_json, CapabilityPack, PackError, PackOperation};
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use std::io::{BufRead, Read, Write};

/// Implementations must pin the owner-bound origin and resolve targets within
/// the authorized resource. The params object contains no resource selector.
pub trait PackExecutor {
    fn execute(&self, op: &PackOperation, resource: &str, args: &Value) -> Result<Value, McpError>;
}

/// Host kill-switch gate evaluated on every `tools/call` before lease authorization
/// or upstream execution.
pub trait KillSwitchGate {
    fn check_operation(&self, op: &PackOperation, now: DateTime<Utc>) -> Result<(), McpError>;
}

/// Durable quota & cumulative spend claim evaluated atomically before upstream execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaClaimRequest<'a> {
    pub lease_id: &'a str,
    pub operation: &'a str,
    pub resource: &'a str,
    pub max_calls: u32,
    pub max_calls_per_window: Option<CallWindowQuota>,
    pub max_spend_cents: Option<u64>,
    pub spend_cents: u64,
    pub now: DateTime<Utc>,
}

/// Durable cross-process quota and spend ledger gate.
pub trait QuotaGate {
    fn claim(&self, req: &QuotaClaimRequest<'_>) -> Result<(), McpError>;
    /// Non-mutating check used by `tools/preflight` to verify durable quota availability.
    fn check_available(&self, _req: &QuotaClaimRequest<'_>) -> Result<(), McpError> {
        Ok(())
    }
}

pub struct McpServer<E: PackExecutor, A: ApprovalVerifier> {
    pub pack: CapabilityPack,
    pub evaluator: LeaseEvaluator,
    pub journal: ReceiptJournal,
    pub executor: E,
    pub approver: A,
    pub redactor: Option<Redactor>,
    pub kill_switch: Option<Box<dyn KillSwitchGate>>,
    pub quota_gate: Option<Box<dyn QuotaGate>>,
    pub canary_guard: Option<Box<dyn CanaryGuard>>,
}

fn rpc_error(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

fn invalid_params() -> McpError {
    McpError::InvalidRequest("invalid tool parameters".into())
}

/// Maximum JSON-RPC line size accepted over stdio (1 MiB) to prevent OOM DoS.
pub const MAX_JSONRPC_LINE_BYTES: usize = 1024 * 1024;

/// Drain bytes up to and including the next `\n` (or EOF) using O(1) memory,
/// propagating underlying I/O errors instead of silently resuming mid-frame.
fn drain_until_newline<R: BufRead>(reader: &mut R) -> Result<(), McpError> {
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(());
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            return Ok(());
        }
        let len = available.len();
        reader.consume(len);
    }
}

impl<E: PackExecutor, A: ApprovalVerifier> McpServer<E, A> {
    pub fn serve_stdio<R: BufRead, W: Write>(
        &mut self,
        reader: R,
        writer: W,
    ) -> Result<(), McpError> {
        self.serve_stdio_with_receipt_hook(reader, writer, |_, _| Ok(()))
    }

    /// Serve JSON-RPC 2.0 over stdio, invoking `on_receipt` synchronously for every newly
    /// appended receipt BEFORE writing the corresponding JSON-RPC response line to `writer`.
    pub fn serve_stdio_with_receipt_hook<R, W, F>(
        &mut self,
        mut reader: R,
        mut writer: W,
        mut on_receipt: F,
    ) -> Result<(), McpError>
    where
        R: BufRead,
        W: Write,
        F: FnMut(&casemate_lease::ActionReceipt, &ReceiptJournal) -> Result<(), McpError>,
    {
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let mut limited = (&mut reader).take((MAX_JSONRPC_LINE_BYTES + 1) as u64);
            let n = limited.read_until(b'\n', &mut buf)?;
            if n == 0 {
                break;
            }
            if buf.len() > MAX_JSONRPC_LINE_BYTES {
                // Drain remainder of oversized line in O(1) memory so framing stays synchronized.
                if !buf.ends_with(b"\n") {
                    drain_until_newline(&mut reader)?;
                }
                let err =
                    rpc_error(&Value::Null, -32600, "Request exceeds 1 MiB limit").to_string();
                writeln!(writer, "{err}")?;
                writer.flush()?;
                continue;
            }
            let Ok(line) = std::str::from_utf8(&buf) else {
                let err = rpc_error(&Value::Null, -32700, "Invalid UTF-8").to_string();
                writeln!(writer, "{err}")?;
                writer.flush()?;
                continue;
            };
            let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
            if trimmed.is_empty() {
                continue;
            }
            let prev_len = self.journal.receipts().len();
            let reply = self.handle_jsonrpc_line(trimmed, Utc::now());
            for idx in prev_len..self.journal.receipts().len() {
                on_receipt(&self.journal.receipts()[idx], &self.journal)?;
            }
            if let Some(reply) = reply {
                writeln!(writer, "{reply}")?;
                writer.flush()?;
            }
        }
        Ok(())
    }

    pub fn handle_jsonrpc_line(&mut self, line: &str, now: DateTime<Utc>) -> Option<String> {
        let Ok(request) = parse_json_no_duplicates(line) else {
            return Some(rpc_error(&Value::Null, -32700, "Parse error").to_string());
        };
        let id = &request["id"];
        let method = request["method"].as_str();
        let valid_id = id.is_null() || id.is_string() || id.is_i64() || id.is_u64();
        if request["jsonrpc"] != "2.0" || method.is_none() || !valid_id {
            return Some(rpc_error(&Value::Null, -32600, "Invalid Request").to_string());
        }
        // True JSON-RPC notifications omit `id`. Never execute an unacknowledged tool invocation.
        request.get("id")?;
        let result = match method {
            Some("initialize") => Ok(json!({
                "protocolVersion":"2024-11-05",
                "serverInfo":{"name":"casemate","version":env!("CARGO_PKG_VERSION")},
                "capabilities":{"tools":{}}
            })),
            Some("tools/list") => Ok(self.list()),
            Some("tools/preflight") => self.preflight(&request["params"], now),
            Some("tools/call") => self.call(&request["params"],now),
            _ => return Some(rpc_error(id,-32601,"Method not found").to_string()),
        };
        // Never serialize a provider's error or arbitrary caller text.
        let reply = match result {
            Ok(value) => json!({"jsonrpc":"2.0","id":id,"result":value}),
            Err(McpError::InvalidRequest(_)) => rpc_error(id,-32602,"Invalid params"),
            Err(McpError::StepUpRequired{digest_sha256}) => {
                let mut reply=rpc_error(id,-32001,"Step-up approval required");
                reply["error"]["data"]=json!({"digest_sha256":digest_sha256});
                reply
            }
            Err(McpError::Pack(PackError::CapabilityUrlBlocked)) =>
                rpc_error(id,-32002,"Capability URL blocked"),
            Err(McpError::KillSwitchActive) =>
                rpc_error(id,-32003,"Kill switch active"),
            Err(McpError::QuotaExceeded(_)) =>
                rpc_error(id,-32004,"Quota or spend limit exceeded"),
            Err(McpError::CanaryRevoked) =>
                rpc_error(id,-32005,"Canary token tripped; lease revoked"),
            Err(_) => rpc_error(id,-32000,"Operation denied"),
        };
        Some(reply.to_string())
    }

    fn list(&self) -> Value {
        let spec = self.evaluator.effective().spec();
        let tools: Vec<_> = self.pack.operations.iter()
            .filter(|op| spec.contract == CustodyContract::Brokered &&
                !op.denied_by_default && spec.rules.iter().any(|r| r.operation == op.id))
            .map(|op| {
                let mut properties = Map::new();
                for name in &op.allowed_params {
                    properties.insert(name.clone(),json!({}));
                }
                properties.insert("resource".into(),json!({"type":"string"}));
                json!({"name":op.id,"inputSchema":{"type":"object","properties":properties,
                    "required":["resource"],"additionalProperties":false}})
            }).collect();
        json!({"tools":tools})
    }

    fn preflight(&self, params: &Value, now: DateTime<Utc>) -> Result<Value, McpError> {
        let deny = |code: &str| {
            Ok(json!({
                "allowed": false,
                "step_up_required": false,
                "digest_sha256": Value::Null,
                "estimated_spend_cents": 0,
                "denial_code": code,
            }))
        };

        if let Some(guard) = &self.canary_guard {
            let lease_id = &self.evaluator.effective().spec().lease_id;
            if guard.check_revoked(lease_id).unwrap_or(true) {
                return deny("canary_revoked");
            }
        }
        let name = params["name"].as_str().ok_or_else(invalid_params)?;
        let arguments = &params["arguments"];
        let resource = arguments["resource"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(invalid_params)?;

        let Some(op) = self.pack.operation(name).filter(|op| !op.denied_by_default) else {
            return deny("unavailable_tool");
        };
        if self.evaluator.effective().spec().contract != CustodyContract::Brokered {
            return deny("contract_not_brokered");
        }
        if let Some(gate) = &self.kill_switch {
            if gate.check_operation(op, now).is_err() {
                return deny("kill_switch_active");
            }
        }
        let args = match tool_args(op, resource, arguments) {
            Ok(a) => a,
            Err(McpError::InvalidRequest(_)) => return deny("invalid_params"),
            Err(_) => return deny("resource_or_prefix_denied"),
        };
        let spend_cents = match crate::http_executor::validate_request_inputs(op, &args) {
            Ok(s) => s,
            Err(McpError::InvalidRequest(_)) => return deny("invalid_body"),
            Err(_) => return deny("body_policy_denied"),
        };
        let spec = self.evaluator.effective().spec();
        let Some(rule) = spec.rule(name) else {
            return deny("operation_not_in_lease");
        };
        if rule.max_spend_cents.is_some() && op.spend_field.is_none() {
            return deny("missing_spend_field");
        }
        if (rule.max_calls_per_window.is_some() || rule.max_spend_cents.is_some())
            && self.quota_gate.is_none()
        {
            return deny("quota_gate_required");
        }
        let auth = match self.evaluator.check_policy(name, resource, now) {
            Ok(decision) => decision,
            Err(casemate_lease::LeaseError::BudgetExhausted) => return deny("budget_exhausted"),
            Err(casemate_lease::LeaseError::Expired) => return deny("lease_expired"),
            Err(casemate_lease::LeaseError::NotYetValid) => return deny("lease_not_yet_valid"),
            Err(_) => return deny("lease_denied"),
        };
        if let Some(gate) = &self.quota_gate {
            let check_req = QuotaClaimRequest {
                lease_id: &spec.lease_id,
                operation: name,
                resource,
                max_calls: rule.max_calls,
                max_calls_per_window: rule.max_calls_per_window,
                max_spend_cents: rule.max_spend_cents,
                spend_cents,
                now,
            };
            match gate.check_available(&check_req) {
                Ok(()) => {}
                Err(McpError::QuotaExceeded(_)) => return deny("quota_exceeded"),
                Err(_) => return deny("quota_check_failed"),
            }
        }
        if op.step_up || matches!(auth, AuthDecision::RequireStepUp { .. }) {
            let bytes = canonical_json_bytes(&json!({
                "lease_id": spec.lease_id,
                "operation": name,
                "resource": resource,
                "policy_version": spec.policy_version,
            }))
            .map_err(|_| invalid_params())?;
            let sha256_hex = match auth {
                AuthDecision::RequireStepUp { digest_sha256 } => digest_sha256,
                AuthDecision::Allow => audit::digest(&bytes),
            };
            return Ok(json!({
                "allowed": false,
                "step_up_required": true,
                "digest_sha256": sha256_hex,
                "estimated_spend_cents": spend_cents,
                "denial_code": "step_up_required",
            }));
        }
        Ok(json!({
            "allowed": true,
            "step_up_required": false,
            "digest_sha256": Value::Null,
            "estimated_spend_cents": spend_cents,
            "denial_code": Value::Null,
        }))
    }

    fn call(&mut self, params: &Value, now: DateTime<Utc>) -> Result<Value,McpError> {
        let name = params["name"].as_str();
        let arguments = &params["arguments"];
        let resource = arguments["resource"].as_str().filter(|s| !s.is_empty());
        let request = canonical_json_bytes(params).map_err(|_|invalid_params())?;
        let mut entry = audit::entry(
            &self.evaluator,
            name.unwrap_or_default(),
            resource.unwrap_or_default(),
            audit::digest(&request),
        );
        // Inspect the entire envelope before validation, including unknown tool names.
        if let Some(guard) = &self.canary_guard {
            let inspection = match guard.check_revoked(&entry.lease_id) {
                Ok(false) => guard.inspect_and_revoke(&entry.lease_id, params, now),
                _ => Err(McpError::CanaryRevoked),
            };
            if !matches!(&inspection, Ok(hits) if hits.is_empty()) {
                if inspection.is_ok() {
                    entry.outcome = "canary_tripped".into();
                    entry.flow_labels.push(FlowLabel::Untrusted("canary_stray_in".into()));
                } else {
                    entry.outcome = "canary_revoked".into();
                }
                self.journal.append(entry);
                return Err(McpError::CanaryRevoked);
            }
        }
        let name = name.ok_or_else(invalid_params)?;
        let resource = resource.ok_or_else(invalid_params)?;
        let (decision,projected) = match self.execute(name,resource,arguments,now) {
            Ok(value) => value,
            Err(err) => {
                self.journal.append(entry);
                return Err(err);
            }
        };
        let text = projected.to_string();
        entry.decision = decision;
        entry.outcome = "ok".into();
        entry.response_digest = audit::digest(text.as_bytes());
        let receipt = self.journal.append(entry);
        Ok(json!({
            "content":[{"type":"text","text":text}],
            "isError":false,
            "receipt_id":receipt.receipt_id,
            "receipt_signature_b64":receipt.signature_b64,
            "receipt":receipt
        }))
    }

    fn execute(&mut self, name: &str, resource: &str, arguments: &Value, now: DateTime<Utc>)
        -> Result<(ActionDecision,Value),McpError> {
        let op = self.pack.operation(name)
            .filter(|op| !op.denied_by_default)
            .ok_or_else(||McpError::OperationDenied("unavailable tool".into()))?;
        if self.evaluator.effective().spec().contract != CustodyContract::Brokered {
            return Err(McpError::OperationDenied("requires Brokered".into()));
        }
        if let Some(gate) = &self.kill_switch {
            gate.check_operation(op, now)?;
        }
        let args = tool_args(op, resource, arguments)?;
        let spend_cents = crate::http_executor::validate_request_inputs(op, &args)?;
        let (lease_id, max_calls, max_calls_per_window, max_spend_cents) = {
            let spec = self.evaluator.effective().spec();
            let rule = spec
                .rule(name)
                .ok_or_else(|| McpError::OperationDenied("operation not in lease".into()))?;
            if rule.max_spend_cents.is_some() && op.spend_field.is_none() {
                return Err(McpError::OperationDenied(
                    "lease requires spend_field on pack operation".into(),
                ));
            }
            if (rule.max_calls_per_window.is_some() || rule.max_spend_cents.is_some())
                && self.quota_gate.is_none()
            {
                return Err(McpError::OperationDenied(
                    "durable quota gate required for windowed or spend-capped lease".into(),
                ));
            }
            (
                spec.lease_id.clone(),
                rule.max_calls,
                rule.max_calls_per_window,
                rule.max_spend_cents,
            )
        };
        let auth = self.evaluator.check_policy(name, resource, now)?;
        let decision = if op.step_up || matches!(auth,AuthDecision::RequireStepUp{..}) {
            // Mirror LeaseEvaluator::authorize. Only signed policy fields and
            // the exact resource it accepted may appear in approval text.
            let spec = self.evaluator.effective().spec();
            let bytes = canonical_json_bytes(&json!({
                "lease_id":spec.lease_id,"operation":name,"resource":resource,
                "policy_version":spec.policy_version,
            })).map_err(|_|invalid_params())?;
            let sha256_hex = match auth {
                AuthDecision::RequireStepUp{digest_sha256} => digest_sha256,
                AuthDecision::Allow => audit::digest(&bytes),
            };
            let digest = ApprovalDigest {
                canonical_text: String::from_utf8(bytes).map_err(|_|invalid_params())?,
                sha256_hex,
            };
            if !self.approver.verify_approval(&digest)? {
                return Err(McpError::StepUpRequired{digest_sha256:digest.sha256_hex});
            }
            ActionDecision::StepUpApproved
        } else {
            ActionDecision::Allowed
        };
        if let Some(gate) = &self.quota_gate {
            gate.claim(&QuotaClaimRequest {
                lease_id: &lease_id,
                operation: name,
                resource,
                max_calls,
                max_calls_per_window,
                max_spend_cents,
                spend_cents,
                now,
            })?;
        }
        // Commit local budget only after step-up and durable quota reservation succeed.
        let _ = self.evaluator.authorize(name, resource, now)?;
        let raw = self.executor.execute(op,resource,&args)
            .map_err(|_|McpError::OperationDenied("execution failed".into()))?;
        let projected = project_response_json(&raw,&op.response_projection,op.deny_capability_urls,self.redactor.as_ref())?;
        Ok((decision,projected.value))
    }
}

fn tool_args(op: &PackOperation,resource: &str,arguments: &Value) -> Result<Value,McpError> {
    let mut args=arguments.as_object().ok_or_else(invalid_params)?.clone();
    args.remove("resource");
    // Accept a params envelope as well as the flat MCP schema, never both.
    if !op.allowed_params.iter().any(|p|p=="params") {
        if let Some(inner)=args.remove("params") {
            if !args.is_empty() {return Err(invalid_params());}
            args=inner.as_object().ok_or_else(invalid_params)?.clone();
        }
    }
    if args.keys().any(|k| k=="resource" || !op.allowed_params.contains(k)) {
        return Err(invalid_params());
    }
    let obj = Value::Object(args);
    crate::http_executor::enforce_resource_and_prefixes(op, resource, &obj)?;
    Ok(obj)
}
