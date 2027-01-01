use casemate_lease::{ActionDecision, LeaseEvaluator, ReceiptEntry};
use sha2::{Digest, Sha256};

pub(crate) fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Keep caller-controlled identifiers out of receipts unless bound by policy.
/// The request digest still identifies the precise denied request.
pub(crate) fn entry(
    evaluator: &LeaseEvaluator,
    operation: &str,
    resource: &str,
    request_digest: String,
) -> ReceiptEntry {
    let effective = evaluator.effective();
    let spec = effective.spec();
    let rule = spec.rules.iter().find(|r| r.operation == operation);
    let bound_resource = rule.and_then(|r| r.resources.iter().find(|s| s.as_str() == resource));
    ReceiptEntry {
        lease_id: spec.lease_id.clone(),
        delegation_depth: effective.delegation_depth(),
        operation: rule.map_or_else(|| "[unlisted]".into(), |r| r.operation.clone()),
        resource: bound_resource.cloned().unwrap_or_else(|| "[unlisted]".into()),
        contract: spec.contract,
        decision: ActionDecision::Denied,
        outcome: "denied".into(),
        policy_version: spec.policy_version.clone(),
        request_digest,
        response_digest: digest(b""),
        flow_labels: vec![],
    }
}
