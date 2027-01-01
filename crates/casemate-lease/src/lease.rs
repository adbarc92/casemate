use crate::{encoding, CallWindowQuota, LeaseError, LeaseSpec, OperationRule, MAX_WINDOW_SECS};
use chrono::{DateTime, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDigest {
    pub canonical_text: String,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttenuationParams {
    pub actor_id: String,
    pub allowed_operations: Option<Vec<String>>,
    pub allowed_resources: Option<Vec<String>>,
    pub max_calls_cap: Option<u32>,
    pub expires_at_cap: Option<DateTime<Utc>>,
    pub delegable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_calls_per_window_cap: Option<CallWindowQuota>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_spend_cents_cap: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttenuationBlock {
    pub attenuator_pubkey_b64: String,
    pub next_holder_pubkey_b64: String,
    pub prev_digest_hex: String,
    pub allowed_operations: Option<Vec<String>>,
    pub allowed_resources: Option<Vec<String>>,
    pub max_calls_cap: Option<u32>,
    pub expires_at_cap: Option<DateTime<Utc>>,
    pub delegable: bool,
    pub actor_id: String,
    pub signature_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_calls_per_window_cap: Option<CallWindowQuota>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_spend_cents_cap: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedLease {
    pub spec: LeaseSpec,
    pub issuer_pubkey_b64: String,
    pub root_holder_pubkey_b64: String,
    pub root_signature_b64: String,
    pub attenuations: Vec<AttenuationBlock>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveLease {
    spec: LeaseSpec,
    holder: VerifyingKey,
    delegation_depth: u8,
}

impl EffectiveLease {
    pub fn spec(&self) -> &LeaseSpec {
        &self.spec
    }

    pub fn holder(&self) -> &VerifyingKey {
        &self.holder
    }

    pub fn delegation_depth(&self) -> u8 {
        self.delegation_depth
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDecision {
    Allow,
    RequireStepUp { digest_sha256: String },
}

pub struct LeaseEvaluator {
    effective: EffectiveLease,
    remaining: BTreeMap<String, u32>,
}

pub fn render_approval_digest(spec: &LeaseSpec) -> ApprovalDigest {
    let val = serde_json::to_value(spec).expect("serializable lease spec");
    let bytes = casemate_core::canonical_json_bytes(&val).expect("serializable lease spec");
    let canonical_text = String::from_utf8(bytes.clone()).expect("canonical json is utf-8");
    let sha256_hex = encoding::sha256(&bytes);
    ApprovalDigest {
        canonical_text,
        sha256_hex,
    }
}

fn validate_window(w: CallWindowQuota) -> Result<(), LeaseError> {
    if w.limit == 0 || w.window_secs == 0 || w.window_secs > MAX_WINDOW_SECS {
        return Err(LeaseError::InvalidLease("invalid max_calls_per_window"));
    }
    Ok(())
}

fn validate_spend_cap(cents: u64) -> Result<(), LeaseError> {
    if cents == 0 || cents > i64::MAX as u64 {
        return Err(LeaseError::InvalidLease("invalid max_spend_cents"));
    }
    Ok(())
}

fn validate_spec(spec: &LeaseSpec) -> Result<(), LeaseError> {
    if spec.lease_id.trim().is_empty()
        || spec.principal.trim().is_empty()
        || spec.policy_version.trim().is_empty()
        || spec.lease_id.chars().any(char::is_control)
        || spec.principal.chars().any(char::is_control)
        || spec.policy_version.chars().any(char::is_control)
    {
        return Err(LeaseError::InvalidLease("empty or invalid metadata field"));
    }
    if spec.expires_at <= spec.issued_at {
        return Err(LeaseError::InvalidLease("expires_at must be after issued_at"));
    }
    if spec.rules.is_empty() {
        return Err(LeaseError::InvalidLease("rules must not be empty"));
    }
    let mut ops = BTreeSet::new();
    for rule in &spec.rules {
        if rule.operation.trim().is_empty()
            || rule.operation.chars().any(char::is_control)
            || rule.resources.is_empty()
            || rule.max_calls == 0
        {
            return Err(LeaseError::InvalidLease("invalid operation rule"));
        }
        let mut seen_res = BTreeSet::new();
        for res in &rule.resources {
            if res.trim().is_empty()
                || res.chars().any(char::is_control)
                || !seen_res.insert(res.as_str())
            {
                return Err(LeaseError::InvalidLease("invalid or duplicate resource"));
            }
        }
        if let Some(w) = rule.max_calls_per_window {
            validate_window(w)?;
        }
        if let Some(s) = rule.max_spend_cents {
            validate_spend_cap(s)?;
        }
        if !ops.insert(rule.operation.as_str()) {
            return Err(LeaseError::InvalidLease("duplicate operation rule"));
        }
    }
    Ok(())
}

fn root_signing_bytes(
    spec: &LeaseSpec,
    issuer_pubkey_b64: &str,
    root_holder_pubkey_b64: &str,
) -> Vec<u8> {
    encoding::canonical(&json!({
        "domain": "casemate.lease.root.v2",
        "issuer_pubkey_b64": issuer_pubkey_b64,
        "root_holder_pubkey_b64": root_holder_pubkey_b64,
        "spec": spec,
    }))
}

fn block_signing_bytes(block: &AttenuationBlock) -> Vec<u8> {
    encoding::canonical(&json!({
        "domain": "casemate.lease.attenuation.v2",
        "block": encoding::unsigned(block),
    }))
}

fn apply_attenuation(
    current: &LeaseSpec,
    block: &AttenuationBlock,
    depth: usize,
) -> Result<LeaseSpec, LeaseError> {
    if !current.delegable || depth > current.max_delegation_depth as usize {
        return Err(LeaseError::DelegationDenied);
    }
    if block.actor_id.trim().is_empty() {
        return Err(LeaseError::InvalidLease("empty actor_id"));
    }
    if block.delegable && !current.delegable {
        return Err(LeaseError::Widening("delegable"));
    }

    let effective_expires = match block.expires_at_cap {
        Some(cap) => {
            if cap > current.expires_at {
                return Err(LeaseError::Widening("expires_at"));
            }
            if cap <= current.issued_at {
                return Err(LeaseError::InvalidLease("expires_at_cap before issued_at"));
            }
            cap
        }
        None => current.expires_at,
    };

    let current_ops: BTreeSet<&str> = current.rules.iter().map(|r| r.operation.as_str()).collect();
    let allowed_ops: Option<BTreeSet<&str>> = match &block.allowed_operations {
        Some(ops) => {
            if ops.is_empty() {
                return Err(LeaseError::InvalidLease("empty allowed_operations"));
            }
            let mut set = BTreeSet::new();
            for op in ops {
                if !current_ops.contains(op.as_str()) {
                    return Err(LeaseError::Widening("operations"));
                }
                set.insert(op.as_str());
            }
            Some(set)
        }
        None => None,
    };

    let all_current_resources: BTreeSet<&str> = current
        .rules
        .iter()
        .flat_map(|r| r.resources.iter().map(String::as_str))
        .collect();
    let allowed_res: Option<BTreeSet<&str>> = match &block.allowed_resources {
        Some(res) => {
            if res.is_empty() {
                return Err(LeaseError::InvalidLease("empty allowed_resources"));
            }
            let mut set = BTreeSet::new();
            for r in res {
                if !all_current_resources.contains(r.as_str()) {
                    return Err(LeaseError::Widening("resources"));
                }
                set.insert(r.as_str());
            }
            Some(set)
        }
        None => None,
    };

    let mut next_rules: Vec<OperationRule> = Vec::new();
    for rule in &current.rules {
        if let Some(ops) = &allowed_ops {
            if !ops.contains(rule.operation.as_str()) {
                continue;
            }
        }
        let resources: Vec<String> = match &allowed_res {
            Some(res_set) => rule
                .resources
                .iter()
                .filter(|r| res_set.contains(r.as_str()))
                .cloned()
                .collect(),
            None => rule.resources.clone(),
        };
        if resources.is_empty() {
            continue;
        }
        let max_calls = match block.max_calls_cap {
            Some(cap) => {
                if cap == 0 {
                    return Err(LeaseError::InvalidLease("max_calls_cap must be > 0"));
                }
                if cap > rule.max_calls {
                    return Err(LeaseError::Widening("max_calls"));
                }
                cap
            }
            None => rule.max_calls,
        };
        let max_calls_per_window = match (rule.max_calls_per_window, block.max_calls_per_window_cap) {
            (parent, Some(cap)) => {
                validate_window(cap)?;
                if let Some(p) = parent {
                    if cap.limit > p.limit || cap.window_secs < p.window_secs {
                        return Err(LeaseError::Widening("max_calls_per_window"));
                    }
                }
                Some(cap)
            }
            (parent, None) => parent,
        };
        let max_spend_cents = match (rule.max_spend_cents, block.max_spend_cents_cap) {
            (parent, Some(cap)) => {
                validate_spend_cap(cap)?;
                if let Some(p) = parent {
                    if cap > p {
                        return Err(LeaseError::Widening("max_spend_cents"));
                    }
                }
                Some(cap)
            }
            (parent, None) => parent,
        };
        next_rules.push(OperationRule {
            operation: rule.operation.clone(),
            resources,
            max_calls,
            step_up: rule.step_up,
            risk_class: rule.risk_class,
            max_calls_per_window,
            max_spend_cents,
        });
    }

    if next_rules.is_empty() {
        return Err(LeaseError::InvalidLease("attenuation leaves no rules"));
    }

    Ok(LeaseSpec {
        lease_id: current.lease_id.clone(),
        principal: current.principal.clone(),
        issued_at: current.issued_at,
        expires_at: effective_expires,
        policy_version: current.policy_version.clone(),
        contract: current.contract,
        delegable: block.delegable,
        max_delegation_depth: current.max_delegation_depth,
        rules: next_rules,
    })
}

impl SignedLease {
    pub fn issue_root(
        spec: LeaseSpec,
        owner_signing_key: &SigningKey,
        root_holder_verifying_key: &VerifyingKey,
    ) -> Result<Self, LeaseError> {
        validate_spec(&spec)?;
        if owner_signing_key.verifying_key().is_weak() || root_holder_verifying_key.is_weak() {
            return Err(LeaseError::InvalidSignature);
        }
        let issuer_pubkey_b64 = encoding::public_key(&owner_signing_key.verifying_key());
        let root_holder_pubkey_b64 = encoding::public_key(root_holder_verifying_key);
        let msg = root_signing_bytes(&spec, &issuer_pubkey_b64, &root_holder_pubkey_b64);
        let root_signature_b64 = encoding::sign(owner_signing_key, &msg);
        Ok(Self {
            spec,
            issuer_pubkey_b64,
            root_holder_pubkey_b64,
            root_signature_b64,
            attenuations: Vec::new(),
        })
    }

    pub fn attenuate(
        &self,
        attenuator_signing_key: &SigningKey,
        next_holder_verifying_key: &VerifyingKey,
        params: AttenuationParams,
    ) -> Result<Self, LeaseError> {
        if attenuator_signing_key.verifying_key().is_weak() || next_holder_verifying_key.is_weak() {
            return Err(LeaseError::InvalidSignature);
        }
        let expected_holder_b64 = self
            .attenuations
            .last()
            .map(|b| b.next_holder_pubkey_b64.as_str())
            .unwrap_or(self.root_holder_pubkey_b64.as_str());
        let attenuator_pubkey_b64 = encoding::public_key(&attenuator_signing_key.verifying_key());
        if attenuator_pubkey_b64 != expected_holder_b64 {
            return Err(LeaseError::InvalidSignature);
        }

        let prev_digest_hex = match self.attenuations.last() {
            Some(prev) => encoding::sha256(&encoding::canonical(&serde_json::to_value(prev).expect("block json"))),
            None => encoding::sha256(&root_signing_bytes(
                &self.spec,
                &self.issuer_pubkey_b64,
                &self.root_holder_pubkey_b64,
            )),
        };

        // Recompute current effective spec to validate narrowing before signing.
        let mut current = self.spec.clone();
        for (i, b) in self.attenuations.iter().enumerate() {
            current = apply_attenuation(&current, b, i + 1)?;
        }

        let mut block = AttenuationBlock {
            attenuator_pubkey_b64,
            next_holder_pubkey_b64: encoding::public_key(next_holder_verifying_key),
            prev_digest_hex,
            allowed_operations: params.allowed_operations,
            allowed_resources: params.allowed_resources,
            max_calls_cap: params.max_calls_cap,
            expires_at_cap: params.expires_at_cap,
            delegable: params.delegable,
            actor_id: params.actor_id,
            signature_b64: String::new(),
            max_calls_per_window_cap: params.max_calls_per_window_cap,
            max_spend_cents_cap: params.max_spend_cents_cap,
        };
        apply_attenuation(&current, &block, self.attenuations.len() + 1)?;
        let msg = block_signing_bytes(&block);
        block.signature_b64 = encoding::sign(attenuator_signing_key, &msg);

        let mut next = self.clone();
        next.attenuations.push(block);
        Ok(next)
    }

    pub fn verify(
        &self,
        trusted_owner_verifying_key: &VerifyingKey,
        now: DateTime<Utc>,
    ) -> Result<EffectiveLease, LeaseError> {
        validate_spec(&self.spec)?;
        if trusted_owner_verifying_key.is_weak() {
            return Err(LeaseError::InvalidSignature);
        }
        let expected_owner_b64 = encoding::public_key(trusted_owner_verifying_key);
        if self.issuer_pubkey_b64 != expected_owner_b64 {
            return Err(LeaseError::InvalidSignature);
        }
        let root_msg = root_signing_bytes(
            &self.spec,
            &self.issuer_pubkey_b64,
            &self.root_holder_pubkey_b64,
        );
        encoding::verify(trusted_owner_verifying_key, &root_msg, &self.root_signature_b64)?;

        let mut current_holder = encoding::parse_key(&self.root_holder_pubkey_b64)?;
        let mut current_spec = self.spec.clone();
        let mut expected_prev_digest = encoding::sha256(&root_msg);

        for (idx, block) in self.attenuations.iter().enumerate() {
            let expected_attenuator_b64 = encoding::public_key(&current_holder);
            if block.attenuator_pubkey_b64 != expected_attenuator_b64 {
                return Err(LeaseError::InvalidSignature);
            }
            if block.prev_digest_hex != expected_prev_digest {
                return Err(LeaseError::InvalidSignature);
            }
            let block_msg = block_signing_bytes(block);
            encoding::verify(&current_holder, &block_msg, &block.signature_b64)?;
            current_spec = apply_attenuation(&current_spec, block, idx + 1)?;
            current_holder = encoding::parse_key(&block.next_holder_pubkey_b64)?;
            expected_prev_digest =
                encoding::sha256(&encoding::canonical(&serde_json::to_value(block).expect("block json")));
        }

        if now < current_spec.issued_at {
            return Err(LeaseError::NotYetValid);
        }
        if now >= current_spec.expires_at {
            return Err(LeaseError::Expired);
        }

        Ok(EffectiveLease {
            spec: current_spec,
            holder: current_holder,
            delegation_depth: self.attenuations.len() as u8,
        })
    }
}

impl LeaseEvaluator {
    pub fn new(effective: EffectiveLease) -> Self {
        let mut remaining = BTreeMap::new();
        for rule in &effective.spec.rules {
            remaining.insert(rule.operation.clone(), rule.max_calls);
        }
        Self {
            effective,
            remaining,
        }
    }

    pub fn effective(&self) -> &EffectiveLease {
        &self.effective
    }

    /// Evaluates lease time bounds, operation/resource allowlist, remaining local budget, and
    /// step-up requirement without decrementing the local budget.
    pub fn check_policy(
        &self,
        operation: &str,
        resource: &str,
        now: DateTime<Utc>,
    ) -> Result<AuthDecision, LeaseError> {
        if now < self.effective.spec.issued_at {
            return Err(LeaseError::NotYetValid);
        }
        if now >= self.effective.spec.expires_at {
            return Err(LeaseError::Expired);
        }
        let rule = self
            .effective
            .spec
            .rules
            .iter()
            .find(|r| r.operation == operation)
            .ok_or(LeaseError::Denied)?;
        if !rule.resources.iter().any(|r| r == resource) {
            return Err(LeaseError::Denied);
        }
        let rem = self
            .remaining
            .get(operation)
            .ok_or(LeaseError::Denied)?;
        if *rem == 0 {
            return Err(LeaseError::BudgetExhausted);
        }
        if rule.step_up {
            let digest = encoding::sha256(&encoding::canonical(&json!({
                "lease_id": self.effective.spec.lease_id,
                "operation": operation,
                "resource": resource,
                "policy_version": self.effective.spec.policy_version,
            })));
            Ok(AuthDecision::RequireStepUp {
                digest_sha256: digest,
            })
        } else {
            Ok(AuthDecision::Allow)
        }
    }

    pub fn authorize(
        &mut self,
        operation: &str,
        resource: &str,
        now: DateTime<Utc>,
    ) -> Result<AuthDecision, LeaseError> {
        let decision = self.check_policy(operation, resource, now)?;
        let rem = self
            .remaining
            .get_mut(operation)
            .ok_or(LeaseError::Denied)?;
        *rem -= 1;
        Ok(decision)
    }
}

/// Thread-safe wrapper for concurrent agent tool invocations sharing one Action Lease.
/// Enforces atomic budget accounting under high parallelism (zero TOCTOU race leaks).
#[derive(Clone)]
pub struct ConcurrentLeaseEvaluator {
    inner: std::sync::Arc<std::sync::Mutex<LeaseEvaluator>>,
}

impl ConcurrentLeaseEvaluator {
    pub fn new(effective: EffectiveLease) -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::Mutex::new(LeaseEvaluator::new(effective))),
        }
    }

    pub fn authorize(
        &self,
        operation: &str,
        resource: &str,
        now: DateTime<Utc>,
    ) -> Result<AuthDecision, LeaseError> {
        let mut guard = self.inner.lock().map_err(|_| LeaseError::Custody)?;
        guard.authorize(operation, resource, now)
    }

    pub fn remaining_budget(&self, operation: &str) -> Option<u32> {
        let guard = self.inner.lock().ok()?;
        guard.remaining.get(operation).copied()
    }
}
