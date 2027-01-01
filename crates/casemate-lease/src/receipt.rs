//! Signed, hash-linked action records with independently retainable checkpoints.
use crate::{encoding, CustodyContract, FlowLabel, LeaseError};
use chrono::{DateTime,Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize,Serialize};
use serde_json::json;
use uuid::Uuid;

#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum ActionDecision {
    Allowed,
    StepUpApproved,
    Denied,
}

/// Broker-supplied action facts. Keep raw requests, responses and credentials out.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ReceiptEntry {
    pub lease_id: String,
    pub delegation_depth: u8,
    pub operation: String,
    pub resource: String,
    pub contract: CustodyContract,
    pub decision: ActionDecision,
    pub outcome: String,
    pub policy_version: String,
    pub request_digest: String,
    pub response_digest: String,
    pub flow_labels: Vec<FlowLabel>,
}

#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionReceipt {
    pub seq: u64,
    pub prev_hash: String,
    pub receipt_id: String,
    pub lease_id: String,
    pub delegation_depth: u8,
    pub operation: String,
    pub resource: String,
    pub contract: CustodyContract,
    pub decision: ActionDecision,
    pub outcome: String,
    pub policy_version: String,
    pub request_digest: String,
    pub response_digest: String,
    pub flow_labels: Vec<FlowLabel>,
    pub timestamp: DateTime<Utc>,
    pub signature_b64: String,
}

#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptCheckpoint {
    pub seq: u64,
    pub head_hash: String,
    pub timestamp: DateTime<Utc>,
    pub signature_b64: String,
}

impl ActionReceipt {
    fn message(&self) -> Vec<u8> {
        encoding::canonical(&json!({"domain":"casemate.receipt.v2","receipt":encoding::unsigned(self)}))
    }

    fn hash(&self) -> String {
        casemate_core::canonical_sha256_hex(self).expect("serializable signed receipt")
    }
}

impl ReceiptCheckpoint {
    fn message(&self) -> Vec<u8> {
        encoding::canonical(&json!({"domain":"casemate.checkpoint.v2","checkpoint":encoding::unsigned(self)}))
    }
}

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub struct ReceiptJournal {
    key: SigningKey,
    receipts: Vec<ActionReceipt>,
    head_hash: String,
    initial_len: usize,
}

impl ReceiptJournal {
    pub fn new(key: SigningKey) -> Self {
        Self { key, receipts: Vec::new(), head_hash: GENESIS.into(), initial_len: 0 }
    }

    pub fn resume(key: SigningKey, existing: Vec<ActionReceipt>) -> Result<Self, LeaseError> {
        verify_receipt_chain(&existing, &key.verifying_key(), None)?;
        let head_hash = existing
            .last()
            .map(ActionReceipt::hash)
            .unwrap_or_else(|| GENESIS.into());
        let initial_len = existing.len();
        Ok(Self {
            key,
            receipts: existing,
            head_hash,
            initial_len,
        })
    }

    pub fn append(&mut self, entry: ReceiptEntry) -> ActionReceipt {
        let mut receipt = ActionReceipt {
            seq: self.receipts.len() as u64 + 1,
            prev_hash: self.head_hash.clone(),
            receipt_id: Uuid::new_v4().to_string(),
            lease_id: entry.lease_id,
            delegation_depth: entry.delegation_depth,
            operation: entry.operation,
            resource: entry.resource,
            contract: entry.contract,
            decision: entry.decision,
            outcome: entry.outcome,
            policy_version: entry.policy_version,
            request_digest: entry.request_digest,
            response_digest: entry.response_digest,
            flow_labels: entry.flow_labels,
            timestamp: Utc::now(),
            signature_b64: String::new(),
        };
        receipt.signature_b64 = encoding::sign(&self.key,&receipt.message());
        self.head_hash = receipt.hash();
        self.receipts.push(receipt.clone());
        receipt
    }

    pub fn checkpoint(&self) -> ReceiptCheckpoint {
        let mut checkpoint = ReceiptCheckpoint {
            seq: self.receipts.len() as u64,
            head_hash: self.head_hash.clone(),
            timestamp: Utc::now(),
            signature_b64: String::new(),
        };
        checkpoint.signature_b64 = encoding::sign(&self.key,&checkpoint.message());
        checkpoint
    }

    pub fn receipts(&self) -> &[ActionReceipt] { &self.receipts }

    pub fn new_receipts(&self) -> &[ActionReceipt] { &self.receipts[self.initial_len..] }
}

/// A checkpoint authenticates a prefix. Keep the latest checkpoint independently
/// to detect deletion of the tail up to that sequence number.
pub fn verify_receipt_chain(receipts: &[ActionReceipt], daemon_verifying_key: &VerifyingKey, checkpoint: Option<&ReceiptCheckpoint>) -> Result<(), LeaseError> {
    if let Some(pin) = checkpoint {
        encoding::verify(daemon_verifying_key,&pin.message(),&pin.signature_b64)?;
        if pin.seq > receipts.len() as u64 || (pin.seq == 0 && pin.head_hash != GENESIS) {
            return Err(LeaseError::CheckpointMismatch);
        }
    }
    let mut head = GENESIS.to_owned();
    for (index, receipt) in receipts.iter().enumerate() {
        let seq = index as u64 + 1;
        if receipt.seq != seq || receipt.prev_hash != head {
            return Err(LeaseError::BrokenChain(seq));
        }
        encoding::verify(daemon_verifying_key,&receipt.message(),&receipt.signature_b64)?;
        head = receipt.hash();
        if checkpoint.is_some_and(|pin| pin.seq == seq && pin.head_hash != head) {
            return Err(LeaseError::CheckpointMismatch);
        }
    }
    Ok(())
}
