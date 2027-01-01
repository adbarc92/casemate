//! Disk storage for an ordered, single-writer receipt journal.
//! Verify loaded receipts with `casemate_lease::verify_receipt_chain` and
//! an independently retained checkpoint before relying on them.

use crate::{write_atomic, McpError};
use casemate_core::{canonical_json_bytes, parse_json_no_duplicates};
use casemate_lease::{ActionReceipt, ReceiptCheckpoint};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

pub struct PersistentReceiptStore;

fn canonical(record: &impl serde::Serialize) -> Result<Vec<u8>, McpError> {
    canonical_json_bytes(&serde_json::to_value(record)?)
        .map_err(|_| McpError::InvalidRequest("invalid journal record".into()))
}

impl PersistentReceiptStore {
    pub fn append_to_file(path: &Path, receipt: &ActionReceipt) -> Result<(), McpError> {
        let mut line = canonical(receipt)?;
        line.push(b'\n');
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        file.write_all(&line)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    }

    pub fn load_from_file(path: &Path) -> Result<Vec<ActionReceipt>, McpError> {
        let mut reader = BufReader::new(File::open(path)?);
        let mut receipts = Vec::new();
        let mut line = String::new();
        while reader.read_line(&mut line)? != 0 {
            // The terminal newline is part of every append, including the last.
            if !line.ends_with('\n') {
                return Err(McpError::InvalidRequest("incomplete receipt line".into()));
            }
            let val = parse_json_no_duplicates(&line)
                .map_err(|_| McpError::InvalidRequest("invalid or duplicate-key receipt JSON".into()))?;
            receipts.push(serde_json::from_value(val)?);
            line.clear();
        }
        Ok(receipts)
    }

    pub fn write_checkpoint(path: &Path, checkpoint: &ReceiptCheckpoint) -> Result<(), McpError> {
        write_atomic(path, &canonical(checkpoint)?)?;
        Ok(())
    }

    pub fn load_checkpoint(path: &Path) -> Result<ReceiptCheckpoint, McpError> {
        let text = fs::read_to_string(path)?;
        let val = parse_json_no_duplicates(&text)
            .map_err(|_| McpError::InvalidRequest("invalid or duplicate-key checkpoint JSON".into()))?;
        Ok(serde_json::from_value(val)?)
    }
}

#[cfg(test)]
mod tests {
    use super::PersistentReceiptStore as Store;
    use casemate_lease::{
        verify_receipt_chain, ActionDecision, CustodyContract, LeaseError, ReceiptEntry,
        ReceiptJournal,
    };
    use ed25519_dalek::SigningKey;
    use std::fs;

    #[test]
    fn signed_round_trip_detects_lost_records_and_torn_writes() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        fs::create_dir(&dir).unwrap();
        let path = dir.join("actions.jsonl");
        let pin = dir.join("checkpoint.json");
        let key = SigningKey::from_bytes(&[7; 32]);
        let verifier = key.verifying_key();
        let mut journal = ReceiptJournal::new(key);
        let entry = ReceiptEntry {
            lease_id: "lease".into(),
            delegation_depth: 0,
            operation: "github.pr.read".into(),
            resource: "acme/widget".into(),
            contract: CustodyContract::Brokered,
            decision: ActionDecision::Allowed,
            outcome: "ok".into(),
            policy_version: "1".into(),
            request_digest: crate::audit::digest(b"request"),
            response_digest: crate::audit::digest(b"response"),
            flow_labels: vec![],
        };
        Store::append_to_file(&path, &journal.append(entry.clone())).unwrap();
        let first_len = path.metadata().unwrap().len();
        Store::write_checkpoint(&pin, &journal.checkpoint()).unwrap();
        Store::append_to_file(&path, &journal.append(entry)).unwrap();
        Store::write_checkpoint(&pin, &journal.checkpoint()).unwrap();

        let loaded = Store::load_from_file(&path).unwrap();
        let checkpoint = Store::load_checkpoint(&pin).unwrap();
        assert_eq!(loaded, journal.receipts());
        verify_receipt_chain(&loaded, &verifier, Some(&checkpoint)).unwrap();

        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(first_len).unwrap();
        let prefix = Store::load_from_file(&path).unwrap();
        assert!(matches!(
            verify_receipt_chain(&prefix, &verifier, Some(&checkpoint)),
            Err(LeaseError::CheckpointMismatch)
        ));
        file.set_len(first_len - 1).unwrap();
        assert!(Store::load_from_file(&path).is_err());
        drop(file);
        fs::remove_dir_all(dir).unwrap();
    }
}
