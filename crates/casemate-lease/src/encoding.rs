//! Shared wire encoding for the closed set of protocol records.
use crate::LeaseError;
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest,Sha256};

// Protocol records have string keys and only JSON-compatible scalar values.
pub(crate) fn canonical(value: &Value) -> Vec<u8> {
    casemate_core::canonical_json_bytes(value).expect("protocol values are finite JSON")
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn public_key(key: &VerifyingKey) -> String {
    STANDARD.encode(key.as_bytes())
}

pub(crate) fn parse_key(encoded: &str) -> Result<VerifyingKey,LeaseError> {
    let bytes = STANDARD.decode(encoded).map_err(|_|LeaseError::InvalidSignature)?;
    let key = VerifyingKey::try_from(bytes.as_slice()).map_err(|_|LeaseError::InvalidSignature)?;
    if key.is_weak() {
        return Err(LeaseError::InvalidSignature);
    }
    Ok(key)
}

pub(crate) fn sign(key: &SigningKey, message: &[u8]) -> String {
    STANDARD.encode(key.sign(message).to_bytes())
}

pub(crate) fn verify(key: &VerifyingKey, message: &[u8], signature: &str) -> Result<(),LeaseError> {
    let bytes = STANDARD.decode(signature).map_err(|_|LeaseError::InvalidSignature)?;
    let signature = Signature::from_slice(&bytes).map_err(|_|LeaseError::InvalidSignature)?;
    key.verify_strict(message,&signature).map_err(|_|LeaseError::InvalidSignature)
}

/// Include every wire field except the signature itself.
pub(crate) fn unsigned(record: &impl Serialize) -> Value {
    let mut value = serde_json::to_value(record).expect("serializable protocol record");
    value.as_object_mut().expect("record object").remove("signature_b64").expect("signature field");
    value
}
