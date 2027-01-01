//! Platform boundaries for key custody and interactive approval.
use crate::{encoding, ApprovalDigest, LeaseError};
use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MAX_STEP_UP_TTL_SECS: i64 = 3600;
const MAX_STEP_UP_CLOCK_SKEW_SECS: i64 = 30;
const STEP_UP_DOMAIN: &[u8] = b"casemate:stepup:v1\0";

/// Returns true iff `hex` is a strict 64-character lowercase SHA-256 hex digest.
pub fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepUpApprovalPayload {
    pub jti: String,
    pub digest_sha256: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedStepUpApproval {
    pub payload: StepUpApprovalPayload,
    pub signature_b64: String,
}

impl SignedStepUpApproval {
    fn signing_bytes(payload: &StepUpApprovalPayload) -> Vec<u8> {
        let value = serde_json::to_value(payload).expect("serializable step-up payload");
        let mut bytes = Vec::with_capacity(STEP_UP_DOMAIN.len() + 192);
        bytes.extend_from_slice(STEP_UP_DOMAIN);
        bytes.extend_from_slice(&encoding::canonical(&value));
        bytes
    }

    pub fn sign(
        digest_sha256: impl Into<String>,
        owner_key: &SigningKey,
        ttl_secs: i64,
        now: DateTime<Utc>,
    ) -> Result<Self, LeaseError> {
        let digest_sha256 = digest_sha256.into();
        if !is_valid_sha256_hex(&digest_sha256)
            || ttl_secs <= 0
            || ttl_secs > MAX_STEP_UP_TTL_SECS
        {
            return Err(LeaseError::InvalidLease("invalid step-up approval parameters"));
        }
        let expires_at = now
            .checked_add_signed(Duration::seconds(ttl_secs))
            .ok_or(LeaseError::InvalidLease("step-up approval timestamp overflow"))?;
        let payload = StepUpApprovalPayload {
            jti: Uuid::new_v4().to_string(),
            digest_sha256,
            issued_at: now,
            expires_at,
        };
        let signature_b64 = encoding::sign(owner_key, &Self::signing_bytes(&payload));
        Ok(Self {
            payload,
            signature_b64,
        })
    }

    pub fn verify(
        &self,
        owner_pubkey: &VerifyingKey,
        expected_digest: &ApprovalDigest,
        now: DateTime<Utc>,
    ) -> Result<(), LeaseError> {
        if owner_pubkey.is_weak() {
            return Err(LeaseError::InvalidSignature);
        }
        if self.payload.jti.trim().is_empty() || self.payload.jti.len() > 128 {
            return Err(LeaseError::InvalidLease("invalid step-up jti"));
        }
        if !is_valid_sha256_hex(&self.payload.digest_sha256)
            || !is_valid_sha256_hex(&expected_digest.sha256_hex)
            || encoding::sha256(expected_digest.canonical_text.as_bytes())
                != expected_digest.sha256_hex
            || self.payload.digest_sha256 != expected_digest.sha256_hex
        {
            return Err(LeaseError::Denied);
        }
        let ttl = self.payload.expires_at - self.payload.issued_at;
        if ttl <= Duration::zero() || ttl > Duration::seconds(MAX_STEP_UP_TTL_SECS) {
            return Err(LeaseError::InvalidLease("invalid step-up ttl"));
        }
        if self.payload.issued_at.signed_duration_since(now)
            > Duration::seconds(MAX_STEP_UP_CLOCK_SKEW_SECS)
        {
            return Err(LeaseError::NotYetValid);
        }
        if now >= self.payload.expires_at {
            return Err(LeaseError::Expired);
        }
        encoding::verify(
            owner_pubkey,
            &Self::signing_bytes(&self.payload),
            &self.signature_b64,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssuranceLevel {
    DedicatedServicePrincipal,
    SameUidFallback,
}

pub trait CustodyBackend {
    fn assurance_level(&self) -> AssuranceLevel;
    fn platform_label(&self) -> &'static str;
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, LeaseError>;
    fn unseal(&self, ciphertext: &[u8]) -> Result<Vec<u8>, LeaseError>;
}

pub trait ApprovalVerifier {
    fn verify_approval(&self, digest: &ApprovalDigest) -> Result<bool, LeaseError>;
}

/// Caller-managed encryption key. This provides no isolation from other
/// processes with access to the same user's key material.
pub struct SameUidCustody {
    cipher: Aes256Gcm,
}

impl SameUidCustody {
    /// Use a dedicated random key and retain it separately from sealed data.
    pub fn new(key: [u8; 32]) -> Self {
        Self { cipher: Aes256Gcm::new(&key.into()) }
    }
}

const NONCE_BYTES: usize = 12;

impl CustodyBackend for SameUidCustody {
    fn assurance_level(&self) -> AssuranceLevel { AssuranceLevel::SameUidFallback }

    fn platform_label(&self) -> &'static str { "same-uid-fallback" }

    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, LeaseError> {
        let mut nonce = [0; NONCE_BYTES];
        OsRng.try_fill_bytes(&mut nonce).map_err(|_| LeaseError::Custody)?;
        let mut sealed = nonce.to_vec();
        sealed.extend(self.cipher.encrypt(&Nonce::from(nonce), plaintext).map_err(|_|LeaseError::Custody)?);
        Ok(sealed)
    }

    fn unseal(&self, ciphertext: &[u8]) -> Result<Vec<u8>, LeaseError> {
        let (nonce, data) = ciphertext.split_at_checked(NONCE_BYTES).ok_or(LeaseError::Custody)?;
        self.cipher.decrypt(Nonce::from_slice(nonce),data).map_err(|_|LeaseError::Custody)
    }
}

/// Test double only. No human interaction or identity verification.
pub struct DeterministicTestApprover {
    approve: bool,
}

impl DeterministicTestApprover {
    pub fn new(approve: bool) -> Self { Self { approve } }
}

impl ApprovalVerifier for DeterministicTestApprover {
    fn verify_approval(&self, digest: &ApprovalDigest) -> Result<bool, LeaseError> {
        Ok(self.approve && encoding::sha256(digest.canonical_text.as_bytes()) == digest.sha256_hex)
    }
}

/// Deployment metadata only. A service host must establish the principal
/// and connect the approval companion in the interactive user session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsServiceDescriptor {
    pub service_name: &'static str,
    pub principal: &'static str,
}

impl Default for WindowsServiceDescriptor {
    fn default() -> Self {
        Self { service_name: "casemate", principal: r"NT SERVICE\casemate" }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    fn sample_digest() -> ApprovalDigest {
        let canonical_text =
            r#"{"lease_id":"lease-1","operation":"cf.deploy","policy_version":"2.5","resource":"cf-worker:acc/app"}"#
                .to_string();
        let sha256_hex = encoding::sha256(canonical_text.as_bytes());
        ApprovalDigest {
            canonical_text,
            sha256_hex,
        }
    }

    #[test]
    fn signed_step_up_approval_verifies_and_rejects_forgery_expiry_and_mismatch() {
        let owner = SigningKey::generate(&mut OsRng);
        let other = SigningKey::generate(&mut OsRng);
        let now = Utc::now();
        let digest = sample_digest();

        let approval = SignedStepUpApproval::sign(&digest.sha256_hex, &owner, 300, now).unwrap();
        approval
            .verify(&owner.verifying_key(), &digest, now)
            .expect("valid step-up approval must verify");

        // Wrong signer key rejected.
        assert!(approval
            .verify(&other.verifying_key(), &digest, now)
            .is_err());

        // Expired approval rejected.
        assert!(matches!(
            approval.verify(&owner.verifying_key(), &digest, now + Duration::seconds(301)),
            Err(LeaseError::Expired)
        ));

        // Future-dated beyond skew rejected.
        assert!(matches!(
            approval.verify(&owner.verifying_key(), &digest, now - Duration::seconds(60)),
            Err(LeaseError::NotYetValid)
        ));

        // Mismatched digest rejected.
        let mut wrong_digest = digest.clone();
        wrong_digest.canonical_text.push(' ');
        wrong_digest.sha256_hex = encoding::sha256(wrong_digest.canonical_text.as_bytes());
        assert!(matches!(
            approval.verify(&owner.verifying_key(), &wrong_digest, now),
            Err(LeaseError::Denied)
        ));

        // Invalid TTL or non-hex digest rejected at sign time.
        assert!(SignedStepUpApproval::sign(&digest.sha256_hex, &owner, 0, now).is_err());
        assert!(
            SignedStepUpApproval::sign(&digest.sha256_hex, &owner, MAX_STEP_UP_TTL_SECS + 1, now)
                .is_err()
        );
        assert!(SignedStepUpApproval::sign("not-a-sha256", &owner, 60, now).is_err());
    }
}
