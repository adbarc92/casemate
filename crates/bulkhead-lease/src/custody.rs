//! Platform boundaries for key custody and interactive approval.
use crate::{encoding, ApprovalDigest, LeaseError};
use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use rand::{rngs::OsRng, RngCore};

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
        Self { service_name: "bulkhead", principal: r"NT SERVICE\bulkhead" }
    }
}
