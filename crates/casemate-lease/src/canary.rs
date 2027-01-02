//! Stateless decoys. Encoding and format markers are public. Authentication
//! tags and verified fingerprints are compared in constant time.
use crate::LeaseError;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use serde::Serialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

mod scan;
#[cfg(test)]
mod tests;

const TOKEN: &[u8] = b"casemate.canary.token.v1\0";
const MASK: &[u8] = b"casemate.canary.mask.v1\0";
const UUID_TOKEN: &[u8] = b"casemate.canary.uuid.token.v1\0";
const UUID_MASK: &[u8] = b"casemate.canary.uuid.mask.v1\0";
const MAX_PREFIX: usize = 12;
pub const CANARY_MAX_LEN: usize = 48 + MAX_PREFIX;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CanaryKey([u8; 32]);

impl CanaryKey {
    pub fn generate() -> Self {
        let mut key = Self([0; 32]);
        OsRng.fill_bytes(&mut key.0);
        key
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self { Self(bytes) }

    pub fn from_hex(s: &str) -> Result<Self, LeaseError> {
        let mut key = Self([0; 32]);
        hex::decode_to_slice(s, &mut key.0).map_err(|_| LeaseError::InvalidCanary)?;
        Ok(key)
    }

    /// For private key-file provisioning only.
    pub fn as_bytes(&self) -> &[u8; 32] { &self.0 }

    fn mac(&self, domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0).expect("fixed HMAC key length");
        mac.update(domain);
        for part in parts { mac.update(part); }
        mac.finalize().into_bytes().into()
    }

    // Bind the literal prefix. Removing it cannot yield a valid bare token.
    fn prefixed(&self, prefix: &str) -> Result<Self, LeaseError> {
        if !(1..=MAX_PREFIX).contains(&prefix.len())
            || !prefix.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        {
            return Err(LeaseError::InvalidCanary);
        }
        Ok(Self(self.mac(b"casemate.canary.prefix.v1\0", &[prefix.as_bytes()])))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryStyle {
    Hex, Base64Url, Uuid,
    /// Literal prefix followed by 48 hex digits.
    Prefixed { prefix: String },
}

/// Deliberately no Debug. Only serialize to the intended mint recipient.
#[derive(Serialize)]
pub struct CanaryToken {
    pub token: String,
    pub lease_fingerprint_hex: String,
    pub nonce_hex: String,
    pub style: CanaryStyle,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifiedCanary {
    pub lease_fingerprint_hex: String,
    pub nonce_hex: String,
    pub style: CanaryStyle,
}

fn fingerprint(id: &str) -> [u8; 8] {
    Sha256::new().chain_update(b"casemate.canary.lease.v1\0")
        .chain_update(id.as_bytes()).finalize()[..8].try_into().unwrap()
}

pub fn lease_fingerprint_hex(lease_id: &str) -> String {
    hex::encode(fingerprint(lease_id))
}

fn mask(key: &CanaryKey, domain: &[u8], nonce: &[u8], tag: &[u8], fp: &mut [u8]) {
    let pad = key.mac(domain, &[nonce, &tag[..4]]);
    for (byte, m) in fp.iter_mut().zip(pad) { *byte ^= m; }
}

pub struct CanaryIssuer { key: CanaryKey }

impl CanaryIssuer {
    pub fn new(key: CanaryKey) -> Self { Self { key } }

    pub fn lease_fingerprint_hex(lease_id: &str) -> String {
        lease_fingerprint_hex(lease_id)
    }

    pub fn mint(&self, lease_id: &str, style: CanaryStyle) -> Result<CanaryToken, LeaseError> {
        if lease_id.trim().is_empty() { return Err(LeaseError::InvalidCanary); }
        let fp = fingerprint(lease_id);
        if style == CanaryStyle::Uuid { return Ok(self.mint_uuid(&fp[..6])); }
        let derived;
        let key = if let CanaryStyle::Prefixed { prefix } = &style {
            derived = self.key.prefixed(prefix)?;
            &derived
        } else { &self.key };
        let mut wire = [0; 24];
        wire[0] = 1;
        OsRng.fill_bytes(&mut wire[1..4]);
        let tag = key.mac(TOKEN, &[&wire[..4], &fp]);
        let mut masked = fp;
        mask(key, MASK, &wire[1..4], &tag, &mut masked);
        wire[4..12].copy_from_slice(&masked);
        wire[12..].copy_from_slice(&tag[..12]);
        let token = match &style {
            CanaryStyle::Base64Url => URL_SAFE_NO_PAD.encode(wire),
            CanaryStyle::Prefixed { prefix } => format!("{prefix}{}", hex::encode(wire)),
            _ => hex::encode(wire),
        };
        Ok(CanaryToken { token, lease_fingerprint_hex: hex::encode(fp),
            nonce_hex: hex::encode(&wire[1..4]), style })
    }

    pub fn verify(&self, candidate: &str) -> Option<VerifiedCanary> {
        if !(32..=CANARY_MAX_LEN).contains(&candidate.len()) || !candidate.is_ascii() { return None; }
        let mut wire = [0; 24];
        let derived;
        let (style, key) = match candidate.len() {
            36 => return self.verify_uuid(candidate),
            32 => {
                URL_SAFE_NO_PAD.decode_slice(candidate, &mut wire).ok()?;
                (CanaryStyle::Base64Url, &self.key)
            }
            48.. => {
                let (prefix, body) = candidate.split_at(candidate.len() - 48);
                hex::decode_to_slice(body, &mut wire).ok()?;
                if prefix.is_empty() {
                    (CanaryStyle::Hex, &self.key)
                } else {
                    derived = self.key.prefixed(prefix).ok()?;
                    (CanaryStyle::Prefixed { prefix: prefix.into() }, &derived)
                }
            }
            _ => return None,
        };
        if wire[0] != 1 { return None; }
        let nonce = &wire[1..4];
        let tag = &wire[12..];
        let mut fp = [0; 8];
        fp.copy_from_slice(&wire[4..12]);
        mask(key, MASK, nonce, tag, &mut fp);
        let expected = key.mac(TOKEN, &[&wire[..4], &fp]);
        bool::from(expected[..12].ct_eq(tag)).then(|| VerifiedCanary {
            lease_fingerprint_hex: hex::encode(fp), nonce_hex: hex::encode(nonce), style,
        })
    }

    pub fn verify_for_lease(&self, candidate: &str, lease_id: &str) -> bool {
        self.verify(candidate).is_some_and(|hit| {
            let actual = hit.lease_fingerprint_hex.as_bytes();
            let expected = lease_fingerprint_hex(lease_id);
            actual.ct_eq(&expected.as_bytes()[..actual.len()]).into()
        })
    }

    // Compact RFC 4122 v4 shape. Bytes 0..2 nonce, 2..8 masked 48-bit
    // fingerprint, 8..16 truncated MAC. Version occupies byte 6's high
    // nibble, displaced to byte 8 bits 5..2. Variant occupies bits 7..6.
    // The remaining 58 MAC bits are used for both masking and comparison.
    fn uuid_tag(&self, nonce: &[u8], fp: &[u8]) -> [u8; 8] {
        let mut tag: [u8; 8] = self.key.mac(UUID_TOKEN, &[nonce, fp])[..8].try_into().unwrap();
        tag[0] &= 3;
        tag
    }

    fn mint_uuid(&self, fp: &[u8]) -> CanaryToken {
        let mut wire = [0; 16];
        let (nonce, rest) = wire.split_at_mut(2);
        OsRng.fill_bytes(nonce);
        let (masked, tag) = rest.split_at_mut(6);
        tag.copy_from_slice(&self.uuid_tag(nonce, fp));
        masked.copy_from_slice(fp);
        mask(&self.key, UUID_MASK, nonce, tag, masked);
        tag[0] |= 0x80 | ((masked[4] & 0xf0) >> 2);
        masked[4] = 0x40 | (masked[4] & 0x0f);
        CanaryToken {
            token: Uuid::from_bytes(wire).to_string(),
            lease_fingerprint_hex: hex::encode(fp),
            nonce_hex: hex::encode(&wire[..2]),
            style: CanaryStyle::Uuid,
        }
    }

    fn verify_uuid(&self, candidate: &str) -> Option<VerifiedCanary> {
        let mut wire = Uuid::parse_str(candidate).ok()?.into_bytes();
        if wire[6] >> 4 != 4 || wire[8] >> 6 != 2 { return None; }
        wire[6] = (wire[6] & 0x0f) | ((wire[8] & 0x3c) << 2);
        wire[8] &= 3;
        let (nonce, rest) = wire.split_at_mut(2);
        let (fp, tag) = rest.split_at_mut(6);
        mask(&self.key, UUID_MASK, nonce, tag, fp);
        let expected = self.uuid_tag(nonce, fp);
        bool::from(expected.as_slice().ct_eq(tag)).then(|| VerifiedCanary {
            lease_fingerprint_hex: hex::encode(fp),
            nonce_hex: hex::encode(nonce),
            style: CanaryStyle::Uuid,
        })
    }
}
