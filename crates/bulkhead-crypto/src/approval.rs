//! Ed25519 owner approval seals over RFC 8785 canonical JSON.
//!
//! `verify_seal` does NOT consume the `jti`; the caller must atomically record it as consumed
//! after a successful verification and before executing the action.

use crate::common::{
    canonical_payload_bytes, decode_signature_b64, exceeds_secs, parse_strict_rfc3339,
    short_key_id, sign_canonical,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bulkhead_core::{
    Action, ApprovalPayload, ApprovalSeal, BulkheadError, Result, APPROVAL_DOMAIN_V1,
    MAX_APPROVAL_TTL_SECS, MAX_CLOCK_FUTURE_SKEW_SECS,
};
use chrono::{DateTime, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::collections::BTreeMap;

pub const APPROVER_KEY_ID_PREFIX: &str = "ed_";
pub const MIN_JTI_LEN: usize = 16;
pub const MAX_JTI_LEN: usize = 256;

/// Pinned Ed25519 public keys keyed by `ed_<8 hex of SHA-256(pubkey)>`.
#[derive(Debug, Clone)]
pub struct ApproverVerifyingRing {
    keys: BTreeMap<String, VerifyingKey>,
}

pub fn key_id_for_verifying_key(vk: &VerifyingKey) -> String {
    short_key_id(APPROVER_KEY_ID_PREFIX, vk.as_bytes())
}

impl ApproverVerifyingRing {
    pub fn from_public_keys(keys: Vec<[u8; 32]>) -> Result<Self> {
        if keys.is_empty() {
            return Err(BulkheadError::InvalidInput(
                "verifying ring requires at least one Ed25519 public key".into(),
            ));
        }
        let mut map: BTreeMap<String, VerifyingKey> = BTreeMap::new();
        for (idx, bytes) in keys.iter().enumerate() {
            let vk = VerifyingKey::from_bytes(bytes).map_err(|_| {
                BulkheadError::InvalidInput(format!(
                    "public key {idx} is not a valid Ed25519 point"
                ))
            })?;
            if vk.is_weak() {
                return Err(BulkheadError::InvalidInput(format!(
                    "public key {idx} is a weak (small-order) Ed25519 key"
                )));
            }
            let id = key_id_for_verifying_key(&vk);
            match map.get(&id) {
                Some(existing) if *existing == vk => {}
                Some(_) => {
                    return Err(BulkheadError::CryptoError(
                        "approver key id collision between distinct keys".into(),
                    ))
                }
                None => {
                    map.insert(id, vk);
                }
            }
        }
        Ok(Self { keys: map })
    }

    /// Comma-separated standard base64 32-byte public keys. Empty entries are rejected.
    pub fn from_base64_csv(csv: &str) -> Result<Self> {
        let mut keys = Vec::new();
        for (idx, item) in csv.split(',').enumerate() {
            let item = item.trim();
            if item.is_empty() {
                return Err(BulkheadError::InvalidInput(format!(
                    "public key entry {idx} is empty"
                )));
            }
            let bytes = STANDARD.decode(item).map_err(|_| {
                BulkheadError::InvalidInput(format!("public key entry {idx} is not valid base64"))
            })?;
            let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                BulkheadError::InvalidInput(format!(
                    "public key entry {idx} must decode to exactly 32 bytes"
                ))
            })?;
            keys.push(arr);
        }
        Self::from_public_keys(keys)
    }

    pub fn contains_key_id(&self, key_id: &str) -> bool {
        self.keys.contains_key(key_id)
    }

    /// Strict Ed25519 verification of `message` by the pinned key `key_id`.
    pub(crate) fn verify_canonical(
        &self,
        key_id: &str,
        message: &[u8],
        signature_b64: &str,
    ) -> std::result::Result<(), &'static str> {
        let vk = self
            .keys
            .get(key_id)
            .ok_or("signer key id is not pinned in the verifying ring")?;
        let sig = decode_signature_b64(signature_b64)
            .ok_or("signature is not standard base64 of 64 bytes")?;
        vk.verify_strict(message, &sig)
            .map_err(|_| "Ed25519 signature verification failed")
    }
}

/// Signs the canonical JSON of `payload`. Refuses wrong domains and mismatched key ids.
pub fn sign_approval(signing_key: &SigningKey, payload: ApprovalPayload) -> Result<ApprovalSeal> {
    if payload.domain != APPROVAL_DOMAIN_V1 {
        return Err(BulkheadError::InvalidInput(format!(
            "approval domain must be '{APPROVAL_DOMAIN_V1}'"
        )));
    }
    if payload.approver_key_id != key_id_for_verifying_key(&signing_key.verifying_key()) {
        return Err(BulkheadError::InvalidInput(
            "approver_key_id does not match the signing key".into(),
        ));
    }
    let signature_b64 = sign_canonical(signing_key, &payload)?;
    Ok(ApprovalSeal {
        payload,
        signature_b64,
    })
}

/// The binding the broker requires for the action it is about to perform.
#[derive(Debug, Clone, Copy)]
pub struct ExpectedApproval<'a> {
    pub tenant: &'a str,
    pub vault: &'a str,
    pub action: Action,
    pub target: &'a str,
    pub secret_names: &'a [String],
    pub payload_sha256: &'a str,
    pub max_spend_cents: u64,
}

fn invalid(msg: &str) -> BulkheadError {
    BulkheadError::ApprovalInvalid(msg.to_owned())
}

fn is_valid_jti(jti: &str) -> bool {
    (MIN_JTI_LEN..=MAX_JTI_LEN).contains(&jti.len()) && jti.bytes().all(|b| b.is_ascii_graphic())
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl ApproverVerifyingRing {
    pub fn verify_seal(
        &self,
        seal: &ApprovalSeal,
        expected: &ExpectedApproval<'_>,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let p = &seal.payload;
        if p.domain != APPROVAL_DOMAIN_V1 {
            return Err(invalid("domain mismatch"));
        }
        if !is_valid_jti(&p.jti) {
            return Err(invalid("jti must be 16..=256 printable ASCII chars"));
        }
        if !self.contains_key_id(&p.approver_key_id) {
            return Err(invalid("approver key id is not pinned"));
        }
        let message =
            canonical_payload_bytes(p).map_err(|_| invalid("payload is not canonicalizable"))?;
        self.verify_canonical(&p.approver_key_id, &message, &seal.signature_b64)
            .map_err(invalid)?;

        let issued_at = parse_strict_rfc3339(&p.issued_at)
            .ok_or_else(|| invalid("issued_at is not strict RFC 3339"))?;
        let expires_at = parse_strict_rfc3339(&p.expires_at)
            .ok_or_else(|| invalid("expires_at is not strict RFC 3339"))?;
        if exceeds_secs(issued_at, now, MAX_CLOCK_FUTURE_SKEW_SECS) {
            return Err(invalid("issued_at is too far in the future"));
        }
        if expires_at <= issued_at {
            return Err(invalid("expires_at must be after issued_at"));
        }
        if exceeds_secs(expires_at, issued_at, MAX_APPROVAL_TTL_SECS) {
            return Err(invalid("approval TTL exceeds the maximum"));
        }
        if expires_at <= now {
            return Err(BulkheadError::ApprovalExpired(
                "approval has expired".into(),
            ));
        }

        if expected.tenant.is_empty() || expected.vault.is_empty() || expected.target.is_empty()
        {
            return Err(invalid("expected binding is incomplete"));
        }
        if p.tenant != expected.tenant {
            return Err(invalid("tenant mismatch"));
        }
        if p.vault != expected.vault {
            return Err(invalid("vault mismatch"));
        }
        if p.action != expected.action {
            return Err(invalid("action mismatch"));
        }
        if p.target != expected.target {
            return Err(invalid("target mismatch"));
        }
        if !is_sha256_hex(&p.payload_sha256) || p.payload_sha256 != expected.payload_sha256 {
            return Err(invalid("payload_sha256 mismatch"));
        }
        if p.max_spend_cents < expected.max_spend_cents {
            return Err(invalid("requested spend exceeds approved max_spend_cents"));
        }
        for name in expected.secret_names {
            if !p.secret_names.iter().any(|s| s == name) {
                return Err(BulkheadError::ApprovalInvalid(format!(
                    "secret '{name}' is not covered by the approval"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::SecondsFormat;
    use ed25519_dalek::Signer;

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn now() -> DateTime<Utc> {
        parse_strict_rfc3339("2026-12-22T12:00:00Z").unwrap()
    }

    fn ts(offset_secs: i64) -> String {
        let t = now().timestamp() + offset_secs;
        DateTime::<Utc>::from_timestamp(t, 0)
            .unwrap()
            .to_rfc3339_opts(SecondsFormat::Secs, true)
    }

    const HASH: &str = "3f79bb7b435b05321651daefd374cdc681dc06faa65e374e38337b88ca046dea";

    fn names() -> Vec<String> {
        vec!["CLOUDFLARE_API_TOKEN".into(), "STRIPE_SECRET_KEY".into()]
    }

    fn payload(sk: &SigningKey) -> ApprovalPayload {
        ApprovalPayload {
            domain: APPROVAL_DOMAIN_V1.into(),
            jti: "0123456789abcdef0123".into(),
            tenant: "openbarclay".into(),
            vault: "prod".into(),
            action: Action::SyncExecute,
            target: "cf-pages:cutcard".into(),
            secret_names: names(),
            payload_sha256: HASH.into(),
            max_spend_cents: 500,
            issued_at: ts(-60),
            expires_at: ts(3600),
            approver_key_id: key_id_for_verifying_key(&sk.verifying_key()),
        }
    }

    fn ring(sk: &SigningKey) -> ApproverVerifyingRing {
        ApproverVerifyingRing::from_public_keys(vec![sk.verifying_key().to_bytes()]).unwrap()
    }

    /// Signs without the `sign_approval` guard rails, to model a hostile/buggy signer.
    fn sign_raw(sk: &SigningKey, payload: ApprovalPayload) -> ApprovalSeal {
        let msg = canonical_payload_bytes(&payload).unwrap();
        ApprovalSeal {
            payload,
            signature_b64: STANDARD.encode(sk.sign(&msg).to_bytes()),
        }
    }

    fn check(r: &ApproverVerifyingRing, seal: &ApprovalSeal, names: &[String]) -> Result<()> {
        let exp = ExpectedApproval {
            tenant: "openbarclay",
            vault: "prod",
            action: Action::SyncExecute,
            target: "cf-pages:cutcard",
            secret_names: names,
            payload_sha256: HASH,
            max_spend_cents: 500,
        };
        r.verify_seal(seal, &exp, now())
    }

    fn assert_invalid(res: Result<()>) {
        assert!(
            matches!(res, Err(BulkheadError::ApprovalInvalid(_))),
            "expected ApprovalInvalid, got {res:?}"
        );
    }

    #[test]
    fn valid_seal_verifies_over_canonical_json() {
        let sk = signing_key(1);
        let seal = sign_approval(&sk, payload(&sk)).unwrap();
        check(&ring(&sk), &seal, &names()).unwrap();
        let msg = canonical_payload_bytes(&seal.payload).unwrap();
        let sig = decode_signature_b64(&seal.signature_b64).unwrap();
        sk.verifying_key().verify_strict(&msg, &sig).unwrap();
    }

    #[test]
    fn key_id_format() {
        let vk = signing_key(1).verifying_key();
        let id = key_id_for_verifying_key(&vk);
        assert_eq!(id, short_key_id("ed_", vk.as_bytes()));
        assert_eq!(id.len(), 11);
        assert!(ring(&signing_key(1)).contains_key_id(&id));
    }

    #[test]
    fn tampered_fields_break_signature() {
        let sk = signing_key(1);
        let r = ring(&sk);
        let seal = sign_approval(&sk, payload(&sk)).unwrap();
        for i in 0..7 {
            let mut forged = seal.clone();
            let p = &mut forged.payload;
            match i {
                0 => p.target = "cf-pages:evil".into(),
                1 => p.max_spend_cents = 10_000,
                2 => p.secret_names.push("EXTRA_SECRET".into()),
                3 => p.expires_at = ts(7200),
                4 => p.jti = "ffffffffffffffffffff".into(),
                5 => p.action = Action::CapabilityCallWrite,
                _ => p.tenant = "victim".into(),
            }
            assert_invalid(r.verify_seal(
                &forged,
                &ExpectedApproval {
                    tenant: &forged.payload.tenant.clone(),
                    vault: "prod",
                    action: forged.payload.action,
                    target: &forged.payload.target.clone(),
                    secret_names: &[],
                    payload_sha256: HASH,
                    max_spend_cents: 0,
                },
                now(),
            ));
        }
    }

    #[test]
    fn bad_signature_encodings_rejected() {
        let sk = signing_key(1);
        let r = ring(&sk);
        let seal = sign_approval(&sk, payload(&sk)).unwrap();
        let mut sig = STANDARD.decode(&seal.signature_b64).unwrap();
        sig[0] ^= 1;
        for bad in [
            STANDARD.encode(&sig),
            "!!!".to_string(),
            STANDARD.encode([0u8; 63]),
            STANDARD.encode([0u8; 64]),
            String::new(),
        ] {
            let mut s = seal.clone();
            s.signature_b64 = bad;
            assert_invalid(check(&r, &s, &names()));
        }
    }

    #[test]
    fn unpinned_or_impersonated_signer_rejected() {
        let owner = signing_key(1);
        let attacker = signing_key(2);
        let r = ring(&owner);
        // Attacker signs with its own (unpinned) key id.
        let seal = sign_approval(&attacker, payload(&attacker)).unwrap();
        assert_invalid(check(&r, &seal, &names()));
        // Attacker claims the owner's key id.
        let seal = sign_raw(&attacker, payload(&owner));
        assert_invalid(check(&r, &seal, &names()));
    }

    #[test]
    fn domain_and_jti_rules() {
        let sk = signing_key(1);
        let r = ring(&sk);
        let mut p = payload(&sk);
        p.domain = "bulkhead.killswitch.v1".into();
        assert_invalid(check(&r, &sign_raw(&sk, p), &names()));
        let too_long = "x".repeat(257);
        for jti in ["", "short", "0123456789abcde", "0123456789 abcdef", too_long.as_str()] {
            let mut p = payload(&sk);
            p.jti = jti.to_string();
            assert_invalid(check(&r, &sign_raw(&sk, p), &names()));
        }
        let mut p = payload(&sk);
        p.jti = "0123456789abcdef".into();
        check(&r, &sign_raw(&sk, p), &names()).unwrap();
    }

    #[test]
    fn expiry_skew_and_ttl() {
        let sk = signing_key(1);
        let r = ring(&sk);
        let with = |issued: i64, expires: i64| {
            let mut p = payload(&sk);
            p.issued_at = ts(issued);
            p.expires_at = ts(expires);
            check(&r, &sign_raw(&sk, p), &names())
        };
        assert!(matches!(with(-3600, -1), Err(BulkheadError::ApprovalExpired(_))));
        assert!(matches!(with(-3600, 0), Err(BulkheadError::ApprovalExpired(_))));
        with(-3600, 1).unwrap();
        with(300, 3600).unwrap();
        assert_invalid(with(301, 3600));
        let max = MAX_APPROVAL_TTL_SECS;
        with(-10, max - 10).unwrap();
        assert_invalid(with(-10, max - 9));
        assert_invalid(with(100, 100));
        assert_invalid(with(100, 50));
    }

    #[test]
    fn non_strict_timestamps_rejected() {
        let sk = signing_key(1);
        let r = ring(&sk);
        for bad in ["2026-12-22 11:59:00Z", "2026-12-22T11:59:00", "1766404740", "garbage"] {
            let mut p = payload(&sk);
            p.issued_at = bad.into();
            assert_invalid(check(&r, &sign_raw(&sk, p), &names()));
            let mut p = payload(&sk);
            p.expires_at = bad.into();
            assert_invalid(check(&r, &sign_raw(&sk, p), &names()));
        }
    }

    #[test]
    fn binding_mismatches_rejected() {
        let sk = signing_key(1);
        let r = ring(&sk);
        let seal = sign_approval(&sk, payload(&sk)).unwrap();
        let n = names();
        let base = ExpectedApproval {
            tenant: "openbarclay",
            vault: "prod",
            action: Action::SyncExecute,
            target: "cf-pages:cutcard",
            secret_names: &n,
            payload_sha256: HASH,
            max_spend_cents: 500,
        };
        r.verify_seal(&seal, &base, now()).unwrap();
        let other_hash = "0".repeat(64);
        let upper_hash = HASH.to_uppercase();
        for exp in [
            ExpectedApproval { tenant: "other", ..base },
            ExpectedApproval { vault: "staging", ..base },
            ExpectedApproval { action: Action::SyncPlan, ..base },
            ExpectedApproval { target: "cf-pages:other", ..base },
            ExpectedApproval { payload_sha256: &other_hash, ..base },
            ExpectedApproval { payload_sha256: &upper_hash, ..base },
            ExpectedApproval { max_spend_cents: 501, ..base },
            ExpectedApproval { tenant: "", ..base },
        ] {
            assert_invalid(r.verify_seal(&seal, &exp, now()));
        }
        r.verify_seal(&seal, &ExpectedApproval { max_spend_cents: 0, ..base }, now())
            .unwrap();
    }

    #[test]
    fn empty_payload_hash_cannot_match_empty_expectation() {
        let sk = signing_key(1);
        let r = ring(&sk);
        let mut p = payload(&sk);
        p.payload_sha256 = String::new();
        let seal = sign_raw(&sk, p);
        let n = names();
        let exp = ExpectedApproval {
            tenant: "openbarclay",
            vault: "prod",
            action: Action::SyncExecute,
            target: "cf-pages:cutcard",
            secret_names: &n,
            payload_sha256: "",
            max_spend_cents: 0,
        };
        assert_invalid(r.verify_seal(&seal, &exp, now()));
    }

    #[test]
    fn extra_secret_rejected_subset_allowed() {
        let sk = signing_key(1);
        let r = ring(&sk);
        let seal = sign_approval(&sk, payload(&sk)).unwrap();
        let mut extra = names();
        extra.push("DATABASE_URL".into());
        assert_invalid(check(&r, &seal, &extra));
        check(&r, &seal, &["STRIPE_SECRET_KEY".to_string()]).unwrap();
        check(&r, &seal, &[]).unwrap();
        assert_invalid(check(&r, &seal, &["stripe_secret_key".to_string()]));
    }

    #[test]
    fn sign_approval_guard_rails() {
        let sk = signing_key(1);
        let mut p = payload(&sk);
        p.domain = "other".into();
        assert!(sign_approval(&sk, p).is_err());
        let p = payload(&signing_key(2));
        assert!(sign_approval(&sk, p).is_err());
    }

    #[test]
    fn ring_construction() {
        assert!(ApproverVerifyingRing::from_public_keys(vec![]).is_err());
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(ApproverVerifyingRing::from_public_keys(vec![identity]).is_err());
        let a = signing_key(1).verifying_key().to_bytes();
        let b = signing_key(2).verifying_key().to_bytes();
        let r = ApproverVerifyingRing::from_public_keys(vec![a, b, a]).unwrap();
        assert_eq!(r.keys.len(), 2);

        let csv = format!("{}, {}", STANDARD.encode(a), STANDARD.encode(b));
        let r = ApproverVerifyingRing::from_base64_csv(&csv).unwrap();
        assert_eq!(r.keys.len(), 2);
        assert!(ApproverVerifyingRing::from_base64_csv("").is_err());
        assert!(ApproverVerifyingRing::from_base64_csv(&format!("{},", STANDARD.encode(a))).is_err());
        assert!(ApproverVerifyingRing::from_base64_csv("@@@").is_err());
        assert!(ApproverVerifyingRing::from_base64_csv(&STANDARD.encode([1u8; 31])).is_err());
    }
}
