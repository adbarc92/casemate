//! Ed25519-signed, anti-rollback kill switch with a dead-man heartbeat floor.
//!
//! Every verification failure returns `CasemateError::KillSwitchActive` so callers fail closed.
//! There is no runtime override of any kind.

use crate::approval::{key_id_for_verifying_key, ApproverVerifyingRing};
use crate::common::{canonical_payload_bytes, exceeds_secs, parse_strict_rfc3339, sign_canonical};
use casemate_core::{
    Action, CasemateError, KillSwitchPayload, Result, SignedKillSwitch, KILLSWITCH_DOMAIN_V1,
    MAX_CLOCK_FUTURE_SKEW_SECS, MAX_KILLSWITCH_HEARTBEAT_AGE_SECS,
};
use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;

pub const KILLSWITCH_PAYLOAD_VERSION: u32 = 1;
pub const MAX_KILLSWITCH_LEVEL: u8 = 4;
/// Minimum effective level once the heartbeat is stale.
pub const DEAD_MAN_FLOOR_LEVEL: u8 = 2;

fn active(msg: &str) -> CasemateError {
    CasemateError::KillSwitchActive(format!("kill-switch state rejected (fail closed): {msg}"))
}

pub fn sign_killswitch(
    signing_key: &SigningKey,
    payload: KillSwitchPayload,
) -> Result<SignedKillSwitch> {
    if payload.domain != KILLSWITCH_DOMAIN_V1 {
        return Err(CasemateError::InvalidInput(format!(
            "kill-switch domain must be '{KILLSWITCH_DOMAIN_V1}'"
        )));
    }
    if payload.version != KILLSWITCH_PAYLOAD_VERSION {
        return Err(CasemateError::InvalidInput(
            "kill-switch payload version must be 1".into(),
        ));
    }
    if payload.level > MAX_KILLSWITCH_LEVEL {
        return Err(CasemateError::InvalidInput(
            "kill-switch level must be 0..=4".into(),
        ));
    }
    if payload.signer_key_id != key_id_for_verifying_key(&signing_key.verifying_key()) {
        return Err(CasemateError::InvalidInput(
            "signer_key_id does not match the signing key".into(),
        ));
    }
    if parse_strict_rfc3339(&payload.heartbeat_at).is_none() {
        return Err(CasemateError::InvalidInput(
            "heartbeat_at must be strict RFC 3339".into(),
        ));
    }
    let signature_b64 = sign_canonical(signing_key, &payload)?;
    Ok(SignedKillSwitch {
        payload,
        signature_b64,
    })
}

#[derive(Debug, Clone)]
pub struct KillSwitchVerifier {
    ring: ApproverVerifyingRing,
}

impl KillSwitchVerifier {
    pub fn new(ring: ApproverVerifyingRing) -> Self {
        Self { ring }
    }

    /// Returns the verified effective level. `min_seq` is the highest previously persisted seq.
    pub fn verify(&self, state: &SignedKillSwitch, min_seq: u64, now: DateTime<Utc>) -> Result<u8> {
        let p = &state.payload;
        if p.domain != KILLSWITCH_DOMAIN_V1 {
            return Err(active("domain mismatch"));
        }
        if p.version != KILLSWITCH_PAYLOAD_VERSION {
            return Err(active("unsupported payload version"));
        }
        if p.level > MAX_KILLSWITCH_LEVEL {
            return Err(active("level out of range"));
        }
        let message =
            canonical_payload_bytes(p).map_err(|_| active("payload is not canonicalizable"))?;
        self.ring
            .verify_canonical(&p.signer_key_id, &message, &state.signature_b64)
            .map_err(active)?;
        if p.seq < min_seq {
            return Err(active("seq rollback detected"));
        }
        let heartbeat = parse_strict_rfc3339(&p.heartbeat_at)
            .ok_or_else(|| active("heartbeat_at is not strict RFC 3339"))?;
        if exceeds_secs(heartbeat, now, MAX_CLOCK_FUTURE_SKEW_SECS) {
            return Err(active("heartbeat_at is too far in the future"));
        }
        let mut effective = p.level;
        if exceeds_secs(now, heartbeat, MAX_KILLSWITCH_HEARTBEAT_AGE_SECS) {
            effective = effective.max(DEAD_MAN_FLOOR_LEVEL);
        }
        Ok(effective)
    }
}

/// Fails closed when `effective_level >= action.block_level()`.
pub fn check_action_allowed(effective_level: u8, action: Action) -> Result<()> {
    if effective_level >= action.block_level() {
        return Err(CasemateError::KillSwitchActive(format!(
            "action '{}' is blocked at kill-switch level {effective_level}",
            action.as_str()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::sign_approval;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use casemate_core::{ApprovalPayload, APPROVAL_DOMAIN_V1};
    use chrono::SecondsFormat;
    use ed25519_dalek::Signer;

    fn sk(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn now() -> DateTime<Utc> {
        parse_strict_rfc3339("2026-12-22T12:00:00Z").unwrap()
    }

    fn ts(offset_secs: i64) -> String {
        DateTime::<Utc>::from_timestamp(now().timestamp() + offset_secs, 0)
            .unwrap()
            .to_rfc3339_opts(SecondsFormat::Secs, true)
    }

    fn payload(key: &SigningKey, level: u8, seq: u64, hb_offset: i64) -> KillSwitchPayload {
        KillSwitchPayload {
            domain: KILLSWITCH_DOMAIN_V1.into(),
            version: 1,
            level,
            seq,
            reason: "test".into(),
            heartbeat_at: ts(hb_offset),
            signer_key_id: key_id_for_verifying_key(&key.verifying_key()),
        }
    }

    fn verifier(key: &SigningKey) -> KillSwitchVerifier {
        KillSwitchVerifier::new(
            ApproverVerifyingRing::from_public_keys(vec![key.verifying_key().to_bytes()]).unwrap(),
        )
    }

    fn sign_raw(key: &SigningKey, payload: KillSwitchPayload) -> SignedKillSwitch {
        let msg = canonical_payload_bytes(&payload).unwrap();
        SignedKillSwitch {
            payload,
            signature_b64: STANDARD.encode(key.sign(&msg).to_bytes()),
        }
    }

    fn assert_active(res: Result<u8>) {
        assert!(
            matches!(res, Err(CasemateError::KillSwitchActive(_))),
            "expected KillSwitchActive, got {res:?}"
        );
    }

    #[test]
    fn valid_state_returns_level() {
        let k = sk(7);
        let v = verifier(&k);
        for level in 0..=4u8 {
            let s = sign_killswitch(&k, payload(&k, level, 10, -60)).unwrap();
            assert_eq!(v.verify(&s, 10, now()).unwrap(), level);
        }
    }

    #[test]
    fn anti_rollback() {
        let k = sk(7);
        let v = verifier(&k);
        let s = sign_killswitch(&k, payload(&k, 0, 5, 0)).unwrap();
        assert_eq!(v.verify(&s, 5, now()).unwrap(), 0);
        assert_eq!(v.verify(&s, 0, now()).unwrap(), 0);
        assert_active(v.verify(&s, 6, now()));
        assert_active(v.verify(&s, u64::MAX, now()));
    }

    #[test]
    fn future_skew_rejected() {
        let k = sk(7);
        let v = verifier(&k);
        let ok = sign_killswitch(&k, payload(&k, 0, 1, 300)).unwrap();
        assert_eq!(v.verify(&ok, 0, now()).unwrap(), 0);
        let bad = sign_killswitch(&k, payload(&k, 0, 1, 301)).unwrap();
        assert_active(v.verify(&bad, 0, now()));
    }

    #[test]
    fn dead_man_floor() {
        let k = sk(7);
        let v = verifier(&k);
        let max = MAX_KILLSWITCH_HEARTBEAT_AGE_SECS;
        let at_limit = sign_killswitch(&k, payload(&k, 0, 1, -max)).unwrap();
        assert_eq!(v.verify(&at_limit, 0, now()).unwrap(), 0);
        for (level, expected) in [(0u8, 2u8), (1, 2), (2, 2), (3, 3), (4, 4)] {
            let stale = sign_killswitch(&k, payload(&k, level, 1, -max - 1)).unwrap();
            assert_eq!(v.verify(&stale, 0, now()).unwrap(), expected);
        }
        let stale = sign_killswitch(&k, payload(&k, 0, 1, -max - 1)).unwrap();
        let lvl = v.verify(&stale, 0, now()).unwrap();
        assert!(check_action_allowed(lvl, Action::SyncExecute).is_err());
        assert!(check_action_allowed(lvl, Action::CapabilityCallRead).is_err());
        assert!(check_action_allowed(lvl, Action::SecretWrite).is_ok());
    }

    #[test]
    fn tampered_state_rejected() {
        let k = sk(7);
        let v = verifier(&k);
        let s = sign_killswitch(&k, payload(&k, 4, 10, 0)).unwrap();
        for i in 0..4 {
            let mut forged = s.clone();
            match i {
                0 => forged.payload.level = 0,
                1 => forged.payload.seq = 11,
                2 => forged.payload.heartbeat_at = ts(60),
                _ => forged.payload.reason = "all clear".into(),
            }
            assert_active(v.verify(&forged, 0, now()));
        }
        let mut sig = STANDARD.decode(&s.signature_b64).unwrap();
        sig[10] ^= 0x40;
        for bad in [
            STANDARD.encode(&sig),
            "@@".to_string(),
            STANDARD.encode([0u8; 64]),
            STANDARD.encode([1u8; 32]),
            String::new(),
        ] {
            let mut forged = s.clone();
            forged.signature_b64 = bad;
            assert_active(v.verify(&forged, 0, now()));
        }
    }

    #[test]
    fn unpinned_signer_rejected() {
        let owner = sk(7);
        let attacker = sk(8);
        let v = verifier(&owner);
        let s = sign_killswitch(&attacker, payload(&attacker, 0, 99, 0)).unwrap();
        assert_active(v.verify(&s, 0, now()));
        let s = sign_raw(&attacker, payload(&owner, 0, 99, 0));
        assert_active(v.verify(&s, 0, now()));
    }

    #[test]
    fn structural_violations_rejected_even_if_signed() {
        let k = sk(7);
        let v = verifier(&k);
        let mut p = payload(&k, 0, 1, 0);
        p.domain = APPROVAL_DOMAIN_V1.into();
        assert_active(v.verify(&sign_raw(&k, p), 0, now()));
        let mut p = payload(&k, 0, 1, 0);
        p.version = 2;
        assert_active(v.verify(&sign_raw(&k, p), 0, now()));
        let p = payload(&k, 5, 1, 0);
        assert_active(v.verify(&sign_raw(&k, p), 0, now()));
        for bad in ["2026-12-22 12:00:00Z", "2026-12-22T12:00:00", "0", ""] {
            let mut p = payload(&k, 0, 1, 0);
            p.heartbeat_at = bad.into();
            assert_active(v.verify(&sign_raw(&k, p), 0, now()));
        }
    }

    #[test]
    fn approval_signature_cannot_be_replayed_as_killswitch() {
        let k = sk(7);
        let v = verifier(&k);
        let approval = sign_approval(
            &k,
            ApprovalPayload {
                domain: APPROVAL_DOMAIN_V1.into(),
                jti: "0123456789abcdef".into(),
                tenant: "t".into(),
                vault: "v".into(),
                action: Action::KillSwitchUpdate,
                target: "http:x".into(),
                secret_names: vec![],
                payload_sha256: "0".repeat(64),
                max_spend_cents: 0,
                issued_at: ts(0),
                expires_at: ts(60),
                approver_key_id: key_id_for_verifying_key(&k.verifying_key()),
            },
        )
        .unwrap();
        let mut s = sign_killswitch(&k, payload(&k, 0, 1, 0)).unwrap();
        s.signature_b64 = approval.signature_b64;
        assert_active(v.verify(&s, 0, now()));
    }

    #[test]
    fn sign_killswitch_guard_rails() {
        let k = sk(7);
        let mut p = payload(&k, 0, 1, 0);
        p.domain = "x".into();
        assert!(sign_killswitch(&k, p).is_err());
        let mut p = payload(&k, 0, 1, 0);
        p.version = 0;
        assert!(sign_killswitch(&k, p).is_err());
        assert!(sign_killswitch(&k, payload(&k, 5, 1, 0)).is_err());
        assert!(sign_killswitch(&k, payload(&sk(8), 0, 1, 0)).is_err());
        let mut p = payload(&k, 0, 1, 0);
        p.heartbeat_at = "yesterday".into();
        assert!(sign_killswitch(&k, p).is_err());
    }

    #[test]
    fn action_gating_matrix() {
        let actions = [
            Action::SecretWrite,
            Action::SecretList,
            Action::SecretDelete,
            Action::TokenManage,
            Action::SyncPlan,
            Action::SyncExecute,
            Action::CapabilityCallRead,
            Action::CapabilityCallWrite,
            Action::AuditRead,
            Action::KillSwitchUpdate,
        ];
        for level in 0..=6u8 {
            for a in actions {
                let res = check_action_allowed(level, a);
                if level >= a.block_level() {
                    assert!(matches!(res, Err(CasemateError::KillSwitchActive(_))));
                } else {
                    assert!(res.is_ok());
                }
            }
        }
        for a in actions {
            assert!(check_action_allowed(0, a).is_ok());
        }
        assert!(check_action_allowed(4, Action::SecretList).is_err());
        assert!(check_action_allowed(4, Action::AuditRead).is_ok());
        assert!(check_action_allowed(4, Action::KillSwitchUpdate).is_ok());
        assert!(check_action_allowed(1, Action::SyncExecute).is_err());
        assert!(check_action_allowed(1, Action::SyncPlan).is_ok());
    }
}
