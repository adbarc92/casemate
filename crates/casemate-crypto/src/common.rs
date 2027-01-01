//! Private helpers shared by the vault, token, approval, and kill-switch modules.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use casemate_core::{canonical_json_bytes, CasemateError, Result};
use chrono::{DateTime, TimeDelta, Timelike, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

pub(crate) const KEY_LEN: usize = 32;

/// HKDF-SHA256 (no salt) subkey derivation. Each primitive uses its own `info` label so a
/// master key is never used directly as an AEAD key, HMAC key, or token pepper.
pub(crate) fn derive_subkey(ikm: &[u8; KEY_LEN], info: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    let buf: &mut [u8; KEY_LEN] = &mut okm;
    hk.expand(info, buf)
        .expect("HKDF-SHA256 expand to 32 bytes is always within 255 * HashLen");
    okm
}

pub(crate) fn hmac_sha256(key: &[u8; KEY_LEN], msg: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
        .expect("HMAC-SHA256 accepts keys of any length");
    Mac::update(&mut mac, msg);
    let tag = Mac::finalize(mac).into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    out
}

/// `<prefix>` + first 8 lowercase hex chars of SHA-256(`bytes`).
pub(crate) fn short_key_id(prefix: &str, bytes: &[u8]) -> String {
    let hex = hex::encode(Sha256::digest(bytes));
    format!("{prefix}{}", &hex[..8])
}

pub(crate) fn is_all_zero(key: &[u8; KEY_LEN]) -> bool {
    key.iter().fold(0u8, |acc, b| acc | b) == 0
}

/// Decodes a standard (padded) base64 key that must be exactly 32 non-zero bytes.
/// Error messages never echo the input.
pub(crate) fn decode_key_b64(raw: &str, label: &str) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let decoded = Zeroizing::new(
        STANDARD
            .decode(raw.trim())
            .map_err(|_| CasemateError::InvalidInput(format!("{label} is not valid base64")))?,
    );
    if decoded.len() != KEY_LEN {
        return Err(CasemateError::InvalidInput(format!(
            "{label} must decode to exactly {KEY_LEN} bytes (got {})",
            decoded.len()
        )));
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&decoded);
    if is_all_zero(&key) {
        return Err(CasemateError::InvalidInput(format!(
            "{label} must not be all-zero"
        )));
    }
    Ok(key)
}

/// Decodes a comma-separated list of base64 keys. A blank list means "no keys";
/// an empty entry inside a non-blank list is rejected.
pub(crate) fn decode_key_csv(csv: &str, label: &str) -> Result<Vec<Zeroizing<[u8; KEY_LEN]>>> {
    if csv.trim().is_empty() {
        return Ok(Vec::new());
    }
    csv.split(',')
        .enumerate()
        .map(|(idx, item)| {
            if item.trim().is_empty() {
                Err(CasemateError::InvalidInput(format!(
                    "{label} entry {idx} is empty"
                )))
            } else {
                decode_key_b64(item, &format!("{label} entry {idx}"))
            }
        })
        .collect()
}

/// Strict RFC 3339: `YYYY-MM-DDTHH:MM:SS[.1-9 digits](Z|+HH:MM|-HH:MM)`.
/// Rejects space/lowercase separators, lowercase `z`, missing offsets, and leap seconds.
pub(crate) fn parse_strict_rfc3339(raw: &str) -> Option<DateTime<Utc>> {
    let b = raw.as_bytes();
    if b.len() < 20 || b.len() > 35 {
        return None;
    }
    for (i, &c) in b.iter().enumerate().take(19) {
        let ok = match i {
            4 | 7 => c == b'-',
            10 => c == b'T',
            13 | 16 => c == b':',
            _ => c.is_ascii_digit(),
        };
        if !ok {
            return None;
        }
    }
    let mut rest = &b[19..];
    if rest.first() == Some(&b'.') {
        let digits = rest[1..].iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 || digits > 9 {
            return None;
        }
        rest = &rest[1 + digits..];
    }
    let tz_ok = match rest {
        [b'Z'] => true,
        [sign, h1, h2, b':', m1, m2] => {
            (*sign == b'+' || *sign == b'-')
                && [h1, h2, m1, m2].iter().all(|c| c.is_ascii_digit())
        }
        _ => false,
    };
    if !tz_ok {
        return None;
    }
    let parsed = DateTime::parse_from_rfc3339(raw).ok()?;
    if parsed.nanosecond() >= 1_000_000_000 {
        return None;
    }
    Some(parsed.with_timezone(&Utc))
}

/// True when `later - earlier` is strictly greater than `max_secs` (full nanosecond precision).
pub(crate) fn exceeds_secs(later: DateTime<Utc>, earlier: DateTime<Utc>, max_secs: i64) -> bool {
    let Some(limit) = TimeDelta::try_seconds(max_secs) else {
        return false;
    };
    later.signed_duration_since(earlier) > limit
}

/// RFC 8785 canonical JSON bytes of a serializable payload.
pub(crate) fn canonical_payload_bytes<T: Serialize>(payload: &T) -> Result<Vec<u8>> {
    let value = serde_json::to_value(payload)
        .map_err(|e| CasemateError::CanonicalizationFailed(e.to_string()))?;
    canonical_json_bytes(&value)
}

/// Ed25519-signs the canonical JSON bytes of `payload`; returns standard base64 signature.
pub(crate) fn sign_canonical<T: Serialize>(signing_key: &SigningKey, payload: &T) -> Result<String> {
    let message = canonical_payload_bytes(payload)?;
    let signature: Signature = signing_key.sign(&message);
    Ok(STANDARD.encode(signature.to_bytes()))
}

/// Decodes a standard base64 Ed25519 signature that must be exactly 64 bytes.
pub(crate) fn decode_signature_b64(raw: &str) -> Option<Signature> {
    let bytes = STANDARD.decode(raw).ok()?;
    let arr: [u8; 64] = bytes.as_slice().try_into().ok()?;
    Some(Signature::from_bytes(&arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_rfc3339_accepts_canonical_forms() {
        assert!(parse_strict_rfc3339("2026-12-22T10:00:00Z").is_some());
        assert!(parse_strict_rfc3339("2026-12-22T10:00:00.123Z").is_some());
        assert!(parse_strict_rfc3339("2026-12-22T10:00:00.123456789+00:00").is_some());
        assert_eq!(
            parse_strict_rfc3339("2026-12-22T12:00:00+02:00"),
            parse_strict_rfc3339("2026-12-22T10:00:00Z")
        );
    }

    #[test]
    fn strict_rfc3339_rejects_lenient_forms() {
        for bad in [
            "",
            "2026-12-22",
            "2026-12-22 10:00:00Z",
            "2026-12-22t10:00:00Z",
            "2026-12-22T10:00:00z",
            "2026-12-22T10:00:00",
            "2026-12-22T10:00:00+0000",
            "2026-12-22T10:00:00.Z",
            "2026-12-22T10:00:00.1234567890Z",
            "2026-13-22T10:00:00Z",
            "2016-12-31T23:59:60Z",
            "1766397600",
            " 2026-12-22T10:00:00Z",
            "2026-12-22T10:00:00Z ",
        ] {
            assert!(parse_strict_rfc3339(bad).is_none(), "accepted {bad:?}");
        }
    }

    #[test]
    fn key_decoding_rejects_bad_base64_wrong_length_and_zero() {
        let good = STANDARD.encode([7u8; 32]);
        assert_eq!(*decode_key_b64(&good, "k").unwrap(), [7u8; 32]);
        assert_eq!(
            *decode_key_b64(&format!("  {good}\n"), "k").unwrap(),
            [7u8; 32]
        );
        assert!(decode_key_b64("not base64!!", "k").is_err());
        assert!(decode_key_b64(&STANDARD.encode([7u8; 31]), "k").is_err());
        assert!(decode_key_b64(&STANDARD.encode([7u8; 33]), "k").is_err());
        assert!(decode_key_b64(&STANDARD.encode([0u8; 32]), "k").is_err());
        let err = decode_key_b64("not base64!!", "k").unwrap_err().to_string();
        assert!(!err.contains("not base64!!"));
    }

    #[test]
    fn key_csv_handles_blank_and_rejects_empty_entries() {
        assert!(decode_key_csv("", "k").unwrap().is_empty());
        assert!(decode_key_csv("  ", "k").unwrap().is_empty());
        let a = STANDARD.encode([1u8; 32]);
        let b = STANDARD.encode([2u8; 32]);
        assert_eq!(decode_key_csv(&format!("{a}, {b}"), "k").unwrap().len(), 2);
        assert!(decode_key_csv(&format!("{a},,{b}"), "k").is_err());
        assert!(decode_key_csv(&format!("{a},"), "k").is_err());
    }

    #[test]
    fn hkdf_subkeys_are_domain_separated_from_master_and_each_other() {
        let master = [9u8; 32];
        let a = derive_subkey(&master, b"label-a");
        let b = derive_subkey(&master, b"label-b");
        assert_ne!(*a, master);
        assert_ne!(*a, *b);
        assert_eq!(*a, *derive_subkey(&master, b"label-a"));
    }

    #[test]
    fn exceeds_secs_is_strict() {
        let t0 = parse_strict_rfc3339("2026-12-22T10:00:00Z").unwrap();
        let t300 = parse_strict_rfc3339("2026-12-22T10:05:00Z").unwrap();
        let t300_001 = parse_strict_rfc3339("2026-12-22T10:05:00.001Z").unwrap();
        let t300_1ns = parse_strict_rfc3339("2026-12-22T10:05:00.000000001Z").unwrap();
        assert!(!exceeds_secs(t300, t0, 300));
        assert!(exceeds_secs(t300_001, t0, 300));
        assert!(exceeds_secs(t300_1ns, t0, 300));
        assert!(!exceeds_secs(t0, t300, 300));
    }
}
