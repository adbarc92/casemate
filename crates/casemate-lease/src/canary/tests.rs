use super::*;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use std::collections::BTreeSet;

const LEASE: &str = "canary-lease";

fn issuer() -> CanaryIssuer {
    CanaryIssuer::new(CanaryKey::from_bytes([42; 32]))
}

fn prefixed(prefix: &str) -> CanaryStyle {
    CanaryStyle::Prefixed {
        prefix: prefix.into(),
    }
}

fn styles() -> [CanaryStyle; 4] {
    [
        CanaryStyle::Hex,
        CanaryStyle::Base64Url,
        CanaryStyle::Uuid,
        prefixed("test.key_v1-"),
    ]
}

fn wire(minted: &CanaryToken) -> Vec<u8> {
    match &minted.style {
        CanaryStyle::Hex => hex::decode(&minted.token).unwrap(),
        CanaryStyle::Base64Url => URL_SAFE_NO_PAD.decode(&minted.token).unwrap(),
        CanaryStyle::Uuid => Uuid::parse_str(&minted.token)
            .unwrap()
            .into_bytes()
            .to_vec(),
        CanaryStyle::Prefixed { prefix } => {
            hex::decode(minted.token.strip_prefix(prefix).unwrap()).unwrap()
        }
    }
}

#[test]
fn all_styles_round_trip_with_authenticated_metadata() {
    let signer = issuer();
    let verifier = issuer();
    let other = CanaryIssuer::new(CanaryKey::from_bytes([43; 32]));
    for style in styles() {
        let minted = signer.mint(LEASE, style.clone()).unwrap();
        assert_eq!(minted.style, style);
        let bytes = wire(&minted);
        let (nonce, fp_len) = if style == CanaryStyle::Uuid {
            assert_eq!(minted.token.len(), 36);
            assert_eq!(bytes[6] >> 4, 4);
            assert_eq!(bytes[8] >> 6, 2);
            (&bytes[..2], 12)
        } else {
            assert_eq!(bytes.len(), 24);
            assert_eq!(bytes[0], 1);
            (&bytes[1..4], 16)
        };
        let hit = verifier.verify(&minted.token).unwrap();
        assert_eq!(hit.style, style);
        assert_eq!(hit.nonce_hex, minted.nonce_hex);
        assert_eq!(hit.nonce_hex, hex::encode(nonce));
        assert_eq!(hit.lease_fingerprint_hex, minted.lease_fingerprint_hex);
        assert_eq!(
            hit.lease_fingerprint_hex,
            lease_fingerprint_hex(LEASE)[..fp_len]
        );
        assert!(verifier.verify_for_lease(&minted.token, LEASE));
        assert!(!verifier.verify_for_lease(&minted.token, "different"));
        assert!(other.verify(&minted.token).is_none());
    }
}

#[test]
fn invalid_inputs_are_rejected() {
    let issuer = issuer();
    assert!(issuer.mint(" \t", CanaryStyle::Hex).is_err());
    for prefix in ["", "0123456789abc", "a:b", "a b", "é"] {
        assert!(issuer.mint(LEASE, prefixed(prefix)).is_err());
    }
    for bad in [
        "x".repeat(31),
        "!".repeat(32),
        "é".repeat(24),
        "0".repeat(61),
    ] {
        assert!(issuer.verify(&bad).is_none());
    }
}

#[test]
fn every_single_bit_change_is_rejected() {
    // Exercise every position, including the first and last bytes of each
    // constant-time tag comparison. Wall-clock timings aren't a test oracle.
    let issuer = issuer();
    for style in styles() {
        let minted = issuer.mint(LEASE, style.clone()).unwrap();
        let mut bytes = wire(&minted);
        // Re-encode after mutation so version, nonce, masked fingerprint and
        // MAC changes still reach the verifier in a well-formed encoding.
        for bit in 0..bytes.len() * 8 {
            bytes[bit / 8] ^= 1 << (bit % 8);
            let changed = match &style {
                CanaryStyle::Hex => hex::encode(&bytes),
                CanaryStyle::Base64Url => URL_SAFE_NO_PAD.encode(&bytes),
                CanaryStyle::Uuid => Uuid::from_slice(&bytes).unwrap().to_string(),
                CanaryStyle::Prefixed { prefix } => format!("{prefix}{}", hex::encode(&bytes)),
            };
            assert!(issuer.verify(&changed).is_none(), "{style:?} bit {bit}");
            bytes[bit / 8] ^= 1 << (bit % 8);
        }
        if let CanaryStyle::Prefixed { prefix } = style {
            assert!(issuer.verify(&minted.token[prefix.len()..]).is_none());
            for bit in 0..prefix.len() * 8 {
                let mut changed = minted.token.as_bytes().to_vec();
                changed[bit / 8] ^= 1 << (bit % 8);
                if let Ok(candidate) = std::str::from_utf8(&changed) {
                    assert!(issuer.verify(candidate).is_none(), "prefix bit {bit}");
                }
            }
        }
    }
}

#[test]
fn repeated_mints_vary_the_nonce_and_masked_fingerprint() {
    let issuer = issuer();
    for style in styles() {
        // Random nonces can repeat, especially the two-byte UUID nonce.
        let mut nonces = BTreeSet::new();
        let mut masks = BTreeSet::new();
        for _ in 0..8 {
            let minted = issuer.mint(LEASE, style.clone()).unwrap();
            assert!(issuer.verify_for_lease(&minted.token, LEASE));
            let bytes = wire(&minted);
            let masked = if style == CanaryStyle::Uuid {
                let mut fp = bytes[2..8].to_vec();
                fp[4] = (fp[4] & 0x0f) | ((bytes[8] & 0x3c) << 2);
                fp
            } else {
                bytes[4..12].to_vec()
            };
            nonces.insert(minted.nonce_hex);
            masks.insert(masked);
        }
        assert!(nonces.len() > 1, "{style:?}");
        assert!(masks.len() > 1, "{style:?}");
    }
}

#[test]
fn scan_stray_extracts_json_queries_basic_auth_and_punctuated_text() {
    let issuer = issuer();
    for style in styles() {
        let token = issuer.mint(LEASE, style).unwrap().token;
        let hit = issuer.verify(&token).unwrap();
        let encoded = token
            .bytes()
            .map(|b| format!("%{b:02X}"))
            .collect::<String>();
        for text in [
            serde_json::json!({"nested": [{"value": token}]}).to_string(),
            format!("?a=1&token={encoded}&b=2"),
            format!(
                "Authorization: Basic {}",
                STANDARD.encode(format!("user:{token}"))
            ),
            format!("bAsIc  {}", STANDARD_NO_PAD.encode(format!("{token}:pw"))),
            format!("Found: (...{token}...), end."),
        ] {
            assert_eq!(issuer.scan_stray(&text), std::slice::from_ref(&hit));
        }
    }
}

#[test]
fn scan_stray_reports_each_distinct_fingerprint_once() {
    let issuer = issuer();
    let first = issuer.mint(LEASE, CanaryStyle::Hex).unwrap().token;
    let duplicate = issuer.mint(LEASE, CanaryStyle::Base64Url).unwrap().token;
    let other = issuer.mint("other", CanaryStyle::Uuid).unwrap().token;
    assert_eq!(
        issuer.scan_stray(&format!("{first} {duplicate} {other} {first}")),
        [
            issuer.verify(&first).unwrap(),
            issuer.verify(&other).unwrap()
        ]
    );
}

#[test]
fn scan_stray_limits_bytes_across_parts_even_at_a_split_utf8_character() {
    let issuer = issuer();
    let token = issuer.mint(LEASE, CanaryStyle::Hex).unwrap().token;
    let padding = " ".repeat(64 * 1024 - token.len());
    assert_eq!(
        issuer.scan_stray(&format!("{padding}{token} extra")).len(),
        1
    );
    assert!(issuer.scan_stray(&format!("{padding} {token}")).is_empty());
    let oversized = format!("{}é {token}", " ".repeat(64 * 1024 - 1));
    assert!(issuer.scan_stray(&oversized).is_empty());
    assert_eq!(issuer.scan_stray_parts([padding.as_str(), &token]).len(), 1);
    assert!(issuer
        .scan_stray_parts([padding.as_str(), " ", &token])
        .is_empty());
}

#[test]
fn scan_stray_checks_at_most_256_candidates_across_parts() {
    let issuer = issuer();
    let token = issuer.mint(LEASE, CanaryStyle::Base64Url).unwrap().token;
    // Exactly one 32-character candidate per word.
    let invalid = format!("{} ", "A".repeat(32));
    let before = invalid.repeat(255);
    assert_eq!(issuer.scan_stray(&format!("{before}{token}")).len(), 1);
    assert_eq!(issuer.scan_stray_parts([before.as_str(), &token]).len(), 1);
    assert!(issuer
        .scan_stray(&format!("{before}{invalid}{token}"))
        .is_empty());
    assert!(issuer
        .scan_stray_parts([before.as_str(), &invalid, &token])
        .is_empty());
}
