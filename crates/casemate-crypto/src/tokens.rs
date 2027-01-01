//! Bearer token minting and constant-time verification with HKDF-derived, rotatable peppers.

use crate::common::{decode_key_b64, decode_key_csv, derive_subkey, hmac_sha256, KEY_LEN};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use casemate_core::{Result, Role, SecretString};
use rand::distributions::Alphanumeric;
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use std::fmt;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

pub const TOKEN_PREFIX: &str = "bh";
pub const TOKEN_ID_LEN: usize = 12;
pub const TOKEN_SECRET_B64_LEN: usize = 43;
/// `bh_` + 3-char role tag + `_` + id + `_` + secret.
pub const TOKEN_TOTAL_LEN: usize = 3 + 3 + 1 + TOKEN_ID_LEN + 1 + TOKEN_SECRET_B64_LEN;

const TOKEN_PEPPER_INFO: &[u8] = b"casemate/v1/token-pepper";
const TOKEN_SECRET_BYTES: usize = 32;
/// Dummy comparand used when no stored hash exists, so lookups that miss still do full work.
const NO_ROW_HASH: [u8; 32] = [0x5a; 32];

/// Holds HKDF subkeys of the configured peppers; raw peppers are never retained.
pub struct TokenPepperRing {
    primary: Zeroizing<[u8; KEY_LEN]>,
    old_peppers: Vec<Zeroizing<[u8; KEY_LEN]>>,
}

impl fmt::Debug for TokenPepperRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenPepperRing")
            .field("old_pepper_count", &self.old_peppers.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct MintedToken {
    pub token_id: String,
    pub raw_token: SecretString,
    pub token_hash: String,
}

fn role_tag(role: Role) -> &'static str {
    match role {
        Role::Admin => "adm",
        Role::Approver => "apr",
        Role::Agent => "agt",
    }
}

fn is_role_tag(tag: &str) -> bool {
    matches!(tag, "adm" | "apr" | "agt")
}

/// Strictly parses `bh_<role>_<12 alnum>_<43 b64url>` and returns the token id.
pub fn extract_token_id(raw: &str) -> Option<String> {
    if raw.len() != TOKEN_TOTAL_LEN {
        return None;
    }
    let mut parts = raw.splitn(4, '_');
    let (prefix, tag, id, secret) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if prefix != TOKEN_PREFIX || !is_role_tag(tag) {
        return None;
    }
    if id.len() != TOKEN_ID_LEN || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    if secret.len() != TOKEN_SECRET_B64_LEN {
        return None;
    }
    let decoded = Zeroizing::new(URL_SAFE_NO_PAD.decode(secret).ok()?);
    if decoded.len() != TOKEN_SECRET_BYTES {
        return None;
    }
    Some(id.to_owned())
}

fn decode_stored_hash(h: &str) -> Option<[u8; 32]> {
    hex::decode(h).ok()?.try_into().ok()
}

impl TokenPepperRing {
    pub fn new(primary: [u8; KEY_LEN], old: Vec<[u8; KEY_LEN]>) -> Self {
        let primary = Zeroizing::new(primary);
        let old = Zeroizing::new(old);
        Self {
            primary: derive_subkey(&primary, TOKEN_PEPPER_INFO),
            old_peppers: old
                .iter()
                .map(|p| derive_subkey(p, TOKEN_PEPPER_INFO))
                .collect(),
        }
    }

    pub fn from_base64(primary_b64: &str, old_b64_csv: Option<&str>) -> Result<Self> {
        let primary = decode_key_b64(primary_b64, "token pepper")?;
        let old = match old_b64_csv {
            Some(csv) => decode_key_csv(csv, "old token pepper")?,
            None => Vec::new(),
        };
        Ok(Self {
            primary: derive_subkey(&primary, TOKEN_PEPPER_INFO),
            old_peppers: old
                .iter()
                .map(|p| derive_subkey(p, TOKEN_PEPPER_INFO))
                .collect(),
        })
    }

    /// Lowercase hex HMAC-SHA256 of `raw` under the primary pepper subkey.
    /// Use this to store the new hash when `verify` reports `needs_rehash`.
    pub fn hash_token(&self, raw: &str) -> String {
        hex::encode(hmac_sha256(&self.primary, raw.as_bytes()))
    }

    pub fn mint(&self, role: Role) -> MintedToken {
        let token_id: String = OsRng
            .sample_iter(&Alphanumeric)
            .take(TOKEN_ID_LEN)
            .map(char::from)
            .collect();
        let mut secret = Zeroizing::new([0u8; TOKEN_SECRET_BYTES]);
        OsRng.fill_bytes(&mut secret[..]);
        let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(&secret[..]));
        let raw_token = SecretString::new(format!(
            "{TOKEN_PREFIX}_{}_{token_id}_{}",
            role_tag(role),
            encoded.as_str()
        ));
        let token_hash = self.hash_token(raw_token.expose());
        MintedToken {
            token_id,
            raw_token,
            token_hash,
        }
    }

    /// Returns `(valid, needs_rehash)`. Always computes HMACs for every pepper and compares
    /// in constant time, against `NO_ROW_HASH` when no stored hash exists.
    pub fn verify(&self, raw: &str, stored_hash_opt: Option<&str>) -> (bool, bool) {
        let well_formed = Choice::from(u8::from(extract_token_id(raw).is_some()));
        let (stored, row_present) = match stored_hash_opt.and_then(decode_stored_hash) {
            Some(hash) => (hash, Choice::from(1u8)),
            None => (NO_ROW_HASH, Choice::from(0u8)),
        };
        let primary_match = hmac_sha256(&self.primary, raw.as_bytes())
            .as_slice()
            .ct_eq(stored.as_slice());
        let mut old_match = Choice::from(0u8);
        for pepper in &self.old_peppers {
            old_match |= hmac_sha256(pepper, raw.as_bytes())
                .as_slice()
                .ct_eq(stored.as_slice());
        }
        let gate = well_formed & row_present;
        let valid = gate & (primary_match | old_match);
        let needs_rehash = gate & !primary_match & old_match;
        (bool::from(valid), bool::from(needs_rehash))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;

    const P1: [u8; 32] = [0x41; 32];
    const P2: [u8; 32] = [0x42; 32];

    #[test]
    fn mint_format() {
        let ring = TokenPepperRing::new(P1, vec![]);
        for (role, tag) in [(Role::Admin, "adm"), (Role::Approver, "apr"), (Role::Agent, "agt")] {
            let t = ring.mint(role);
            let raw = t.raw_token.expose();
            assert_eq!(raw.len(), TOKEN_TOTAL_LEN);
            assert!(raw.starts_with(&format!("bh_{tag}_{}_", t.token_id)));
            assert_eq!(t.token_id.len(), 12);
            assert!(t.token_id.bytes().all(|b| b.is_ascii_alphanumeric()));
            let secret = &raw[raw.len() - 43..];
            assert_eq!(URL_SAFE_NO_PAD.decode(secret).unwrap().len(), 32);
            assert_eq!(extract_token_id(raw).as_deref(), Some(t.token_id.as_str()));
            assert_eq!(t.token_hash.len(), 64);
            assert!(t.token_hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        }
    }

    #[test]
    fn mints_are_unique() {
        let ring = TokenPepperRing::new(P1, vec![]);
        let a = ring.mint(Role::Agent);
        let b = ring.mint(Role::Agent);
        assert_ne!(a.token_id, b.token_id);
        assert_ne!(a.raw_token.expose(), b.raw_token.expose());
        assert_ne!(a.token_hash, b.token_hash);
    }

    #[test]
    fn extract_rejects_garbage() {
        let ring = TokenPepperRing::new(P1, vec![]);
        let t = ring.mint(Role::Agent);
        let raw = t.raw_token.expose().to_string();
        let secret = &raw[raw.len() - 43..];
        for bad in [
            String::new(),
            "bh".to_string(),
            raw.replacen("bh_", "xx_", 1),
            raw.replacen("_agt_", "_xyz_", 1),
            raw.replacen(&t.token_id, "abc-def-ghij", 1),
            format!("{raw}A"),
            raw[..raw.len() - 1].to_string(),
            format!("bh_agt_{}_{}", t.token_id, "!".repeat(43)),
            format!("bh_agt_{}_{}", "a".repeat(11), &secret[..43]) + "x",
        ] {
            assert!(extract_token_id(&bad).is_none(), "accepted {bad:?}");
        }
    }

    #[test]
    fn verify_primary_and_failures() {
        let ring = TokenPepperRing::new(P1, vec![]);
        let t = ring.mint(Role::Admin);
        let raw = t.raw_token.expose();
        assert_eq!(ring.verify(raw, Some(&t.token_hash)), (true, false));
        assert_eq!(
            ring.verify(raw, Some(&t.token_hash.to_uppercase())),
            (true, false)
        );
        let other = ring.mint(Role::Admin);
        assert_eq!(ring.verify(other.raw_token.expose(), Some(&t.token_hash)), (false, false));
        assert_eq!(ring.verify(raw, None), (false, false));
        assert_eq!(ring.verify(raw, Some("")), (false, false));
        assert_eq!(ring.verify(raw, Some("zz")), (false, false));
        assert_eq!(ring.verify(raw, Some(&t.token_hash[..62])), (false, false));
        assert_eq!(ring.verify(raw, Some(&hex::encode(NO_ROW_HASH))), (false, false));
    }

    #[test]
    fn verify_rejects_malformed_raw_even_with_matching_hash() {
        let ring = TokenPepperRing::new(P1, vec![]);
        let h = ring.hash_token("garbage");
        assert_eq!(ring.verify("garbage", Some(&h)), (false, false));
    }

    #[test]
    fn pepper_rotation_flags_rehash() {
        let old = TokenPepperRing::new(P1, vec![]);
        let t = old.mint(Role::Agent);
        let raw = t.raw_token.expose();

        let rotated = TokenPepperRing::new(P2, vec![P1]);
        assert_eq!(rotated.verify(raw, Some(&t.token_hash)), (true, true));
        let new_hash = rotated.hash_token(raw);
        assert_ne!(new_hash, t.token_hash);
        assert_eq!(rotated.verify(raw, Some(&new_hash)), (true, false));

        let dropped = TokenPepperRing::new(P2, vec![]);
        assert_eq!(dropped.verify(raw, Some(&t.token_hash)), (false, false));
        assert_eq!(rotated.verify(raw, None), (false, false));
    }

    #[test]
    fn hash_uses_hkdf_subkey_not_raw_pepper() {
        let ring = TokenPepperRing::new(P1, vec![]);
        let t = ring.mint(Role::Agent);
        let raw = t.raw_token.expose();
        assert_ne!(t.token_hash, hex::encode(hmac_sha256(&P1, raw.as_bytes())));
        let sub = derive_subkey(&P1, TOKEN_PEPPER_INFO);
        assert_eq!(t.token_hash, hex::encode(hmac_sha256(&sub, raw.as_bytes())));
    }

    #[test]
    fn from_base64_validation() {
        let p = STANDARD.encode(P1);
        let o = STANDARD.encode(P2);
        let ring = TokenPepperRing::from_base64(&p, Some(&o)).unwrap();
        let reference = TokenPepperRing::new(P1, vec![P2]);
        let t = reference.mint(Role::Agent);
        assert_eq!(ring.verify(t.raw_token.expose(), Some(&t.token_hash)), (true, false));
        assert!(TokenPepperRing::from_base64(&p, None).is_ok());
        assert!(TokenPepperRing::from_base64("***", None).is_err());
        assert!(TokenPepperRing::from_base64(&STANDARD.encode([1u8; 31]), None).is_err());
        assert!(TokenPepperRing::from_base64(&STANDARD.encode([0u8; 32]), None).is_err());
        assert!(TokenPepperRing::from_base64(&p, Some("x,y")).is_err());
    }

    #[test]
    fn debug_does_not_leak() {
        let ring = TokenPepperRing::new(P1, vec![]);
        let t = ring.mint(Role::Agent);
        let dbg = format!("{t:?} {ring:?}");
        assert!(!dbg.contains(t.raw_token.expose()));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("65, 65"));
    }
}
