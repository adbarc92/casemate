//! Owner-bound AES-256-GCM vault encryption (wire format v2) with online key rotation.

use crate::common::{
    decode_key_b64, decode_key_csv, derive_subkey, hmac_sha256, is_all_zero, short_key_id,
    KEY_LEN,
};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bulkhead_core::{BulkheadError, Result, SecretBytes};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::Zeroizing;

pub const VAULT_KEY_ID_PREFIX: &str = "k_";
pub const CIPHERTEXT_VERSION: &str = "v2";
pub const FINGERPRINT_PREFIX: &str = "fp_v1_";

const AEAD_KEY_INFO: &[u8] = b"bulkhead/v2/aead-key";
const FINGERPRINT_KEY_INFO: &[u8] = b"bulkhead/v2/fingerprint-key";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// Row identity bound into the AEAD associated data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretOwner<'a> {
    pub tenant: &'a str,
    pub vault: &'a str,
    pub name: &'a str,
    pub version: u64,
}

impl SecretOwner<'_> {
    /// Rejects empty fields and the `|` delimiter / control chars so the AAD is unambiguous.
    fn validate(&self) -> Result<()> {
        for (label, value) in [
            ("tenant", self.tenant),
            ("vault", self.vault),
            ("secret name", self.name),
        ] {
            if value.is_empty() {
                return Err(BulkheadError::InvalidInput(format!(
                    "{label} must not be empty"
                )));
            }
            if value.bytes().any(|b| b == b'|' || b.is_ascii_control()) {
                return Err(BulkheadError::InvalidInput(format!(
                    "{label} contains an AAD delimiter or control character"
                )));
            }
        }
        Ok(())
    }
}

/// Master KEK ring: one primary key for new writes plus old keys accepted for decrypt/rewrap.
/// Derived AEAD ciphers and the fingerprint subkey are cached once at construction so hot-path
/// `encrypt`/`decrypt`/`fingerprint` calls avoid repeated HKDF + AES key-schedule expansion.
pub struct VaultKeyring {
    primary_key_id: String,
    primary_cipher: Aes256Gcm,
    primary_fp_key: Zeroizing<[u8; KEY_LEN]>,
    old_ciphers: BTreeMap<String, Aes256Gcm>,
}

impl fmt::Debug for VaultKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultKeyring")
            .field("primary_key_id", &self.primary_key_id)
            .field("old_key_ids", &self.old_ciphers.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

struct ParsedCiphertext<'a> {
    key_id: &'a str,
    blob: Vec<u8>,
}

impl<'a> ParsedCiphertext<'a> {
    fn parse(stored: &'a str) -> Result<Self> {
        let mut parts = stored.splitn(3, '.');
        if parts.next() != Some(CIPHERTEXT_VERSION) {
            return Err(BulkheadError::CryptoError(
                "unsupported ciphertext format: only v2 owner-bound AEAD is accepted".into(),
            ));
        }
        let (Some(key_id), Some(b64)) = (parts.next(), parts.next()) else {
            return Err(BulkheadError::CryptoError(
                "malformed v2 ciphertext: expected v2.<key_id>.<b64>".into(),
            ));
        };
        if !is_valid_vault_key_id(key_id) {
            return Err(BulkheadError::CryptoError(
                "malformed v2 ciphertext key id".into(),
            ));
        }
        let blob = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|_| BulkheadError::CryptoError("malformed v2 ciphertext body".into()))?;
        if blob.len() < NONCE_LEN + TAG_LEN {
            return Err(BulkheadError::CryptoError(
                "v2 ciphertext body is too short".into(),
            ));
        }
        Ok(Self { key_id, blob })
    }
}

fn is_valid_vault_key_id(id: &str) -> bool {
    id.len() == VAULT_KEY_ID_PREFIX.len() + 8
        && id.starts_with(VAULT_KEY_ID_PREFIX)
        && id[VAULT_KEY_ID_PREFIX.len()..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn vault_key_id(key: &[u8; KEY_LEN]) -> String {
    short_key_id(VAULT_KEY_ID_PREFIX, key)
}

fn aead_cipher(master: &[u8; KEY_LEN]) -> Result<Aes256Gcm> {
    use aes_gcm::aead::KeyInit;
    let subkey = derive_subkey(master, AEAD_KEY_INFO);
    Aes256Gcm::new_from_slice(&subkey[..])
        .map_err(|_| BulkheadError::CryptoError("invalid AEAD key length".into()))
}

fn build_aad(key_id: &str, owner: &SecretOwner<'_>) -> String {
    format!(
        "bulkhead:v2|key={key_id}|tenant={}|vault={}|secret={}|ver={}",
        owner.tenant, owner.vault, owner.name, owner.version
    )
}

impl VaultKeyring {
    pub fn new(primary: [u8; KEY_LEN], old_keys: Vec<[u8; KEY_LEN]>) -> Result<Self> {
        let primary = Zeroizing::new(primary);
        let old_keys = Zeroizing::new(old_keys);
        Self::from_zeroizing(
            primary,
            old_keys.iter().map(|k| Zeroizing::new(*k)).collect(),
        )
    }

    pub fn from_base64(primary_b64: &str, old_b64_csv: Option<&str>) -> Result<Self> {
        let primary = decode_key_b64(primary_b64, "vault primary key")?;
        let old = match old_b64_csv {
            Some(csv) => decode_key_csv(csv, "vault old key")?,
            None => Vec::new(),
        };
        Self::from_zeroizing(primary, old)
    }

    fn from_zeroizing(
        primary: Zeroizing<[u8; KEY_LEN]>,
        old: Vec<Zeroizing<[u8; KEY_LEN]>>,
    ) -> Result<Self> {
        if is_all_zero(&primary) {
            return Err(BulkheadError::InvalidInput(
                "vault primary key must not be all-zero".into(),
            ));
        }
        let primary_key_id = vault_key_id(&primary);
        let mut old_keys: BTreeMap<String, Zeroizing<[u8; KEY_LEN]>> = BTreeMap::new();
        for (idx, key) in old.into_iter().enumerate() {
            if is_all_zero(&key) {
                return Err(BulkheadError::InvalidInput(format!(
                    "vault old key {idx} must not be all-zero"
                )));
            }
            let id = vault_key_id(&key);
            if id == primary_key_id {
                if key[..] == primary[..] {
                    continue;
                }
                return Err(BulkheadError::CryptoError(
                    "vault key id collision between distinct keys".into(),
                ));
            }
            match old_keys.get(&id) {
                Some(existing) if existing[..] == key[..] => {}
                Some(_) => {
                    return Err(BulkheadError::CryptoError(
                        "vault key id collision between distinct keys".into(),
                    ))
                }
                None => {
                    old_keys.insert(id, key);
                }
            }
        }
        let primary_cipher = aead_cipher(&primary)?;
        let primary_fp_key = derive_subkey(&primary, FINGERPRINT_KEY_INFO);
        let mut old_ciphers = BTreeMap::new();
        for (id, key) in &old_keys {
            old_ciphers.insert(id.clone(), aead_cipher(key)?);
        }
        Ok(Self {
            primary_key_id,
            primary_cipher,
            primary_fp_key,
            old_ciphers,
        })
    }

    pub fn primary_key_id(&self) -> &str {
        &self.primary_key_id
    }

    fn cipher_for_id(&self, key_id: &str) -> Result<&Aes256Gcm> {
        if key_id == self.primary_key_id {
            return Ok(&self.primary_cipher);
        }
        self.old_ciphers
            .get(key_id)
            .ok_or_else(|| BulkheadError::CryptoError(format!("unknown vault key id '{key_id}'")))
    }

    pub fn encrypt(&self, owner: &SecretOwner<'_>, plaintext: &SecretBytes) -> Result<String> {
        owner.validate()?;
        let cipher = &self.primary_cipher;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut nonce_bytes)
            .map_err(|_| BulkheadError::CryptoError("CSPRNG failure generating nonce".into()))?;
        let aad = build_aad(&self.primary_key_id, owner);
        let sealed = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext.expose_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| BulkheadError::CryptoError("AEAD encryption failed".into()))?;
        let mut blob = Vec::with_capacity(NONCE_LEN + sealed.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&sealed);
        Ok(format!(
            "{CIPHERTEXT_VERSION}.{}.{}",
            self.primary_key_id,
            URL_SAFE_NO_PAD.encode(&blob)
        ))
    }

    fn decrypt_parsed(
        &self,
        owner: &SecretOwner<'_>,
        parsed: &ParsedCiphertext<'_>,
    ) -> Result<SecretBytes> {
        let cipher = self.cipher_for_id(parsed.key_id)?;
        let aad = build_aad(parsed.key_id, owner);
        let (nonce, sealed) = parsed.blob.split_at(NONCE_LEN);
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: sealed,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                BulkheadError::CryptoError(
                    "ciphertext authentication failed (owner binding, key, or data mismatch)"
                        .into(),
                )
            })?;
        Ok(SecretBytes::new(plaintext))
    }

    /// Strict v2-only decrypt. There is no AAD-less legacy fallback.
    pub fn decrypt(&self, owner: &SecretOwner<'_>, stored: &str) -> Result<SecretBytes> {
        owner.validate()?;
        let parsed = ParsedCiphertext::parse(stored)?;
        self.decrypt_parsed(owner, &parsed)
    }

    /// Always authenticates `stored`; re-encrypts under the primary key when it was sealed
    /// under an old key. Returns `(ciphertext, changed)`.
    pub fn rewrap(&self, owner: &SecretOwner<'_>, stored: &str) -> Result<(String, bool)> {
        owner.validate()?;
        let parsed = ParsedCiphertext::parse(stored)?;
        let plaintext = self.decrypt_parsed(owner, &parsed)?;
        if parsed.key_id == self.primary_key_id {
            return Ok((stored.to_owned(), false));
        }
        Ok((self.encrypt(owner, &plaintext)?, true))
    }

    /// Keyed fingerprint `fp_v1_<16 hex>` under an HKDF subkey of the primary KEK.
    /// Fingerprints change when the primary key rotates.
    pub fn fingerprint(&self, secret: &SecretBytes) -> Result<String> {
        let hex = hex::encode(hmac_sha256(&self.primary_fp_key, secret.expose_bytes()));
        Ok(format!("{FINGERPRINT_PREFIX}{}", &hex[..16]))
    }
}

/// SHA-256 hex of the canonical JSON array of sorted, deduplicated targets.
/// Equal to `canonical_sha256_hex(&sorted_dedup_targets)`.
pub fn destination_pin_hash(allowed_targets: &[String]) -> String {
    let mut targets: Vec<&str> = allowed_targets.iter().map(String::as_str).collect();
    targets.sort_unstable();
    targets.dedup();
    let mut hasher = Sha256::new();
    hasher.update(b"[");
    for (idx, t) in targets.iter().enumerate() {
        if idx > 0 {
            hasher.update(b",");
        }
        hasher.update(json_quote(t).as_bytes());
    }
    hasher.update(b"]");
    hex::encode(hasher.finalize())
}

fn json_quote(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32 as usize;
                out.push_str("\\u00");
                out.push(HEX[code >> 4] as char);
                out.push(HEX[code & 0xf] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use bulkhead_core::canonical_sha256_hex;

    const K1: [u8; 32] = [0x11; 32];
    const K2: [u8; 32] = [0x22; 32];

    fn owner() -> SecretOwner<'static> {
        SecretOwner {
            tenant: "openbarclay",
            vault: "prod",
            name: "STRIPE_SECRET_KEY",
            version: 1,
        }
    }

    fn secret() -> SecretBytes {
        SecretBytes::from_slice(b"sk_live_abc123")
    }

    #[test]
    fn roundtrip_and_wire_format() {
        let ring = VaultKeyring::new(K1, vec![]).unwrap();
        let ct = ring.encrypt(&owner(), &secret()).unwrap();
        let parts: Vec<&str> = ct.splitn(3, '.').collect();
        assert_eq!(parts[0], "v2");
        assert_eq!(parts[1], ring.primary_key_id());
        assert!(is_valid_vault_key_id(parts[1]));
        let blob = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        assert_eq!(blob.len(), NONCE_LEN + secret().len() + TAG_LEN);
        assert!(!ct.contains("sk_live"));
        let pt = ring.decrypt(&owner(), &ct).unwrap();
        assert_eq!(pt.expose_bytes(), b"sk_live_abc123");
    }

    #[test]
    fn key_id_is_sha256_prefix() {
        let ring = VaultKeyring::new(K1, vec![]).unwrap();
        let expected = format!("k_{}", &hex::encode(Sha256::digest(K1))[..8]);
        assert_eq!(ring.primary_key_id(), expected);
    }

    #[test]
    fn nonces_are_fresh() {
        let ring = VaultKeyring::new(K1, vec![]).unwrap();
        let a = ring.encrypt(&owner(), &secret()).unwrap();
        let b = ring.encrypt(&owner(), &secret()).unwrap();
        assert_ne!(a, b);
        let na = &URL_SAFE_NO_PAD.decode(a.splitn(3, '.').nth(2).unwrap()).unwrap()[..12];
        let nb = &URL_SAFE_NO_PAD.decode(b.splitn(3, '.').nth(2).unwrap()).unwrap()[..12];
        assert_ne!(na, nb);
    }

    #[test]
    fn aad_binds_tenant_vault_name_and_version() {
        let ring = VaultKeyring::new(K1, vec![]).unwrap();
        let ct = ring.encrypt(&owner(), &secret()).unwrap();
        let variants = [
            SecretOwner { tenant: "other", ..owner() },
            SecretOwner { vault: "staging", ..owner() },
            SecretOwner { name: "OTHER_KEY", ..owner() },
            SecretOwner { version: 2, ..owner() },
            SecretOwner { version: 0, ..owner() },
        ];
        for o in variants {
            assert!(ring.decrypt(&o, &ct).is_err(), "decrypted under {o:?}");
        }
    }

    #[test]
    fn tampered_body_and_header_rejected() {
        let ring = VaultKeyring::new(K1, vec![K2]).unwrap();
        let ct = ring.encrypt(&owner(), &secret()).unwrap();
        let (head, body) = ct.rsplit_once('.').unwrap();
        let mut blob = URL_SAFE_NO_PAD.decode(body).unwrap();
        for i in [0, NONCE_LEN, blob.len() - 1] {
            let mut t = blob.clone();
            t[i] ^= 0x01;
            let forged = format!("{head}.{}", URL_SAFE_NO_PAD.encode(&t));
            assert!(ring.decrypt(&owner(), &forged).is_err());
        }
        blob.truncate(blob.len() - 1);
        let truncated = format!("{head}.{}", URL_SAFE_NO_PAD.encode(&blob));
        assert!(ring.decrypt(&owner(), &truncated).is_err());
        // Swap header key id to the other known key.
        let other_id = vault_key_id(&K2);
        let swapped = ct.replacen(ring.primary_key_id(), &other_id, 1);
        assert!(ring.decrypt(&owner(), &swapped).is_err());
    }

    #[test]
    fn legacy_and_malformed_formats_rejected() {
        let ring = VaultKeyring::new(K1, vec![]).unwrap();
        let ct = ring.encrypt(&owner(), &secret()).unwrap();
        let body = ct.splitn(3, '.').nth(2).unwrap().to_string();
        let kid = ring.primary_key_id().to_string();
        for bad in [
            format!("v1.{body}"),
            format!("v1.{kid}.{body}"),
            body.clone(),
            format!("V2.{kid}.{body}"),
            format!("v3.{kid}.{body}"),
            format!("v2.{body}"),
            "v2".to_string(),
            format!("v2.{kid}"),
            format!("v2.{kid}."),
            format!("v2.K_ABCDEF12.{body}"),
            format!("v2.k_123.{body}"),
            format!("v2.{kid}.{body}="),
            format!("v2.{kid}.{body}.extra"),
            format!("v2.{kid}.AAAA"),
            String::new(),
        ] {
            assert!(ring.decrypt(&owner(), &bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn unknown_key_id_rejected() {
        let a = VaultKeyring::new(K1, vec![]).unwrap();
        let b = VaultKeyring::new(K2, vec![]).unwrap();
        let ct = a.encrypt(&owner(), &secret()).unwrap();
        let err = b.decrypt(&owner(), &ct).unwrap_err();
        assert!(matches!(err, BulkheadError::CryptoError(_)));
    }

    #[test]
    fn rotation_and_rewrap() {
        let old = VaultKeyring::new(K1, vec![]).unwrap();
        let ct_old = old.encrypt(&owner(), &secret()).unwrap();

        let rotated = VaultKeyring::new(K2, vec![K1]).unwrap();
        assert_eq!(
            rotated.decrypt(&owner(), &ct_old).unwrap().expose_bytes(),
            b"sk_live_abc123"
        );
        let (ct_new, changed) = rotated.rewrap(&owner(), &ct_old).unwrap();
        assert!(changed);
        assert!(ct_new.starts_with(&format!("v2.{}.", rotated.primary_key_id())));

        let (same, changed_again) = rotated.rewrap(&owner(), &ct_new).unwrap();
        assert!(!changed_again);
        assert_eq!(same, ct_new);

        let new_only = VaultKeyring::new(K2, vec![]).unwrap();
        assert!(new_only.decrypt(&owner(), &ct_old).is_err());
        assert_eq!(
            new_only.decrypt(&owner(), &ct_new).unwrap().expose_bytes(),
            b"sk_live_abc123"
        );

        // Rewrap still enforces the owner binding.
        let wrong = SecretOwner { version: 9, ..owner() };
        assert!(rotated.rewrap(&wrong, &ct_old).is_err());
        assert!(rotated.rewrap(&wrong, &ct_new).is_err());
    }

    #[test]
    fn rewrap_rejects_tampered_primary_ciphertext() {
        let ring = VaultKeyring::new(K1, vec![]).unwrap();
        let ct = ring.encrypt(&owner(), &secret()).unwrap();
        let (head, body) = ct.rsplit_once('.').unwrap();
        let mut blob = URL_SAFE_NO_PAD.decode(body).unwrap();
        blob[NONCE_LEN] ^= 0x80;
        let forged = format!("{head}.{}", URL_SAFE_NO_PAD.encode(&blob));
        assert!(ring.rewrap(&owner(), &forged).is_err());
    }

    #[test]
    fn constructor_validation() {
        assert!(VaultKeyring::new([0u8; 32], vec![]).is_err());
        assert!(VaultKeyring::new(K1, vec![[0u8; 32]]).is_err());
        let r = VaultKeyring::new(K1, vec![K1, K2, K2]).unwrap();
        assert_eq!(r.old_ciphers.len(), 1);

        let p = STANDARD.encode(K1);
        let o = format!("{},{}", STANDARD.encode(K2), STANDARD.encode([0x33u8; 32]));
        let r = VaultKeyring::from_base64(&p, Some(&o)).unwrap();
        assert_eq!(r.primary_key_id(), vault_key_id(&K1));
        assert_eq!(r.old_ciphers.len(), 2);
        assert!(VaultKeyring::from_base64(&p, None).is_ok());
        assert!(VaultKeyring::from_base64(&p, Some("")).is_ok());
        assert!(VaultKeyring::from_base64("%%%", None).is_err());
        assert!(VaultKeyring::from_base64(&STANDARD.encode([1u8; 31]), None).is_err());
        assert!(VaultKeyring::from_base64(&STANDARD.encode([1u8; 33]), None).is_err());
        assert!(VaultKeyring::from_base64(&p, Some("bad!")).is_err());
        assert!(VaultKeyring::from_base64(&p, Some(&STANDARD.encode([1u8; 16]))).is_err());
    }

    #[test]
    fn owner_fields_cannot_inject_aad_delimiters() {
        let ring = VaultKeyring::new(K1, vec![]).unwrap();
        for o in [
            SecretOwner { tenant: "a|vault=b", ..owner() },
            SecretOwner { vault: "x|secret=Y", ..owner() },
            SecretOwner { name: "N\n", ..owner() },
            SecretOwner { tenant: "", ..owner() },
        ] {
            assert!(ring.encrypt(&o, &secret()).is_err());
        }
        let ct = ring.encrypt(&owner(), &secret()).unwrap();
        assert!(ring
            .decrypt(&SecretOwner { tenant: "a|b", ..owner() }, &ct)
            .is_err());
    }

    #[test]
    fn hkdf_separation_master_is_not_aead_key() {
        use aes_gcm::aead::KeyInit;
        let ring = VaultKeyring::new(K1, vec![]).unwrap();
        let ct = ring.encrypt(&owner(), &secret()).unwrap();
        let blob = URL_SAFE_NO_PAD.decode(ct.splitn(3, '.').nth(2).unwrap()).unwrap();
        let raw = Aes256Gcm::new_from_slice(&K1).unwrap();
        let aad = build_aad(ring.primary_key_id(), &owner());
        let res = raw.decrypt(
            Nonce::from_slice(&blob[..NONCE_LEN]),
            Payload { msg: &blob[NONCE_LEN..], aad: aad.as_bytes() },
        );
        assert!(res.is_err());
    }

    #[test]
    fn fingerprint_format_and_separation() {
        let ring = VaultKeyring::new(K1, vec![]).unwrap();
        let fp = ring.fingerprint(&secret()).unwrap();
        assert!(fp.starts_with("fp_v1_"));
        assert_eq!(fp.len(), 6 + 16);
        assert!(fp[6..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(fp, ring.fingerprint(&secret()).unwrap());
        assert_ne!(fp, ring.fingerprint(&SecretBytes::from_slice(b"other")).unwrap());
        let other = VaultKeyring::new(K2, vec![]).unwrap();
        assert_ne!(fp, other.fingerprint(&secret()).unwrap());

        let raw = hex::encode(hmac_sha256(&K1, secret().expose_bytes()));
        assert_ne!(&fp[6..], &raw[..16]);
        let aead_sub = derive_subkey(&K1, AEAD_KEY_INFO);
        let via_aead = hex::encode(hmac_sha256(&aead_sub, secret().expose_bytes()));
        assert_ne!(&fp[6..], &via_aead[..16]);
        let fp_sub = derive_subkey(&K1, FINGERPRINT_KEY_INFO);
        let expected = hex::encode(hmac_sha256(&fp_sub, secret().expose_bytes()));
        assert_eq!(&fp[6..], &expected[..16]);
    }

    #[test]
    fn debug_does_not_leak_keys() {
        let ring = VaultKeyring::new(K1, vec![K2]).unwrap();
        let dbg = format!("{ring:?}");
        assert!(dbg.contains(ring.primary_key_id()));
        assert!(!dbg.contains("17, 17"));
        assert!(!dbg.contains(&hex::encode(K1)));
        assert!(!dbg.contains(&STANDARD.encode(K1)));
    }

    #[test]
    fn destination_pin_hash_is_canonical() {
        let a = vec!["fly:app".to_string(), "cf-pages:cutcard".to_string()];
        let b = vec![
            "cf-pages:cutcard".to_string(),
            "fly:app".to_string(),
            "fly:app".to_string(),
        ];
        assert_eq!(destination_pin_hash(&a), destination_pin_hash(&b));
        assert_ne!(
            destination_pin_hash(&a),
            destination_pin_hash(&["fly:app".to_string()])
        );
        let sorted = vec!["cf-pages:cutcard".to_string(), "fly:app".to_string()];
        assert_eq!(destination_pin_hash(&a), canonical_sha256_hex(&sorted).unwrap());
        assert_eq!(
            destination_pin_hash(&[]),
            canonical_sha256_hex(&Vec::<String>::new()).unwrap()
        );
        let odd = vec![
            "q\"uote".to_string(),
            "back\\slash".to_string(),
            "ctl\u{01}\u{1f}\n\t\r\u{08}\u{0c}".to_string(),
            "uni\u{e9}\u{1F600}".to_string(),
            "del\u{7f}/".to_string(),
        ];
        let mut odd_sorted = odd.clone();
        odd_sorted.sort();
        assert_eq!(
            destination_pin_hash(&odd),
            canonical_sha256_hex(&odd_sorted).unwrap()
        );
        // No delimiter ambiguity: ["a,b"] != ["a","b"].
        assert_ne!(
            destination_pin_hash(&["a,b".to_string()]),
            destination_pin_hash(&["a".to_string(), "b".to_string()])
        );
    }
}
