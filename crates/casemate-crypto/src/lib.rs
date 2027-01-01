//! Cryptography primitives for Casemate: owner-bound v2 AEAD vault with key rotation,
//! HKDF-peppered bearer tokens, Ed25519 approval seals, and a signed kill switch.
#![forbid(unsafe_code)]

mod common;

pub mod approval;
pub mod killswitch;
pub mod tokens;
pub mod vault;

pub use approval::{
    key_id_for_verifying_key, sign_approval, ApproverVerifyingRing, ExpectedApproval,
    APPROVER_KEY_ID_PREFIX, MAX_JTI_LEN, MIN_JTI_LEN,
};
pub use killswitch::{
    check_action_allowed, sign_killswitch, KillSwitchVerifier, DEAD_MAN_FLOOR_LEVEL,
    KILLSWITCH_PAYLOAD_VERSION, MAX_KILLSWITCH_LEVEL,
};
pub use tokens::{
    extract_token_id, MintedToken, TokenPepperRing, TOKEN_ID_LEN, TOKEN_PREFIX,
    TOKEN_SECRET_B64_LEN, TOKEN_TOTAL_LEN,
};
pub use vault::{
    destination_pin_hash, SecretOwner, VaultKeyring, CIPHERTEXT_VERSION, FINGERPRINT_PREFIX,
    VAULT_KEY_ID_PREFIX,
};

#[cfg(test)]
mod tests {
    const SOURCES: &[(&str, &str)] = &[
        ("lib.rs", include_str!("lib.rs")),
        ("common.rs", include_str!("common.rs")),
        ("vault.rs", include_str!("vault.rs")),
        ("tokens.rs", include_str!("tokens.rs")),
        ("approval.rs", include_str!("approval.rs")),
        ("killswitch.rs", include_str!("killswitch.rs")),
    ];

    /// Frozen invariant: no code path in this crate reads process environment variables,
    /// so nothing (kill switch included) can be bypassed via the environment.
    #[test]
    fn no_environment_variable_access_anywhere_in_crate() {
        let needles = [
            ["std", "::", "env"].concat(),
            ["env", "::", "var"].concat(),
            ["env", "!("].concat(),
            ["var", "_os("].concat(),
        ];
        for (file, src) in SOURCES {
            for needle in &needles {
                assert!(!src.contains(needle.as_str()), "{file} contains {needle}");
            }
        }
    }
}
