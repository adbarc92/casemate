//! Broker configuration and process hardening.

use casemate_adapters::{AdapterEndpointConfig, HttpCapabilityConfig};
use casemate_core::Result;
use casemate_crypto::{ApproverVerifyingRing, KillSwitchVerifier, TokenPepperRing, VaultKeyring};

pub const DEFAULT_MAX_BODY_BYTES: usize = 1_048_576;

pub struct BrokerConfig {
    pub vault_keyring: VaultKeyring,
    pub token_peppers: TokenPepperRing,
    pub approver_ring: ApproverVerifyingRing,
    pub killswitch_verifier: KillSwitchVerifier,
    pub adapter_config: AdapterEndpointConfig,
    pub capability_config: HttpCapabilityConfig,
    pub max_body_bytes: usize,
    /// With no stored signed kill switch, run at level 4 (fail closed).
    pub require_signed_killswitch: bool,
}

impl BrokerConfig {
    /// Uses the default body limit and requires a signed kill switch.
    pub fn new(
        vault_keyring: VaultKeyring,
        token_peppers: TokenPepperRing,
        approver_ring: ApproverVerifyingRing,
        killswitch_verifier: KillSwitchVerifier,
        adapter_config: AdapterEndpointConfig,
        capability_config: HttpCapabilityConfig,
    ) -> Self {
        Self {
            vault_keyring,
            token_peppers,
            approver_ring,
            killswitch_verifier,
            adapter_config,
            capability_config,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            require_signed_killswitch: true,
        }
    }
}

impl std::fmt::Debug for BrokerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrokerConfig")
            .field("vault_keyring", &self.vault_keyring)
            .field("token_peppers", &self.token_peppers)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("require_signed_killswitch", &self.require_signed_killswitch)
            .finish_non_exhaustive()
    }
}

/// Sets `RLIMIT_CORE = 0` so a crash cannot write decrypted secrets to disk.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn disable_core_dumps() -> Result<()> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid, initialized rlimit that outlives the call; the kernel
    // only reads it.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) };
    if rc != 0 {
        return Err(casemate_core::CasemateError::Internal(format!(
            "setrlimit(RLIMIT_CORE, 0) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// No-op on non-unix platforms.
#[cfg(not(unix))]
pub fn disable_core_dumps() -> Result<()> {
    Ok(())
}
