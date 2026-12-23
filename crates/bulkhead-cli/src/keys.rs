use crate::{cli::Options, print_json};
use anyhow::{anyhow, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use bulkhead_core::{
    KillSwitchPayload, SecretBytes, SecretString, SignedKillSwitch, KILLSWITCH_DOMAIN_V1,
};
use bulkhead_crypto::{
    key_id_for_verifying_key, sign_killswitch, ApproverVerifyingRing, KillSwitchVerifier,
    TokenPepperRing, VaultKeyring, KILLSWITCH_PAYLOAD_VERSION,
};
use bulkhead_server::BrokerConfig;
use chrono::Utc;
use ed25519_dalek::SigningKey;
use rand::{rngs::OsRng, RngCore};
use serde_json::json;
use std::{fs, io::Write, path::Path};
use tempfile::NamedTempFile;

fn read_key(path: &Path) -> Result<SecretString> {
    fs::read_to_string(path)
        .map(SecretString::new)
        .with_context(|| format!("cannot read key {}", path.display()))
}

pub fn config(opts: &mut Options) -> Result<BrokerConfig> {
    let load = |value: Option<String>, file: &str| match value {
        Some(v) => Ok(SecretString::new(v)),
        None => read_key(&opts.keys_dir.join(file)),
    };
    let master = load(opts.master_key_b64.take(), "master.key")?;
    let pepper = load(opts.token_pepper_b64.take(), "token_pepper.key")?;
    let old_master = opts.master_key_old_b64.take().map(SecretString::new);
    let old_pepper = opts.token_pepper_old_b64.take().map(SecretString::new);
    let approver = load(opts.approver_pubkey_b64.take(), "approver.pub")?;
    let switch = load(opts.killswitch_pubkey_b64.take(), "killswitch.pub")?;
    Ok(BrokerConfig::new(
        VaultKeyring::from_base64(
            master.expose().trim(),
            old_master.as_ref().map(SecretString::expose),
        )?,
        TokenPepperRing::from_base64(
            pepper.expose().trim(),
            old_pepper.as_ref().map(SecretString::expose),
        )?,
        ApproverVerifyingRing::from_base64_csv(approver.expose())?,
        KillSwitchVerifier::new(ApproverVerifyingRing::from_base64_csv(switch.expose())?),
        Default::default(),
        Default::default(),
    ))
}

pub fn signing_key(path: &Path) -> Result<SigningKey> {
    let key = read_key(path)?;
    let bytes = SecretBytes::new(
        STANDARD
            .decode(key.expose().trim())
            .map_err(|_| anyhow!("invalid base64 signing key"))?,
    );
    Ok(SigningKey::from_bytes(
        bytes
            .expose_bytes()
            .try_into()
            .context("expected a 32-byte signing key")?,
    ))
}

pub fn signed_switch(
    key: &SigningKey,
    level: u8,
    seq: u64,
    reason: String,
) -> Result<SignedKillSwitch> {
    Ok(sign_killswitch(
        key,
        KillSwitchPayload {
            domain: KILLSWITCH_DOMAIN_V1.into(),
            version: KILLSWITCH_PAYLOAD_VERSION,
            level,
            seq,
            reason,
            heartbeat_at: Utc::now().to_rfc3339(),
            signer_key_id: key_id_for_verifying_key(&key.verifying_key()),
        },
    )?)
}

// Stage on the destination filesystem so a partial write never publishes a key.
// tempfile creates private files with mode 0600 on Unix.
pub fn stage(path: &Path, force: bool) -> Result<NamedTempFile> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        ensure!(
            force && meta.is_file(),
            "refusing to overwrite {}",
            path.display()
        );
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    NamedTempFile::new_in(dir).with_context(|| format!("cannot create file in {}", dir.display()))
}

pub fn publish(mut file: NamedTempFile, path: &Path, data: &[u8], force: bool) -> Result<()> {
    file.write_all(data)?;
    file.as_file().sync_all()?;
    if force {
        file.persist(path)
    } else {
        file.persist_noclobber(path)
    }
    .with_context(|| format!("cannot publish {}", path.display()))?;
    Ok(())
}

fn random_base64() -> SecretString {
    let mut bytes = vec![0; 32];
    OsRng.fill_bytes(&mut bytes);
    let bytes = SecretBytes::new(bytes);
    SecretString::new(STANDARD.encode(bytes.expose_bytes()))
}

pub fn init(dir: &Path, force: bool) -> Result<()> {
    fs::create_dir_all(dir)?;
    let approver = SigningKey::generate(&mut OsRng);
    let switch = SigningKey::generate(&mut OsRng);
    let initial = signed_switch(&switch, 0, 0, "initial".into())?;
    let encoded = |bytes: &[u8]| SecretString::new(STANDARD.encode(bytes));
    let files = [
        ("master.key", random_base64()),
        ("token_pepper.key", random_base64()),
        ("approver.ed25519", encoded(approver.as_bytes())),
        ("approver.pub", encoded(approver.verifying_key().as_bytes())),
        ("killswitch.ed25519", encoded(switch.as_bytes())),
        ("killswitch.pub", encoded(switch.verifying_key().as_bytes())),
        (
            "killswitch.initial.json",
            SecretString::new(serde_json::to_string_pretty(&initial)?),
        ),
    ];
    let paths: Vec<_> = files.iter().map(|(name, _)| dir.join(name)).collect();
    let staged = paths
        .iter()
        .map(|p| stage(p, force))
        .collect::<Result<Vec<_>>>()?;
    for ((path, file), (_, data)) in paths.iter().zip(staged).zip(files) {
        publish(file, path, data.as_bytes(), force)?;
    }
    print_json(&json!({
        "approver_key_id":key_id_for_verifying_key(&approver.verifying_key()),
        "killswitch_key_id":initial.payload.signer_key_id,
        "paths":paths,
    }))
}
