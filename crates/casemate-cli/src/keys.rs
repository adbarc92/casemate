use crate::{cli::Options, print_json};
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use casemate_core::{
    KillSwitchPayload, SecretBytes, SecretString, SignedKillSwitch, KILLSWITCH_DOMAIN_V1,
};
use casemate_crypto::{
    key_id_for_verifying_key, sign_killswitch, ApproverVerifyingRing, KillSwitchVerifier,
    TokenPepperRing, VaultKeyring, KILLSWITCH_PAYLOAD_VERSION,
};
use casemate_server::BrokerConfig;
use chrono::Utc;
use ed25519_dalek::SigningKey;
use rand::{rngs::OsRng, RngCore};
use serde_json::json;
use std::{env::VarError, fs, io::Write, path::Path};
use tempfile::NamedTempFile;

/// Read a secret keyfile only after confirming it is private to the current user.
pub fn read_private_key(path: &Path) -> Result<SecretString> {
    verify_private_acl(path)
        .with_context(|| format!("refusing to read key {}", path.display()))?;
    fs::read_to_string(path)
        .map(SecretString::new)
        .with_context(|| format!("cannot read key {}", path.display()))
}

/// Public keys may be world-readable.
pub fn read_public_key(path: &Path) -> Result<SecretString> {
    fs::read_to_string(path)
        .map(SecretString::new)
        .with_context(|| format!("cannot read key {}", path.display()))
}

// A present-but-empty or invalid value is returned so it fails closed later
// instead of silently falling back to a keyfile. Errors never include values.
fn env_secret(name: &str) -> Result<Option<SecretString>> {
    match std::env::var(name) {
        Ok(v) => Ok(Some(SecretString::new(v))),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(raw)) => {
            drop(SecretBytes::new(raw.into_encoded_bytes()));
            bail!("{name} is not valid UTF-8")
        }
    }
}

pub fn vault_keyring(opts: &Options) -> Result<VaultKeyring> {
    let master = match env_secret("CASEMATE_MASTER_KEY_B64")? {
        Some(v) => v,
        None => read_private_key(&opts.keys_dir.join("master.key"))?,
    };
    let old_master = env_secret("CASEMATE_MASTER_KEY_OLD_B64")?;
    Ok(VaultKeyring::from_base64(
        master.expose().trim(),
        old_master.as_ref().map(SecretString::expose),
    )?)
}

pub fn runtime_token_pepper_ring(opts: &Options) -> Result<TokenPepperRing> {
    let pepper = match env_secret("CASEMATE_TOKEN_PEPPER_B64")? {
        Some(v) => v,
        None => read_private_key(&opts.keys_dir.join("token_pepper.key"))?,
    };
    let old_pepper = env_secret("CASEMATE_TOKEN_PEPPER_OLD_B64")?;
    Ok(TokenPepperRing::from_base64(
        pepper.expose().trim(),
        old_pepper.as_ref().map(SecretString::expose),
    )?)
}

pub fn runtime_approver_ring(opts: &Options) -> Result<ApproverVerifyingRing> {
    let approver = match &opts.approver_pubkey_b64 {
        Some(v) => SecretString::new(v.clone()),
        None => read_public_key(&opts.keys_dir.join("approver.pub"))?,
    };
    Ok(ApproverVerifyingRing::from_base64_csv(approver.expose())?)
}

pub fn killswitch_verifier(opts: &Options) -> Result<KillSwitchVerifier> {
    let switch = match &opts.killswitch_pubkey_b64 {
        Some(v) => SecretString::new(v.clone()),
        None => read_public_key(&opts.keys_dir.join("killswitch.pub"))?,
    };
    Ok(KillSwitchVerifier::new(
        ApproverVerifyingRing::from_base64_csv(switch.expose())?,
    ))
}

pub fn config(opts: &mut Options) -> Result<BrokerConfig> {
    let private = |name: &str, file: &str| match env_secret(name)? {
        Some(v) => Ok(v),
        None => read_private_key(&opts.keys_dir.join(file)),
    };
    let master = private("CASEMATE_MASTER_KEY_B64", "master.key")?;
    let pepper = private("CASEMATE_TOKEN_PEPPER_B64", "token_pepper.key")?;
    let old_master = env_secret("CASEMATE_MASTER_KEY_OLD_B64")?;
    let old_pepper = env_secret("CASEMATE_TOKEN_PEPPER_OLD_B64")?;
    let public = |value: Option<String>, file: &str| match value {
        Some(v) => Ok(SecretString::new(v)),
        None => read_public_key(&opts.keys_dir.join(file)),
    };
    let approver = public(opts.approver_pubkey_b64.take(), "approver.pub")?;
    let switch = public(opts.killswitch_pubkey_b64.take(), "killswitch.pub")?;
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
    let key = read_private_key(path)?;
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
// The empty temp file is restricted to the current user before any secret
// bytes are written to it.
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
    let file = NamedTempFile::new_in(dir)
        .with_context(|| format!("cannot create file in {}", dir.display()))?;
    tighten_private_acl(file.path())
        .with_context(|| format!("cannot make staged file for {} private", path.display()))?;
    Ok(file)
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
    if let Err(err) = verify_private_acl(path) {
        // Do not leave secret bytes behind a permissive ACL.
        let msg = match fs::remove_file(path) {
            Ok(()) => format!(
                "{} was not private after publishing and was removed",
                path.display()
            ),
            Err(rm_err) => format!(
                "{} was not private after publishing and could not be removed ({rm_err})",
                path.display()
            ),
        };
        return Err(err.context(msg));
    }
    Ok(())
}

#[cfg(unix)]
pub fn tighten_private_acl(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("cannot set mode 0600 on {}", path.display()))?;
    verify_private_acl(path)
}

#[cfg(unix)]
pub fn verify_private_acl(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("cannot access {}", path.display()))?;
    ensure!(
        meta.is_file(),
        "refusing non-regular file or symlink {}",
        path.display()
    );
    let mode = meta.permissions().mode();
    ensure!(
        mode & 0o077 == 0,
        "{} is accessible to group or others (mode {:03o}); run chmod 600",
        path.display(),
        mode & 0o777
    );
    Ok(())
}

#[cfg(windows)]
pub use win::{tighten_private_acl, verify_private_acl};

#[cfg(not(any(unix, windows)))]
pub fn tighten_private_acl(path: &Path) -> Result<()> {
    bail!("cannot restrict permissions on {} on this platform", path.display())
}

#[cfg(not(any(unix, windows)))]
pub fn verify_private_acl(path: &Path) -> Result<()> {
    bail!("cannot verify permissions on {} on this platform", path.display())
}

#[cfg(windows)]
mod win {
    use super::sddl;
    use anyhow::{ensure, Context, Result};
    use std::{
        fs,
        path::{Path, PathBuf},
        process::{Command, Output},
        sync::OnceLock,
    };

    // Resolve system tools by absolute path so CWD/PATH cannot hijack them.
    fn system32(exe: &str) -> PathBuf {
        std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
            .join("System32")
            .join(exe)
    }

    fn run_tool(exe: &str, configure: impl FnOnce(&mut Command)) -> Result<Output> {
        let program = system32(exe);
        let mut cmd = Command::new(&program);
        configure(&mut cmd);
        let out = cmd
            .output()
            .with_context(|| format!("cannot run {}", program.display()))?;
        let diag = if out.stderr.is_empty() {
            &out.stdout
        } else {
            &out.stderr
        };
        ensure!(
            out.status.success(),
            "{exe} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(diag).trim()
        );
        Ok(out)
    }

    fn current_sid() -> Result<&'static str> {
        static SID: OnceLock<String> = OnceLock::new();
        if let Some(sid) = SID.get() {
            return Ok(sid);
        }
        let out = run_tool("whoami.exe", |c| {
            c.args(["/user", "/fo", "csv", "/nh"]);
        })?;
        let sid = sddl::parse_whoami_sid(&String::from_utf8_lossy(&out.stdout))?;
        Ok(SID.get_or_init(|| sid))
    }

    // Absolute paths keep icacls from reading a leading '/' as a switch;
    // wildcards would let icacls act on files other than the one we read.
    pub(super) fn icacls_target(path: &Path) -> Result<PathBuf> {
        let target = std::path::absolute(path)
            .with_context(|| format!("cannot resolve {}", path.display()))?;
        sddl::reject_wildcards(&target.to_string_lossy())
            .with_context(|| format!("refusing wildcard path {}", path.display()))?;
        Ok(target)
    }

    pub fn tighten_private_acl(path: &Path) -> Result<()> {
        let sid = current_sid()?;
        let target = icacls_target(path)?;
        run_tool("icacls.exe", |c| {
            c.arg(&target)
                .args(["/inheritance:r", "/grant:r"])
                .arg(format!("*{sid}:(R,W,D)"))
                .arg("/q");
        })
        .with_context(|| format!("cannot restrict permissions on {}", path.display()))?;
        // Fail closed if the filesystem silently ignored the change.
        verify_private_acl(path)
    }

    pub fn verify_private_acl(path: &Path) -> Result<()> {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("cannot access {}", path.display()))?;
        ensure!(
            meta.is_file(),
            "refusing non-regular file or symlink {}",
            path.display()
        );
        let sid = current_sid()?;
        let target = icacls_target(path)?;
        let tmp = tempfile::tempdir().context("cannot create a directory for the ACL check")?;
        let save = tmp.path().join("acl.sddl");
        run_tool("icacls.exe", |c| {
            c.arg(&target).arg("/save").arg(&save).arg("/q");
        })
        .with_context(|| format!("cannot read permissions of {}", path.display()))?;
        let raw = fs::read(&save).context("cannot read the saved ACL")?;
        let text = sddl::decode_save_file(&raw)?;
        sddl::check_owner_only_dacl(&text, sid).with_context(|| {
            format!(
                "{} must be accessible only by the current user (no inheritance)",
                path.display()
            )
        })
    }
}

// Pure parsing, compiled for tests on every platform.
#[cfg(any(windows, test))]
mod sddl {
    use anyhow::{anyhow, bail, ensure, Result};

    const ACE_FLAGS: [&str; 6] = ["OI", "CI", "NP", "IO", "SA", "FA"];
    const ACE_RIGHTS: [&str; 25] = [
        "FA", "FR", "FW", "FX", "GA", "GR", "GW", "GX", "RC", "SD", "WD", "WO", "CC", "DC", "LC",
        "SW", "RP", "WP", "DT", "LO", "CR", "KA", "KR", "KW", "KX",
    ];

    fn chunks_in(s: &str, allowed: &[&str]) -> bool {
        s.len().is_multiple_of(2)
            && s
                .as_bytes()
                .chunks(2)
                .all(|c| allowed.iter().any(|a| a.as_bytes() == c))
    }

    fn valid_ace_flags(flags: &str) -> bool {
        chunks_in(flags, &ACE_FLAGS)
    }

    fn valid_ace_rights(rights: &str) -> bool {
        if let Some(hex) = rights.strip_prefix("0x") {
            (1..=8).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            !rights.is_empty() && chunks_in(rights, &ACE_RIGHTS)
        }
    }

    // SDDL writes some well-known SIDs as aliases instead of the full string.
    fn trustee_matches(trustee: &str, sid: &str) -> bool {
        trustee == sid
            || (sid == "S-1-5-18" && trustee == "SY")
            || (sid == "S-1-5-19" && trustee == "LS")
            || (sid == "S-1-5-20" && trustee == "NS")
            || (sid.starts_with("S-1-5-21-") && sid.ends_with("-500") && trustee == "LA")
    }

    /// Reject icacls wildcards, ignoring the `?` in a `\\?\` verbatim prefix.
    pub fn reject_wildcards(path: &str) -> Result<()> {
        let body = path.strip_prefix(r"\\?\").unwrap_or(path);
        ensure!(!body.contains(['*', '?']), "path contains a wildcard");
        Ok(())
    }

    pub fn is_valid_sid(sid: &str) -> bool {
        sid.strip_prefix("S-1-").is_some_and(|rest| {
            let parts: Vec<&str> = rest.split('-').collect();
            parts.len() >= 2
                && parts
                    .iter()
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        })
    }

    /// Parse `whoami /user /fo csv /nh` output: `"host\user","S-1-5-..."`.
    pub fn parse_whoami_sid(stdout: &str) -> Result<String> {
        let mut lines = stdout.lines().map(str::trim).filter(|l| !l.is_empty());
        let line = lines.next().ok_or_else(|| anyhow!("whoami returned no user"))?;
        ensure!(lines.next().is_none(), "whoami returned more than one user");
        let (_, field) = line
            .rsplit_once(',')
            .ok_or_else(|| anyhow!("whoami returned an unexpected format"))?;
        let field = field.trim();
        let sid = field
            .strip_prefix('"')
            .and_then(|f| f.strip_suffix('"'))
            .unwrap_or(field);
        ensure!(is_valid_sid(sid), "whoami returned an unexpected SID");
        Ok(sid.to_owned())
    }

    /// Decode an `icacls /save` file: UTF-16LE with or without BOM, or UTF-8.
    pub fn decode_save_file(raw: &[u8]) -> Result<String> {
        fn utf16(bytes: &[u8]) -> Result<String> {
            ensure!(bytes.len().is_multiple_of(2), "saved ACL has odd UTF-16 length");
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16(&units).map_err(|_| anyhow!("saved ACL is not valid UTF-16"))
        }
        if let Some(rest) = raw.strip_prefix(&[0xFF, 0xFE]) {
            utf16(rest)
        } else if let Some(rest) = raw.strip_prefix(b"\xEF\xBB\xBF") {
            String::from_utf8(rest.to_vec()).map_err(|_| anyhow!("saved ACL is not valid UTF-8"))
        } else if let Ok(text) = std::str::from_utf8(raw) {
            if text.lines().any(|l| l.trim().starts_with("D:")) {
                Ok(text.to_owned())
            } else {
                utf16(raw).or_else(|_| Ok(text.to_owned()))
            }
        } else {
            utf16(raw)
        }
    }

    /// Accept only a protected DACL whose every ACE is an explicit Allow for `sid`.
    pub fn check_owner_only_dacl(text: &str, sid: &str) -> Result<()> {
        let mut dacls = text.lines().map(str::trim).filter(|l| l.starts_with("D:"));
        let dacl = dacls.next().ok_or_else(|| anyhow!("no DACL found"))?;
        ensure!(dacls.next().is_none(), "more than one DACL found");
        let body = &dacl[2..];
        let first = body
            .find('(')
            .ok_or_else(|| anyhow!("null or empty DACL: {dacl}"))?;
        let mut flags = &body[..first];
        let mut protected = false;
        while !flags.is_empty() {
            if let Some(rest) = flags.strip_prefix('P') {
                protected = true;
                flags = rest;
            } else if let Some(rest) = flags
                .strip_prefix("AI")
                .or_else(|| flags.strip_prefix("AR"))
            {
                flags = rest;
            } else {
                bail!("unexpected DACL flags: {dacl}");
            }
        }
        ensure!(protected, "DACL inherits from its parent (missing P): {dacl}");
        let mut rest = &body[first..];
        let mut count = 0usize;
        while let Some(after) = rest.strip_prefix('(') {
            let end = after
                .find(')')
                .ok_or_else(|| anyhow!("malformed ACE: {dacl}"))?;
            let ace = &after[..end];
            let parts: Vec<&str> = ace.split(';').collect();
            ensure!(parts.len() == 6, "malformed ACE ({ace}): {dacl}");
            ensure!(parts[0] == "A", "non-Allow ACE ({ace}): {dacl}");
            ensure!(
                valid_ace_flags(parts[1]),
                "inherited or unknown ACE flags ({ace}): {dacl}"
            );
            ensure!(
                valid_ace_rights(parts[2]),
                "invalid ACE rights ({ace}): {dacl}"
            );
            ensure!(
                parts[3].is_empty() && parts[4].is_empty(),
                "malformed ACE ({ace}): {dacl}"
            );
            ensure!(
                trustee_matches(parts[5], sid),
                "trustee {} has access: {dacl}",
                parts[5]
            );
            count += 1;
            rest = &after[end + 1..];
        }
        ensure!(count >= 1, "empty DACL: {dacl}");
        ensure!(rest.is_empty(), "unexpected data after ACEs: {dacl}");
        Ok(())
    }
}

fn random_base64() -> SecretString {
    let mut bytes = vec![0; 32];
    OsRng.fill_bytes(&mut bytes);
    let bytes = SecretBytes::new(bytes);
    SecretString::new(STANDARD.encode(bytes.expose_bytes()))
}

fn same_destination(a: &Path, b: &Path) -> Result<bool> {
    let abs_a = std::path::absolute(a)?;
    let abs_b = std::path::absolute(b)?;
    // If both paths already resolve on disk, canonicalize checks exact OS identity
    // (handling case-insensitive NTFS/APFS, Unicode normalization, short names, and symlinks).
    if abs_a.exists() && abs_b.exists() && fs::canonicalize(&abs_a)? == fs::canonicalize(&abs_b)? {
        return Ok(true);
    }
    let split = |p: &Path| -> Result<(std::path::PathBuf, String)> {
        let parent = p
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let canon_dir = if parent.exists() {
            fs::canonicalize(parent)?
        } else {
            parent.to_path_buf()
        };
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        Ok((canon_dir, name))
    };
    let (dir_a, name_a) = split(&abs_a)?;
    let (dir_b, name_b) = split(&abs_b)?;
    // Full Unicode lowercase folding catches non-ASCII case collisions (e.g. É.key vs é.key)
    // across case-insensitive volumes even before either file exists.
    Ok(dir_a == dir_b && name_a.to_lowercase() == name_b.to_lowercase())
}

fn lock_path_for(path: &Path) -> Result<std::path::PathBuf> {
    let mut lock_name = path
        .file_name()
        .ok_or_else(|| anyhow!("invalid key output path {}", path.display()))?
        .to_os_string();
    lock_name.push(".lock");
    Ok(path.with_file_name(lock_name))
}

fn acquire_key_locks(paths: &[&Path]) -> Result<Vec<fs::File>> {
    let mut lock_paths: Vec<std::path::PathBuf> = paths
        .iter()
        .map(|p| lock_path_for(p))
        .collect::<Result<Vec<_>>>()?;
    lock_paths.sort();
    let mut guards = Vec::with_capacity(lock_paths.len());
    for lp in lock_paths {
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lp)
            .with_context(|| format!("cannot open key generation lock {}", lp.display()))?;
        f.try_lock()
            .map_err(|_| anyhow!("another key generate process holds lock {}", lp.display()))?;
        guards.push(f);
    }
    Ok(guards)
}

fn stage_backup_copy(path: &Path, private: bool) -> Result<Option<NamedTempFile>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(anyhow::Error::from(e)
                .context(format!("cannot inspect {} for backup", path.display())));
        }
    };
    ensure!(
        meta.is_file(),
        "refusing to back up non-regular file {}",
        path.display()
    );
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut bak = NamedTempFile::new_in(dir)
        .with_context(|| format!("cannot stage backup copy in {}", dir.display()))?;
    if private {
        tighten_private_acl(bak.path()).with_context(|| {
            format!(
                "cannot restrict permissions on backup copy for {}",
                path.display()
            )
        })?;
        let raw = SecretBytes::new(
            fs::read(path).with_context(|| format!("cannot read {} for backup", path.display()))?,
        );
        bak.write_all(raw.expose_bytes())?;
    } else {
        let raw =
            fs::read(path).with_context(|| format!("cannot read {} for backup", path.display()))?;
        bak.write_all(&raw)?;
        bak.as_file().set_permissions(meta.permissions())?;
    }
    bak.as_file().sync_all()?;
    Ok(Some(bak))
}

fn restore_destination(
    path: &Path,
    backup: Option<NamedTempFile>,
    private: bool,
    failures: &mut Vec<String>,
) {
    match backup {
        Some(bak) => match bak.persist(path) {
            Ok(_) => {
                if private {
                    if let Err(acl_err) = verify_private_acl(path) {
                        failures.push(format!(
                            "{} restored but ACL check failed: {acl_err}",
                            path.display()
                        ));
                    }
                }
            }
            Err(pe) => {
                let err_msg = pe.error.to_string();
                match pe.file.keep() {
                    Ok((_, kept)) => failures.push(format!(
                        "{} rollback failed ({err_msg}); original retained at {}",
                        path.display(),
                        kept.display()
                    )),
                    Err(keep_err) => failures.push(format!(
                        "{} rollback failed ({err_msg}) and backup could not be retained ({keep_err})",
                        path.display()
                    )),
                }
            }
        },
        None => {
            if let Err(rm_err) = fs::remove_file(path) {
                if rm_err.kind() != std::io::ErrorKind::NotFound {
                    failures.push(format!(
                        "{} cleanup removal failed ({rm_err})",
                        path.display()
                    ));
                }
            }
        }
    }
}

pub fn generate_signing_key(out: &Path, pub_out: Option<&Path>, force: bool) -> Result<()> {
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(out) {
        ensure!(
            force && meta.is_file(),
            "refusing to overwrite {}",
            out.display()
        );
        ensure!(
            !meta.permissions().readonly(),
            "refusing to overwrite read-only {}",
            out.display()
        );
    }
    let out_lock = lock_path_for(out)?;
    if let Some(pub_path) = pub_out {
        if let Some(parent) = pub_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let pub_lock = lock_path_for(pub_path)?;
        ensure!(
            !same_destination(out, pub_path)?,
            "refusing to write private and public key to the same path: {}",
            out.display()
        );
        ensure!(
            !same_destination(&out_lock, pub_path)? && !same_destination(&pub_lock, out)?,
            "refusing to write key to a lockfile path"
        );
        if let Ok(meta) = fs::symlink_metadata(pub_path) {
            ensure!(
                force && meta.is_file(),
                "refusing to overwrite {}",
                pub_path.display()
            );
            ensure!(
                !meta.permissions().readonly(),
                "refusing to overwrite read-only {}",
                pub_path.display()
            );
        }
    }

    let lock_targets: Vec<&Path> = match pub_out {
        Some(pub_path) => vec![out, pub_path],
        None => vec![out],
    };
    let _locks = acquire_key_locks(&lock_targets)?;

    let out_existed_before = fs::symlink_metadata(out).is_ok();
    let key = SigningKey::generate(&mut OsRng);
    let secret_b64 = SecretString::new(STANDARD.encode(key.as_bytes()));
    let pubkey_b64 = STANDARD.encode(key.verifying_key().as_bytes());
    let key_id = key_id_for_verifying_key(&key.verifying_key());

    // Stage both private and public key files before replacing either destination.
    let staged = stage(out, force)?;
    let staged_pub = match pub_out {
        Some(pub_path) => {
            let pub_dir = pub_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let mut tmp = NamedTempFile::new_in(pub_dir)
                .with_context(|| format!("cannot stage public key in {}", pub_dir.display()))?;
            tmp.write_all(pubkey_b64.as_bytes())?;
            if let Ok(meta) = fs::symlink_metadata(pub_path) {
                if meta.is_file() {
                    tmp.as_file().set_permissions(meta.permissions())?;
                }
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    tmp.as_file()
                        .set_permissions(fs::Permissions::from_mode(0o644))?;
                }
            }
            tmp.as_file().sync_all()?;
            Some((pub_path, pub_dir.to_path_buf(), tmp))
        }
        None => None,
    };

    // Take non-destructive backup copies before replacing either destination so the live
    // private and public keys never disappear from disk during atomic replacement.
    let prev_priv_backup = if force {
        stage_backup_copy(out, true)?
    } else {
        None
    };
    let prev_pub = if let Some((pub_path, _pub_dir, tmp)) = staged_pub {
        let pub_backup = if force {
            stage_backup_copy(pub_path, false)?
        } else {
            None
        };
        let pub_res = if force {
            tmp.persist(pub_path)
        } else {
            tmp.persist_noclobber(pub_path)
        };
        if let Err(pub_err) = pub_res {
            return Err(anyhow::Error::from(pub_err)
                .context(format!("cannot publish {}", pub_path.display())));
        }
        // Final filesystem-level equivalence guard (catches exotic Unicode NFC/NFD aliases).
        if !out_existed_before && fs::symlink_metadata(out).is_ok() {
            let mut err = anyhow!(
                "refusing to write private and public key to equivalent path: {}",
                out.display()
            );
            let mut rb_failures = Vec::new();
            restore_destination(pub_path, pub_backup, false, &mut rb_failures);
            if !rb_failures.is_empty() {
                err = err.context(format!("rollback errors: {}", rb_failures.join("; ")));
            }
            return Err(err);
        }
        Some((pub_path, pub_backup))
    } else {
        None
    };

    if let Err(mut err) = publish(staged, out, secret_b64.as_bytes(), force) {
        let mut rb_failures = Vec::new();
        // Only restore `out` when we backed up a prior key (`force` rotation);
        // when `prev_priv_backup` is `None`, either `persist_noclobber` refused to
        // touch a pre-existing file or `publish` already removed a non-private file.
        if prev_priv_backup.is_some() {
            restore_destination(out, prev_priv_backup, true, &mut rb_failures);
        }
        if let Some((pub_path, pub_backup)) = prev_pub {
            restore_destination(pub_path, pub_backup, false, &mut rb_failures);
        }
        if !rb_failures.is_empty() {
            err = err.context(format!("rollback errors: {}", rb_failures.join("; ")));
        }
        return Err(err);
    }

    // Backups are NamedTempFiles and clean up automatically on drop after success.
    drop(prev_priv_backup);
    drop(prev_pub);

    let mut payload = json!({
        "generated": true,
        "key_id": key_id,
        "pubkey_b64": pubkey_b64,
        "key_path": out.display().to_string(),
    });
    if let Some(pub_path) = pub_out {
        payload["pubkey_path"] = json!(pub_path.display().to_string());
    }
    print_json(&payload)
}

pub fn print_pubkey(key_path: &Path) -> Result<()> {
    let key = signing_key(key_path)?;
    let vk = key.verifying_key();
    print_json(&json!({
        "key_id": key_id_for_verifying_key(&vk),
        "pubkey_b64": STANDARD.encode(vk.as_bytes()),
    }))
}

pub fn init(dir: &Path, force: bool) -> Result<()> {
    fs::create_dir_all(dir)?;
    let init_lock_path = dir.join(".casemate-init.lock");
    let init_lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&init_lock_path)
        .with_context(|| format!("cannot open init lock {}", init_lock_path.display()))?;
    init_lock
        .try_lock()
        .map_err(|_| anyhow!("another casemate init process holds lock {}", init_lock_path.display()))?;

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

    // Stage, write, and sync EVERY file plus non-destructive backup copies before modifying
    // any destination so disk-full or write errors never leave a half-initialized keyset.
    let mut prepared: Vec<(std::path::PathBuf, NamedTempFile, Option<NamedTempFile>)> =
        Vec::with_capacity(files.len());
    for (path, (_, data)) in paths.iter().zip(&files) {
        let mut tmp = stage(path, force)?;
        tmp.write_all(data.as_bytes())?;
        tmp.as_file().sync_all()?;
        let backup = if force {
            stage_backup_copy(path, true)?
        } else {
            None
        };
        prepared.push((path.clone(), tmp, backup));
    }

    let mut committed: Vec<(std::path::PathBuf, Option<NamedTempFile>)> =
        Vec::with_capacity(files.len());
    let mut publish_err: Option<anyhow::Error> = None;

    for (path, tmp, backup) in prepared {
        let persist_res = if force {
            tmp.persist(&path)
        } else {
            tmp.persist_noclobber(&path)
        };
        match persist_res {
            Ok(_) => {
                if let Err(acl_err) = verify_private_acl(&path) {
                    committed.push((path.clone(), backup));
                    publish_err = Some(acl_err.context(format!(
                        "{} was not private after publishing",
                        path.display()
                    )));
                    break;
                }
                committed.push((path, backup));
            }
            Err(e) => {
                publish_err = Some(
                    anyhow::Error::from(e).context(format!("cannot publish {}", path.display())),
                );
                break;
            }
        }
    }

    if let Some(mut err) = publish_err {
        let mut rb_failures = Vec::new();
        for (path, backup) in committed.into_iter().rev() {
            restore_destination(&path, backup, true, &mut rb_failures);
        }
        if !rb_failures.is_empty() {
            err = err.context(format!(
                "keyset rollback errors (manual recovery may be required): {}",
                rb_failures.join("; ")
            ));
        }
        return Err(err);
    }

    drop(committed);

    print_json(&json!({
        "approver_key_id":key_id_for_verifying_key(&approver.verifying_key()),
        "killswitch_key_id":initial.payload.signer_key_id,
        "paths":paths,
    }))
}

#[cfg(test)]
mod tests {
    use super::sddl::{
        check_owner_only_dacl, decode_save_file, is_valid_sid, parse_whoami_sid, reject_wildcards,
    };
    use super::*;

    const SID: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";

    fn dacl(s: &str) -> String {
        format!("master.key\r\n{}\r\n", s.replace("{SID}", SID))
    }

    fn ok(s: &str) {
        check_owner_only_dacl(&dacl(s), SID).unwrap_or_else(|e| panic!("{s}: {e:#}"));
    }

    fn rejected(s: &str) {
        assert!(check_owner_only_dacl(&dacl(s), SID).is_err(), "accepted {s}");
    }

    #[test]
    fn protected_owner_only_dacl_passes() {
        ok("D:PAI(A;;0x1301bf;;;{SID})");
        ok("D:P(A;;FA;;;{SID})");
        ok("D:PAI(A;;FR;;;{SID})(A;;FW;;;{SID})");
    }

    #[test]
    fn missing_protected_flag_fails() {
        rejected("D:AI(A;;FA;;;{SID})");
        rejected("D:(A;;FA;;;{SID})");
        rejected("D:XP(A;;FA;;;{SID})");
    }

    #[test]
    fn inherited_ace_fails() {
        rejected("D:PAI(A;ID;FA;;;{SID})");
        rejected("D:PAI(A;;FA;;;{SID})(A;OICIID;FA;;;{SID})");
    }

    #[test]
    fn extra_trustee_fails() {
        for other in ["BU", "WD", "BA", "SY", "AU", "S-1-5-21-1-2-3-1002"] {
            rejected(&format!("D:PAI(A;;FA;;;{{SID}})(A;;FR;;;{other})"));
            rejected(&format!("D:PAI(A;;FR;;;{other})"));
        }
    }

    #[test]
    fn non_allow_ace_fails() {
        rejected("D:PAI(D;;FA;;;WD)(A;;FA;;;{SID})");
        rejected("D:PAI(OA;;FA;;;{SID})");
    }

    #[test]
    fn null_or_empty_dacl_fails() {
        rejected("D:NO_ACCESS_CONTROL");
        rejected("D:P");
        rejected("D:PAI");
        rejected("D:");
        assert!(check_owner_only_dacl("master.key\r\n", SID).is_err());
        assert!(check_owner_only_dacl("", SID).is_err());
    }

    #[test]
    fn malformed_ace_fails() {
        rejected("D:PAI(A;;FA;;{SID})");
        rejected("D:PAI(A;;FA;;;;{SID})");
        rejected("D:PAI(A;;FA;;;{SID}");
        rejected("D:PAI(A;;FA;;;{SID})x");
        rejected("D:PAI(A;;FA;;;{SID}) (A;;FA;;;{SID})");
        rejected("D:PAI(A;;FA;;;{SID})S:(ML;;NW;;;LW)");
        rejected("D:PAI(A;;FA;guid;;{SID})");
        rejected("D:PAI(XA;;FA;;;{SID};(Member_of {SID(BA)}))");
    }

    #[test]
    fn multiple_dacl_lines_fail() {
        let text = format!("a\r\nD:P(A;;FA;;;{SID})\r\nb\r\nD:P(A;;FA;;;{SID})\r\n");
        assert!(check_owner_only_dacl(&text, SID).is_err());
    }

    #[test]
    fn decodes_utf16_with_and_without_bom_and_utf8() {
        let text = dacl("D:PAI(A;;FA;;;{SID})");
        let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut bom = vec![0xFF, 0xFE];
        bom.extend_from_slice(&utf16);
        for raw in [bom, utf16, text.clone().into_bytes()] {
            let decoded = decode_save_file(&raw).unwrap();
            assert_eq!(decoded, text);
            check_owner_only_dacl(&decoded, SID).unwrap();
        }
        // Non-ASCII filename at start of BOM-less UTF-16LE must still decode cleanly.
        let non_ascii = format!("中.key\r\nD:PAI(A;;FA;;;{SID})\r\n");
        let non_ascii_utf16: Vec<u8> = non_ascii
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let decoded = decode_save_file(&non_ascii_utf16).unwrap();
        assert_eq!(decoded, non_ascii);
        check_owner_only_dacl(&decoded, SID).unwrap();
        assert!(decode_save_file(&[0xFF, 0xFE, b'D']).is_err());
    }

    #[test]
    fn sid_validation() {
        assert!(is_valid_sid(SID));
        assert!(is_valid_sid("S-1-5-18"));
        for bad in ["", "S-1-", "S-1-5-", "S-1-5--1", "S-1-5-21-abc", "BU", "s-1-5-18"] {
            assert!(!is_valid_sid(bad), "{bad}");
        }
        assert_eq!(
            parse_whoami_sid(&format!("\"host\\alice\",\"{SID}\"\r\n")).unwrap(),
            SID
        );
        assert!(parse_whoami_sid("\"host\\alice\",\"S-1-5-21-x\"\r\n").is_err());
        assert!(parse_whoami_sid("").is_err());
        assert!(parse_whoami_sid(&format!("\"a\",\"{SID}\"\r\n\"b\",\"{SID}\"\r\n")).is_err());
    }

    #[test]
    fn well_known_aliases_match_only_their_sid() {
        let check = |dacl: &str, sid: &str| check_owner_only_dacl(dacl, sid).is_ok();
        let la = "S-1-5-21-1111111111-2222222222-3333333333-500";
        for (sid, alias) in [
            ("S-1-5-18", "SY"),
            ("S-1-5-19", "LS"),
            ("S-1-5-20", "NS"),
            (la, "LA"),
        ] {
            assert!(check(&format!("D:PAI(A;;FA;;;{alias})"), sid), "{alias}");
            assert!(check(&format!("D:PAI(A;;FA;;;{sid})"), sid), "{sid}");
            assert!(!check(&format!("D:PAI(A;;FA;;;{alias})"), SID), "{alias}");
        }
        assert!(!check("D:PAI(A;;FA;;;SY)", "S-1-5-19"));
        assert!(!check("D:PAI(A;;FA;;;LA)", "S-1-5-21-1-2-3-1500"));
        assert!(!check("D:PAI(A;;FA;;;LA)", "S-1-5-32-500"));
        assert!(!check("D:PAI(A;;FA;;;BA)", "S-1-5-18"));
    }

    #[test]
    fn invalid_ace_flags_fail() {
        for flags in ["ID", "OICIID", "XX", "O", "OIC", "oi", "IDOI"] {
            rejected(&format!("D:PAI(A;{flags};FA;;;{{SID}})"));
        }
        for flags in ["OI", "CI", "OICI", "NP", "IO", "SA", "FA"] {
            ok(&format!("D:PAI(A;{flags};FA;;;{{SID}})"));
        }
    }

    #[test]
    fn invalid_ace_rights_fail() {
        for rights in [
            "", "0x", "0x123456789", "0xZZ", "0X1F", "F", "FAF", "XX", "fa", "FA ", "0x-1",
        ] {
            rejected(&format!("D:PAI(A;;{rights};;;{{SID}})"));
        }
        for rights in ["0x1", "0x1301bf", "0x1F01FF", "0xFFFFFFFF", "FA", "FRFW", "RCSDWDWO", "KAKX"] {
            ok(&format!("D:PAI(A;;{rights};;;{{SID}})"));
        }
    }

    #[test]
    fn short_sid_and_bare_csv_rejected() {
        assert!(!is_valid_sid("S-1-5"));
        assert!(is_valid_sid("S-1-5-18"));
        assert!(parse_whoami_sid("S-1-5-18\r\n").is_err());
        assert!(parse_whoami_sid("\"S-1-5-18\"\r\n").is_err());
        assert!(parse_whoami_sid("\"nt authority\\system\",\"S-1-5\"\r\n").is_err());
        assert_eq!(
            parse_whoami_sid("\"nt authority\\system\",\"S-1-5-18\"\r\n").unwrap(),
            "S-1-5-18"
        );
    }

    #[test]
    fn verbatim_paths_allowed_but_wildcards_rejected() {
        reject_wildcards(r"\\?\C:\Users\alice\keys\master.key").unwrap();
        reject_wildcards(r"\\?\UNC\server\share\master.key").unwrap();
        reject_wildcards(r"C:\Users\alice\keys\master.key").unwrap();
        assert!(reject_wildcards(r"\\?\C:\keys\*").is_err());
        assert!(reject_wildcards(r"\\?\C:\keys\m?ster.key").is_err());
        assert!(reject_wildcards(r"C:\keys\*.key").is_err());
        assert!(reject_wildcards(r"\\?\\\?\C:\x").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn icacls_target_accepts_verbatim_path() {
        let dir = tempfile::tempdir().unwrap();
        let canonical = fs::canonicalize(dir.path()).unwrap().join("k.key");
        assert!(canonical.to_string_lossy().starts_with(r"\\?\"));
        super::win::icacls_target(&canonical).unwrap();
        assert!(super::win::icacls_target(Path::new(r"\\?\C:\keys\*")).is_err());
    }

    #[test]
    fn verify_rejects_directories_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        assert!(verify_private_acl(dir.path()).is_err());
        assert!(verify_private_acl(&dir.path().join("missing.key")).is_err());
        #[cfg(unix)]
        {
            let target = dir.path().join("k.key");
            fs::write(&target, b"x").unwrap();
            tighten_private_acl(&target).unwrap();
            let link = dir.path().join("link.key");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(verify_private_acl(&link).is_err());
            assert!(read_private_key(&link).is_err());
        }
    }

    #[test]
    fn absent_env_secret_is_none() {
        assert!(env_secret("CASEMATE_TEST_UNSET_7F2C9A1E").unwrap().is_none());
    }

    #[test]
    fn tighten_then_verify_and_detect_permissive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k.key");
        fs::write(&path, b"x").unwrap();
        tighten_private_acl(&path).unwrap();
        verify_private_acl(&path).unwrap();
        read_private_key(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        #[cfg(windows)]
        {
            let icacls = std::env::var_os("SystemRoot")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| r"C:\Windows".into())
                .join(r"System32\icacls.exe");
            let out = std::process::Command::new(icacls)
                .arg(&path)
                .args(["/grant", "*S-1-5-32-545:(R)"])
                .output()
                .unwrap();
            assert!(out.status.success());
        }
        assert!(verify_private_acl(&path).is_err());
        assert!(read_private_key(&path).is_err());
        read_public_key(&path).unwrap();
    }
}
