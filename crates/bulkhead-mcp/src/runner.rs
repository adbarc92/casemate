use crate::McpError;
use bulkhead_core::SecretString;
use bulkhead_guard::Redactor;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const ROOT_DISCLOSED_NOTICE: &str =
    "RootDisclosed (accident-proof zero-transcript defense-in-depth only)";

const ALWAYS_BLOCKED_SHELLS: &[&str] = &[
    "sh",
    "sh.exe",
    "bash",
    "bash.exe",
    "zsh",
    "zsh.exe",
    "dash",
    "dash.exe",
    "fish",
    "fish.exe",
    "cmd",
    "cmd.exe",
    "pwsh",
    "pwsh.exe",
    "powershell",
    "powershell.exe",
];

const EVAL_INTERPRETERS: &[&str] = &[
    "node",
    "node.exe",
    "python",
    "python.exe",
    "python3",
    "python3.exe",
    "perl",
    "perl.exe",
    "ruby",
    "ruby.exe",
];

const BLOCKED_EVAL_FLAGS: &[&str] = &[
    "-c",
    "-e",
    "--eval",
    "/c",
    "-command",
    "-encodedcommand",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedCommandSpec {
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env_allowlist: Vec<String>,
    pub explicit_root_disclosed_opt_in: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedRunOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub custody_notice: &'static str,
}

fn normalized_exe_name(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let base = raw
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or(&raw);
    base.to_ascii_lowercase()
}

pub fn validate_pinned_command(spec: &PinnedCommandSpec) -> Result<(), McpError> {
    if !spec.explicit_root_disclosed_opt_in {
        return Err(McpError::RootDisclosedOptInRequired);
    }
    let exe_name = normalized_exe_name(&spec.executable);
    if exe_name.is_empty() {
        return Err(McpError::InvalidRequest("empty executable path".into()));
    }
    if ALWAYS_BLOCKED_SHELLS.contains(&exe_name.as_str()) {
        return Err(McpError::InterpreterBlocked(exe_name));
    }
    if EVAL_INTERPRETERS.contains(&exe_name.as_str()) {
        for arg in &spec.args {
            let lower = arg.to_ascii_lowercase();
            if BLOCKED_EVAL_FLAGS.iter().any(|flag| lower == *flag) {
                return Err(McpError::InterpreterBlocked(format!("{exe_name} {arg}")));
            }
        }
    }
    Ok(())
}

pub fn run_pinned_redacted(
    spec: &PinnedCommandSpec,
    injected_secrets: &[(String, SecretString)],
) -> Result<PinnedRunOutput, McpError> {
    validate_pinned_command(spec)?;

    let mut cmd = Command::new(&spec.executable);
    cmd.args(&spec.args).current_dir(&spec.cwd).env_clear();

    for key in &spec.env_allowlist {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    for (key, secret) in injected_secrets {
        cmd.env(key, secret.expose());
    }

    let output = cmd.output()?;
    let secret_refs: Vec<&SecretString> = injected_secrets.iter().map(|(_, s)| s).collect();
    let redactor = Redactor::from_secrets(&secret_refs);

    let raw_stdout = String::from_utf8_lossy(&output.stdout);
    let raw_stderr = String::from_utf8_lossy(&output.stderr);
    let (stdout, _) = redactor.redact_str(&raw_stdout);
    let (stderr, _) = redactor.redact_str(&raw_stderr);

    Ok(PinnedRunOutput {
        status_code: output.status.code().unwrap_or(-1),
        stdout,
        stderr,
        custody_notice: ROOT_DISCLOSED_NOTICE,
    })
}
