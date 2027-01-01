use crate::McpError;
use casemate_core::SecretString;
use casemate_guard::Redactor;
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
    "ksh",
    "ksh.exe",
    "csh",
    "csh.exe",
    "tcsh",
    "tcsh.exe",
    "ash",
    "ash.exe",
    "busybox",
    "busybox.exe",
    "wsl",
    "wsl.exe",
    "cmd",
    "cmd.exe",
    "cmd.com",
    "pwsh",
    "pwsh.exe",
    "pwsh.com",
    "powershell",
    "powershell.exe",
    "wscript",
    "wscript.exe",
    "cscript",
    "cscript.exe",
    "mshta",
    "mshta.exe",
];

#[derive(Clone, Copy)]
enum InterpreterKind {
    Python,
    JsRuntime,
    PerlOrRuby,
}

fn classify_interpreter(exe_name: &str) -> Option<InterpreterKind> {
    let stem = exe_name.strip_suffix(".exe").unwrap_or(exe_name);
    if stem == "python"
        || stem == "python3"
        || stem == "py"
        || stem
            .strip_prefix("python3.")
            .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
    {
        return Some(InterpreterKind::Python);
    }
    if matches!(stem, "node" | "nodejs" | "bun" | "deno") {
        return Some(InterpreterKind::JsRuntime);
    }
    if matches!(stem, "perl" | "ruby") {
        return Some(InterpreterKind::PerlOrRuby);
    }
    None
}

fn is_blocked_interpreter_arg(kind: InterpreterKind, arg: &str) -> bool {
    match kind {
        InterpreterKind::Python => {
            if arg == "-c" || arg.starts_with("-c") {
                return true;
            }
            // Bundled short flags like `-Ic` or `-uc` (case-sensitive: `-E` is NOT eval).
            if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 2 {
                return arg[1..].contains('c');
            }
            false
        }
        InterpreterKind::JsRuntime => {
            arg == "-e"
                || arg.starts_with("-e")
                || arg == "--eval"
                || arg.starts_with("--eval=")
                || arg == "-p"
                || arg.starts_with("-p")
                || arg == "--print"
                || arg.starts_with("--print=")
                || arg == "-r"
                || arg == "--require"
                || arg.starts_with("--require=")
                || arg == "--import"
                || arg.starts_with("--import=")
                || arg == "eval"
        }
        InterpreterKind::PerlOrRuby => {
            if arg == "-e" || arg.starts_with("-e") || arg == "-E" || arg.starts_with("-E") {
                return true;
            }
            if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 2 {
                return arg[1..].contains(['e', 'E']);
            }
            false
        }
    }
}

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
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(&raw);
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
    if let Some(kind) = classify_interpreter(&exe_name) {
        for arg in &spec.args {
            if arg == "--" {
                break;
            }
            if is_blocked_interpreter_arg(kind, arg) {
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
