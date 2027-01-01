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

fn validate_interpreter_args(
    kind: InterpreterKind,
    exe_name: &str,
    args: &[String],
) -> Result<(), McpError> {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        match kind {
            InterpreterKind::Python => {
                // First positional argument selects the script file; subsequent args belong
                // to the script itself (e.g. `python3 script.py -config`), not the interpreter.
                if !arg.starts_with('-') || arg == "-" {
                    break;
                }
                if arg.starts_with("--") {
                    if arg == "--check-hash-based-pycs" {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    continue;
                }
                let chars: Vec<char> = arg[1..].chars().collect();
                let mut skip_next = false;
                for (pos, ch) in chars.iter().enumerate() {
                    match ch {
                        'c' => {
                            return Err(McpError::InterpreterBlocked(format!("{exe_name} {arg}")));
                        }
                        // `-m <module>` terminates Python's own option list after the module name.
                        'm' => {
                            return Ok(());
                        }
                        // Options consuming the rest of the token (e.g. `-Wonce`, `-Xutf8`)
                        // or the next argv element (`-W once`).
                        'W' | 'X' | 'Q' => {
                            if pos + 1 == chars.len() {
                                skip_next = true;
                            }
                            break;
                        }
                        _ => {}
                    }
                }
                i += if skip_next { 2 } else { 1 };
            }
            InterpreterKind::JsRuntime => {
                if arg == "eval" {
                    return Err(McpError::InterpreterBlocked(format!("{exe_name} {arg}")));
                }
                if !arg.starts_with('-') || arg == "-" {
                    break;
                }
                if arg == "-e"
                    || arg.starts_with("-e")
                    || arg == "--eval"
                    || arg.starts_with("--eval=")
                    || arg == "-p"
                    || arg.starts_with("-p")
                    || arg == "--print"
                    || arg.starts_with("--print=")
                    || arg == "-r"
                    || arg.starts_with("-r")
                    || arg == "--require"
                    || arg.starts_with("--require=")
                    || arg == "--import"
                    || arg.starts_with("--import=")
                    || arg == "--loader"
                    || arg.starts_with("--loader=")
                {
                    return Err(McpError::InterpreterBlocked(format!("{exe_name} {arg}")));
                }
                // Known JS runtime options that take a separate value operand when `=` is absent.
                let takes_next = matches!(
                    arg,
                    "-C"
                        | "--conditions"
                        | "--env-file"
                        | "--env-file-if-exists"
                        | "--config"
                        | "-c"
                        | "--tsconfig"
                        | "--cwd"
                        | "--import-map"
                        | "--max-old-space-size"
                );
                i += if takes_next { 2 } else { 1 };
            }
            InterpreterKind::PerlOrRuby => {
                if !arg.starts_with('-') || arg == "-" {
                    break;
                }
                if arg.starts_with("--") {
                    i += 1;
                    continue;
                }
                let chars: Vec<char> = arg[1..].chars().collect();
                let mut skip_next = false;
                for (pos, ch) in chars.iter().enumerate() {
                    match ch {
                        'e' | 'E' => {
                            return Err(McpError::InterpreterBlocked(format!("{exe_name} {arg}")));
                        }
                        // Options taking attached or next-arg operand (e.g. `-I/path/with/e`).
                        'I' | 'M' | 'm' | 'F' | 'i' | 'x' | 'C' | 'r' => {
                            if pos + 1 == chars.len() {
                                skip_next = true;
                            }
                            break;
                        }
                        _ => {}
                    }
                }
                i += if skip_next { 2 } else { 1 };
            }
        }
    }
    Ok(())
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
        validate_interpreter_args(kind, &exe_name, &spec.args)?;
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
