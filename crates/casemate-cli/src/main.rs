#![forbid(unsafe_code)]

mod canary;
mod cli;
mod commands;
mod keys;
mod local;
mod manifest;
mod remote;
mod service_scaffold;
mod v2;

use anyhow::Result;
use clap::Parser;
use serde::Serialize;
use std::io::{self, Write};

fn print_json(value: &impl Serialize) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, value)?;
    writeln!(out)?;
    Ok(())
}

// Secret key material is never accepted in argv (visible to other processes).
const REMOVED_SECRET_FLAGS: [&str; 4] = [
    "--master-key-b64",
    "--master-key-old-b64",
    "--token-pepper-b64",
    "--token-pepper-old-b64",
];

fn is_removed_secret_flag(arg: &std::ffi::OsStr) -> bool {
    let bytes = arg.as_encoded_bytes();
    REMOVED_SECRET_FLAGS.iter().any(|flag| {
        bytes
            .strip_prefix(flag.as_bytes())
            .is_some_and(|rest| rest.is_empty() || rest[0] == b'=')
    })
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    casemate_server::disable_core_dumps()?;
    let cli = cli::Cli::try_parse().unwrap_or_else(|error| {
        // Never echo the value that followed a removed secret flag.
        if error.use_stderr() && std::env::args_os().any(|arg| is_removed_secret_flag(&arg)) {
            eprintln!("Secret key flags are not accepted on the command line. Set CASEMATE_MASTER_KEY_B64 / CASEMATE_TOKEN_PEPPER_B64 (and *_OLD_B64 for rotation) in the environment, or keep master.key / token_pepper.key in --keys-dir.");
            std::process::exit(2);
        }
        // A misplaced positional argument could be the value the user intended
        // to pipe. Never copy it into a diagnostic.
        if error.use_stderr() && std::env::args_os().any(|arg| arg == "secret") {
            eprintln!("Invalid secret command. Use 'casemate secret --help'. Supply values only via stdin or the hidden prompt.");
            std::process::exit(2);
        }
        if error.use_stderr() && std::env::args_os().any(|arg| arg == "canary") {
            eprintln!("Invalid canary command. Use 'casemate canary --help'. Supply verification input via stdin.");
            std::process::exit(2);
        }
        error.exit()
    });
    commands::run(cli.options, cli.command).await
}
