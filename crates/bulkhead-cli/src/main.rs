#![forbid(unsafe_code)]

mod cli;
mod commands;
mod keys;
mod local;
mod manifest;
mod remote;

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

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    bulkhead_server::disable_core_dumps()?;
    let cli = cli::Cli::try_parse().unwrap_or_else(|error| {
        // A misplaced positional argument could be the value the user intended
        // to pipe. Never copy it into a diagnostic.
        if error.use_stderr() && std::env::args_os().any(|arg| arg == "secret") {
            eprintln!("Invalid secret command. Use 'bulkhead secret --help'. Supply values only via stdin or the hidden prompt.");
            std::process::exit(2);
        }
        error.exit()
    });
    commands::run(cli.options, cli.command).await
}
