#![forbid(unsafe_code)]
//! Casemate v2 MCP Stdio Server, AWS credential_process, Pinned Runner & Adopt Funnel.

pub mod adopt;
mod audit;
pub mod aws;
mod canary;
pub mod error;
pub mod http_executor;
pub mod journal_store;
pub mod oauth;
pub mod runner;
pub mod server;

pub use adopt::*;
pub use aws::*;
pub use error::McpError;
pub use http_executor::{render_path_template, HttpPackExecutor};
pub use journal_store::PersistentReceiptStore;
pub use oauth::{
    OAuth2CredentialManager, OAuth2LockFn, OAuth2LockGuard, OAuth2PersistFn, OAuth2ReloadFn,
    OAuth2TokenRecord,
};
pub use runner::*;
pub use server::*;

/// Write the entire replacement beside its destination before publishing it.
fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::fs;
    use std::io::Write;

    let temp = path.with_file_name(format!(".casemate-{}.tmp", uuid::Uuid::new_v4()));
    let mut file = fs::File::create_new(&temp)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

#[cfg(test)]
mod tests;
