#![forbid(unsafe_code)]
//! Bulkhead v2 MCP Stdio Server, AWS credential_process, Pinned Runner & Adopt Funnel.

pub mod adopt;
mod audit;
pub mod aws;
pub mod error;
pub mod runner;
pub mod server;

pub use adopt::*;
pub use aws::*;
pub use error::McpError;
pub use runner::*;
pub use server::*;

#[cfg(test)]
mod tests;
