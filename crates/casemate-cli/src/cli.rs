use casemate_core::{Action, Role, MAX_APPROVAL_TTL_SECS};
use casemate_server::MAX_TOKEN_TTL_SECS;
use clap::{Args, Parser, Subcommand};
use serde::de::DeserializeOwned;
use std::{net::SocketAddr, path::PathBuf};

#[derive(Parser)]
#[command(
    name = "casemate",
    version,
    about = "Manage a write-only Casemate vault and execute approved operations"
)]
pub struct Cli {
    #[command(flatten)]
    pub options: Options,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Args)]
pub struct Options {
    #[arg(
        long,
        global = true,
        env = "CASEMATE_DB_PATH",
        default_value = "./casemate.db"
    )]
    pub db: PathBuf,
    /// Directory for key files. CASEMATE_MASTER_KEY_B64 and CASEMATE_TOKEN_PEPPER_B64
    /// (plus *_OLD_B64 for rotation) override master.key and token_pepper.key.
    #[arg(long, global = true, default_value = "./keys")]
    pub keys_dir: PathBuf,
    #[arg(
        long,
        global = true,
        env = "CASEMATE_APPROVER_PUBKEY_B64",
        hide_env_values = true
    )]
    pub approver_pubkey_b64: Option<String>,
    #[arg(
        long,
        global = true,
        env = "CASEMATE_KILLSWITCH_PUBKEY_B64",
        hide_env_values = true
    )]
    pub killswitch_pubkey_b64: Option<String>,
    /// Use an HTTP broker instead of opening a local vault. HTTP requires loopback.
    #[arg(long, global = true)]
    pub url: Option<String>,
    /// Name of the environment variable containing the remote bearer token.
    #[arg(
        long,
        global = true,
        requires = "url",
        default_value = "CASEMATE_TOKEN"
    )]
    pub token_env: String,
}

#[derive(Args)]
pub struct Scope {
    #[arg(long)]
    pub tenant: String,
    #[arg(long)]
    pub vault: String,
}

#[derive(Subcommand)]
pub enum Command {
    /// Generate vault keys, owner keys and a signed level-0 switch.
    Init {
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Run the broker. Configure both allowlists to enable HTTP capabilities.
    Serve {
        #[arg(long, env = "CASEMATE_BIND", default_value = "127.0.0.1:8787")]
        bind: SocketAddr,
        /// Write the first admin token to a new private file (24-hour TTL).
        #[arg(long)]
        bootstrap_admin_token_file: Option<PathBuf>,
        #[arg(long, default_value = "default")]
        tenant: String,
        #[arg(long, default_value = "default")]
        vault: String,
        #[arg(long, value_delimiter = ',')]
        allow_host: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        allow_path_prefix: Vec<String>,
    },
    /// Check /healthz at --url (defaults to http://127.0.0.1:8787).
    Health,
    /// Set, list or delete vault entries without exposing values.
    #[command(subcommand)]
    Secret(Secret),
    /// Mint, list or revoke scoped bearer tokens.
    #[command(subcommand)]
    Token(Token),
    /// Sign a single-use sync manifest offline.
    Approve {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t=3600,value_parser=clap::value_parser!(i64).range(1..=MAX_APPROVAL_TTL_SECS))]
        ttl_secs: i64,
        #[arg(long, default_value_t = 0)]
        max_spend_cents: u64,
    },
    /// Plan a sync or execute it with the owner's seal.
    Sync {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long, required_unless_present = "dry_run")]
        approval: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        /// Local broker only. Use a loopback origin for an offline mock.
        #[arg(long)]
        cf_api_base: Option<String>,
        #[arg(long)]
        fly_api_base: Option<String>,
    },
    /// Call an HTTPS service with broker-injected credentials.
    Call {
        #[command(flatten)]
        scope: Scope,
        #[arg(long)]
        target: String,
        #[arg(long)]
        method: String,
        #[arg(long)]
        host: String,
        #[arg(long)]
        path: String,
        #[arg(long)]
        secret: String,
        #[arg(long, value_name = "bearer|custom:Header|json:field")]
        auth: String,
        #[arg(long)]
        body: Option<String>,
        #[arg(long)]
        approval: Option<PathBuf>,
    },
    /// Inspect ledger entries or verify the hash chain.
    #[command(subcommand)]
    Audit(Audit),
    /// Inspect or sign a kill-switch update.
    #[command(subcommand)]
    Killswitch(Killswitch),
    /// Scan a workspace (.env, mcp.json) and generate (or apply) a zero-transcript migration plan.
    Adopt {
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Back up existing .cursor/mcp.json and write the secret-free Casemate MCP config.
        #[arg(long)]
        apply: bool,
    },
    /// Compile OpenAPI specs into fail-closed capability packs or inspect built-in packs.
    #[command(subcommand)]
    Pack(PackCmd),
    /// Issue, offline-attenuate, digest, or verify attenuatable Ed25519 Action Leases.
    #[command(subcommand)]
    Lease(LeaseCmd),
    /// Provision, mint and verify traceable lease decoys.
    #[command(subcommand)]
    Canary(CanaryCmd),
    /// Run the zero-ambient-authority MCP JSON-RPC 2.0 stdio server for IDEs and agents.
    #[command(subcommand)]
    Mcp(McpCmd),
    /// Inspect OS custody assurance or emit NT SERVICE\casemate install/uninstall scripts.
    #[command(subcommand)]
    Service(ServiceCmd),
    /// Verify Ed25519-signed receipt chains and independent truncation checkpoints.
    #[command(subcommand)]
    Receipt(ReceiptCmd),
    /// Generate or inspect Ed25519 signing keys with private-ACL custody.
    #[command(subcommand)]
    Key(KeyCmd),
    /// Verify vault keys, private ACLs, audit chain, kill switch, packs, leases, and receipts.
    Doctor {
        /// Optional capability pack(s) to validate (built-in name or TOML path).
        #[arg(long = "pack")]
        packs: Vec<String>,
        /// Optional SignedLease JSON file to verify.
        #[arg(long)]
        lease: Option<PathBuf>,
        /// Base64 Ed25519 public key for --lease verification.
        #[arg(long, conflicts_with = "owner_pubkey_file")]
        owner_pubkey_b64: Option<String>,
        /// Path to a file containing the base64 Ed25519 public key for --lease verification.
        #[arg(long, conflicts_with = "owner_pubkey_b64")]
        owner_pubkey_file: Option<PathBuf>,
        /// Optional vault secret name to check metadata & origin pin (never decrypts).
        #[arg(long)]
        secret: Option<String>,
        /// Vault tenant slug (used with --secret).
        #[arg(long, default_value = "default")]
        tenant: String,
        /// Logical vault slug (used with --secret).
        #[arg(long, default_value = "default")]
        vault: String,
        /// Optional JSONL receipt chain file to verify.
        #[arg(long)]
        receipts: Option<PathBuf>,
        /// Optional ReceiptCheckpoint JSON file to verify against --receipts.
        #[arg(long, requires = "receipts")]
        checkpoint: Option<PathBuf>,
        /// Base64 Ed25519 daemon public key for --receipts verification.
        #[arg(long, requires = "receipts")]
        daemon_pubkey_b64: Option<String>,
    },
    /// Opt-in legacy RootDisclosed pinned runner with multi-encoding stdout/stderr redaction.
    Run {
        /// Explicit opt-in acknowledging RootDisclosed (accident-proof only) semantics.
        #[arg(long)]
        root_disclosed_opt_in: bool,
        #[arg(long)]
        exe: PathBuf,
        #[arg(long = "arg")]
        args: Vec<String>,
        #[arg(long, default_value = ".")]
        cwd: PathBuf,
        #[arg(long = "allow-env")]
        allow_env: Vec<String>,
    },
}

#[derive(Subcommand)]
pub enum Secret {
    /// Read UTF-8 from a pipe or a hidden terminal prompt.
    Set {
        name: String,
        #[command(flatten)]
        scope: Scope,
        #[arg(long, required = true, value_delimiter = ',')]
        targets: Vec<String>,
        /// Read stdin through EOF even on a terminal.
        #[arg(long)]
        stdin: bool,
        /// Preserve the exact input, including a final line ending.
        #[arg(long, conflicts_with = "trim_newline")]
        raw: bool,
        /// Strip one LF or CRLF (default).
        #[arg(long, action=clap::ArgAction::Set, num_args=0..=1, default_missing_value="true", default_value_t=true)]
        trim_newline: bool,
    },
    List(Scope),
    Delete {
        name: String,
        #[command(flatten)]
        scope: Scope,
    },
}

fn parse_enum<T: DeserializeOwned>(s: &str) -> Result<T, String> {
    serde_json::from_value(serde_json::Value::String(s.into())).map_err(|e| e.to_string())
}

#[derive(Subcommand)]
pub enum Token {
    /// Issue a token. Without --out-file the raw token is returned once in JSON.
    Mint {
        #[command(flatten)]
        scope: Scope,
        #[arg(long, value_parser=parse_enum::<Role>)]
        role: Role,
        #[arg(long, value_delimiter=',', value_parser=parse_enum::<Action>)]
        actions: Vec<Action>,
        #[arg(long, value_delimiter = ',')]
        targets: Vec<String>,
        #[arg(long, default_value_t=86400, value_parser=clap::value_parser!(i64).range(1..=MAX_TOKEN_TTL_SECS))]
        ttl_secs: i64,
        #[arg(long)]
        out_file: Option<PathBuf>,
    },
    List {
        #[arg(long)]
        tenant: String,
    },
    Revoke {
        token_id: String,
    },
}

#[derive(Subcommand)]
pub enum Audit {
    List {
        #[arg(long)]
        tenant: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    Verify,
}

#[derive(Subcommand)]
pub enum Killswitch {
    Set {
        #[arg(long, value_parser=clap::value_parser!(u8).range(0..=4))]
        level: u8,
        #[arg(long)]
        seq: u64,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        key: PathBuf,
    },
    Status,
}

#[derive(Subcommand)]
pub enum PackCmd {
    /// Deterministically compile an OpenAPI 3.x JSON file into a fail-closed TOML capability pack.
    Compile {
        #[arg(long)]
        id: String,
        #[arg(long)]
        openapi: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Print a reviewed built-in AuditedRegistry pack (github, cloudflare, saas).
    Builtin {
        #[arg(long)]
        name: String,
    },
}

#[derive(Subcommand)]
pub enum LeaseCmd {
    /// Render the canonical broker-owned approval digest for a LeaseSpec JSON file.
    Digest {
        #[arg(long)]
        spec: PathBuf,
    },
    /// Sign a root Action Lease with the owner's Ed25519 private key.
    Issue {
        #[arg(long)]
        spec: PathBuf,
        #[arg(long)]
        owner_key: PathBuf,
        #[arg(long)]
        holder_pubkey_b64: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Offline-attenuate a SignedLease into a strictly narrower child lease for a subagent.
    Attenuate {
        #[arg(long)]
        lease: PathBuf,
        #[arg(long)]
        holder_key: PathBuf,
        #[arg(long)]
        next_holder_pubkey_b64: String,
        #[arg(long)]
        actor_id: String,
        #[arg(long = "op")]
        allowed_operations: Vec<String>,
        #[arg(long = "resource")]
        allowed_resources: Vec<String>,
        #[arg(long)]
        max_calls_cap: Option<u32>,
        #[arg(long, requires = "max_calls_per_window_secs")]
        max_calls_per_window_limit: Option<u32>,
        #[arg(long, requires = "max_calls_per_window_limit")]
        max_calls_per_window_secs: Option<u64>,
        #[arg(long)]
        max_spend_cents_cap: Option<u64>,
        #[arg(long)]
        ttl_secs: Option<i64>,
        #[arg(long)]
        delegable: bool,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a SignedLease JSON file against a trusted owner Ed25519 public key.
    Verify {
        #[arg(long)]
        lease: PathBuf,
        #[arg(long)]
        owner_pubkey_b64: String,
    },
    /// Sign a short-lived, single-use Ed25519 step-up approval for an ApprovalDigest SHA-256.
    #[command(name = "approve-stepup", alias = "approve-step-up")]
    ApproveStepUp {
        /// Exact 64-character lowercase SHA-256 digest returned by MCP -32001 or tools/preflight.
        #[arg(long)]
        digest: String,
        /// Path to the owner's Ed25519 private signing key (private ACL enforced).
        #[arg(long)]
        owner_key: PathBuf,
        /// Output path for the signed step-up approval JSON.
        #[arg(
            long,
            required_unless_present = "approval_dir",
            conflicts_with = "approval_dir"
        )]
        out: Option<PathBuf>,
        /// Approval directory watched by `casemate mcp serve --approval-dir` (writes `<digest>.approval.json`).
        #[arg(long, required_unless_present = "out", conflicts_with = "out")]
        approval_dir: Option<PathBuf>,
        /// Approval lifetime in seconds (1..=3600).
        #[arg(
            long,
            default_value_t = 300,
            value_parser = clap::value_parser!(i64).range(1..=casemate_lease::MAX_STEP_UP_TTL_SECS)
        )]
        ttl_secs: i64,
    },
}

#[derive(clap::ValueEnum, Clone, Copy)]
pub enum CanaryEncoding {
    Hex,
    #[value(name = "base64url", alias = "base64-url")]
    Base64Url,
    Uuid,
    Prefixed,
}

#[derive(Subcommand)]
pub enum CanaryCmd {
    /// Create a dedicated owner-only 256-bit canary key. Never overwrites.
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Print JSON containing the decoy and its trace metadata.
    Mint {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        lease_id: String,
        #[arg(long, value_enum, default_value = "hex")]
        style: CanaryEncoding,
        /// Required for prefixed style. Use 1–12 ASCII letters, digits, dots, underscores or hyphens.
        #[arg(long)]
        prefix: Option<String>,
    },
    /// Read one candidate from stdin and print authenticated metadata only.
    Verify {
        #[arg(long)]
        key: PathBuf,
        /// Additionally require this lease to match.
        #[arg(long)]
        lease_id: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum McpCmd {
    /// Serve a reviewed or compiled CapabilityPack over MCP JSON-RPC 2.0 stdio.
    Serve {
        /// Built-in pack name (github, cloudflare, saas) or path to a pack TOML file.
        #[arg(long)]
        pack: String,
        /// Path to the SignedLease JSON file authorizing this session.
        #[arg(long)]
        lease: PathBuf,
        /// Base64 Ed25519 public key of the trusted lease owner.
        #[arg(
            long,
            required_unless_present = "owner_pubkey_file",
            conflicts_with = "owner_pubkey_file"
        )]
        owner_pubkey_b64: Option<String>,
        /// Path to a file containing the base64 Ed25519 public key of the trusted lease owner.
        #[arg(
            long,
            required_unless_present = "owner_pubkey_b64",
            conflicts_with = "owner_pubkey_b64"
        )]
        owner_pubkey_file: Option<PathBuf>,
        /// Path to the daemon Ed25519 signing key for ActionReceipts (private ACL enforced).
        #[arg(long)]
        daemon_key: PathBuf,
        /// Enable automatic canary revocation (durable with --secret, in memory with --secret-env).
        #[arg(long)]
        canary_key: Option<PathBuf>,
        /// Vault secret name to load from --db + --keys-dir (preferred: zero raw secret in caller env).
        #[arg(
            long,
            required_unless_present = "secret_env",
            conflicts_with = "secret_env"
        )]
        secret: Option<String>,
        /// Vault tenant slug (used with --secret).
        #[arg(long, default_value = "default", requires = "secret")]
        tenant: String,
        /// Logical vault slug inside --db (used with --secret).
        #[arg(long, default_value = "default", requires = "secret")]
        vault: String,
        /// Legacy/test fallback: environment variable holding the upstream credential.
        #[arg(
            long,
            required_unless_present = "secret",
            conflicts_with = "secret"
        )]
        secret_env: Option<String>,
        /// Enforce the signed kill switch from --db + --keys-dir even in --secret-env mode.
        #[arg(long)]
        enforce_killswitch: bool,
        /// Enforce durable SQLite quota & spend limits from --db even in --secret-env mode.
        #[arg(long)]
        enforce_quotas: bool,
        /// Treat the vault secret as an OAuth2 refresh record JSON and auto-refresh/rotate tokens.
        #[arg(long, requires = "secret")]
        oauth2_refresh: bool,
        /// Optional directory watched for owner-signed `<digest>.approval.json` step-up approvals.
        #[arg(long)]
        approval_dir: Option<PathBuf>,
        /// Seconds to wait/poll `--approval-dir` for an interactive step-up approval (0..=300).
        #[arg(
            long,
            requires = "approval_dir",
            default_value_t = 0,
            value_parser = clap::value_parser!(u64).range(0..=300)
        )]
        approval_timeout_secs: u64,
        /// Optional JSONL file to persist signed ActionReceipts.
        #[arg(long)]
        receipts_file: Option<PathBuf>,
        /// Optional file to persist the signed ReceiptCheckpoint on session exit.
        #[arg(long)]
        checkpoint_file: Option<PathBuf>,
        /// Offline E2E only: loopback HTTP base URL (e.g. http://127.0.0.1:18080).
        #[arg(long)]
        loopback_override: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum KeyCmd {
    /// Generate a fresh Ed25519 signing key with owner-only file ACLs.
    Generate {
        /// Destination path for the private Ed25519 signing key.
        #[arg(long)]
        out: PathBuf,
        /// Optional path to write the base64 Ed25519 public key.
        #[arg(long)]
        pub_out: Option<PathBuf>,
        /// Overwrite existing file(s).
        #[arg(long)]
        force: bool,
    },
    /// Print the key_id and base64 public key for a private Ed25519 signing key.
    Pubkey {
        /// Path to the private Ed25519 signing key (private ACL enforced).
        #[arg(long)]
        key: PathBuf,
    },
}

#[derive(Subcommand)]
pub enum ServiceCmd {
    /// Report the current platform custody assurance level and Windows service descriptor.
    Status,
    /// Print a hardened owner-run PowerShell script to install NT SERVICE\casemate on Windows.
    InstallScript {
        #[arg(long, default_value = "C:\\Program Files\\Casemate\\casemate.exe")]
        bin_path: String,
        #[arg(long, default_value = "C:\\ProgramData\\Casemate")]
        data_dir: String,
    },
    /// Print a hardened owner-run PowerShell rollback/uninstall script for NT SERVICE\casemate.
    UninstallScript {
        #[arg(long, default_value = "C:\\ProgramData\\Casemate")]
        data_dir: String,
    },
    /// Print a hardened owner-run Linux systemd unit & install (or --uninstall) script.
    SystemdScript {
        #[arg(long, default_value = "/usr/local/bin/casemate")]
        bin_path: String,
        #[arg(long, default_value = "/var/lib/casemate")]
        data_dir: String,
        #[arg(long, default_value = "casemate")]
        user: String,
        #[arg(long)]
        uninstall: bool,
    },
    /// Print a hardened owner-run macOS launchd LaunchDaemon install (or --uninstall) script.
    LaunchdScript {
        #[arg(long, default_value = "/usr/local/bin/casemate")]
        bin_path: String,
        #[arg(long, default_value = "/var/db/casemate")]
        data_dir: String,
        #[arg(long, default_value = "_casemate")]
        user: String,
        #[arg(long)]
        uninstall: bool,
    },
}

#[derive(Subcommand)]
pub enum ReceiptCmd {
    /// Verify an Ed25519-signed receipt chain JSON file (and optional checkpoint).
    Verify {
        #[arg(long)]
        receipts: PathBuf,
        #[arg(long)]
        daemon_pubkey_b64: String,
        #[arg(long)]
        checkpoint: Option<PathBuf>,
    },
}
