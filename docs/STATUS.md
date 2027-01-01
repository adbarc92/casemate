# Bulkhead — Repo Status

**Branch:** `main` (v2.4.0) | **Updated:** `2027-01-01` | **Status:** v2.4 durable quotas, cumulative spend ceilings & unified body predicates verified (`cargo test --workspace` 100% pass across all 10 crates, `cargo clippy --workspace --all-targets -- -D warnings` 0 warnings, Atlas v2 `E2`/`block` mode with 4/4 sabotage proofs)

See [`docs/PHILOSOPHY-AND-DECISIONS.md`](PHILOSOPHY-AND-DECISIONS.md) for the consolidated Bulwark automation philosophy, full cross-repo decision ledger, root-cause inventory, and roadmap.

## What Shipped
Platform-agnostic **Agent Custody & Delegated Authority Broker** in Rust (10-crate workspace, Apache-2.0, zero paywalls, zero system MITM Root CA, `#![forbid(unsafe_code)]` across core/crypto/lease/packs/mcp/cli):

### v2.4 Durable Rolling-Window Quotas, Cumulative Spend Ceilings & Body Predicates (`2027-01-01`)
- **Durable SQLite Quota & Spend Ledger (`bulkhead-store`, `bulkhead-lease`, `bulkhead-mcp`, `bulkhead-cli`)** — Added `CallWindowQuota` (`max_calls_per_window { limit, window_secs }`) and `max_spend_cents` to `OperationRule` + monotonic attenuation in `AttenuationBlock` (`bulkhead lease attenuate`), backed by an atomic `lease_usage_events` SQLite ledger (`TransactionBehavior::Immediate`, cross-process & respawn persistent, backward-clock safe). `McpServer` fails closed if a windowed/spend-capped lease lacks a durable `QuotaGate` or `spend_field` and returns JSON-RPC `-32004` (`QuotaExceeded`) with a signed `Denied` receipt when limits are reached.
- **Unified `body_predicates` Engine (`bulkhead-packs`, `bulkhead-mcp`)** — Added declarative nested dot-path `required_body_fields`, `body_predicates` (`IntRange`, `OneOf`, strict bare-address `EmailDomain`, `MaxArrayLen`, `ScalarString`), and `spend_field` + `spend_scale_div` (always rounding up via `div_ceil`) validated in `CapabilityPack::validate()` and enforced before quota claim and upstream HTTP dispatch.
- **Generic Open-Source Capability Packs (`packs/`)** — Added audited `packs/resend-outbound.pack.toml`, `packs/github-org-publish.pack.toml`, and `packs/ads-campaign-capped.pack.toml`, validated automatically in `crates/bulkhead-packs/tests/packs_registry.rs`.

### v2.3 Vault-Backed MCP Custody, Private-ACL Key Ergonomics, Cutover Packs & Atlas `E2`/`block` (`2027-01-01`)
- **Vault-backed `bulkhead mcp serve` (`bulkhead-cli`, `bulkhead-mcp`)** — Added `--secret <NAME> [--tenant <T>] [--vault <V>]` (with `--owner-pubkey-file` support) loading encrypted credentials directly from Bulkhead's write-only SQLite vault (`--db` + `--keys-dir`) with zero raw credentials in the caller's environment. Enforces owner-bound `allowed_targets` == `http:<canonical-host>` + `destination_pin_hash` integrity before decrypting, verifies the vault audit chain, and records value-free `mcp_session_open` audit events.
- **Live Signed Kill-Switch Enforcement (`bulkhead-mcp`, `bulkhead-cli`)** — Added `KillSwitchGate` to `McpServer` and `StoreKillSwitchGate` (SQLite + Ed25519 `KillSwitchVerifier` + monotonic anti-rollback `AtomicU64` `min_seq`). Re-checked on every `tools/call`: blocks writes at level >= 1 and reads at level >= 2 (and stale dead-man heartbeats) with JSON-RPC `-32003` and signed `ActionDecision::Denied` receipts without spending lease call budget or contacting upstream.
- **Private-ACL Custody & CLI Ergonomics (`bulkhead-cli`)** — Routed `v2.rs::load_signing_key` through `keys::signing_key` (enforcing owner-only NTFS/POSIX ACLs + zeroizing `SecretBytes`), shipped `bulkhead key generate --out <PATH> [--pub-out <PATH>] [--force]`, `bulkhead key pubkey --key <PATH>`, and `bulkhead doctor` (read-only secret-free verification of keys/ACLs, vault audit chain, signed kill switch, packs, secret origin pins, leases, and receipt checkpoints).
- **Audited Cutover Packs & Registry Tests (`packs/`, `bulkhead-packs`)** — Shipped `packs/cloudflare-deploy.pack.toml` and `packs/stripe-webhooks.pack.toml` alongside `packs/kiln-stage1/*.pack.toml`; added `crates/bulkhead-packs/tests/packs_registry.rs` validating every `packs/**/*.pack.toml` in `cargo test`.
- **Atlas v2 `E2`/`block` Promotion (`docs/atlas/`)** — Added `docs/atlas/forms/bulkhead-mcp.md` (`mcp.G1`) + `docs/atlas/decisions/0004-bulkhead-mcp-form.md`, promoted all 4 gates (`lease.G1`, `packs.G1`, `guard.G1`, `mcp.G1`) to `block` mode (`E2`), and verified 4/4 sabotage fixtures in `docs/atlas/sabotage.test.mjs`.

### v2.2 Live-Wire Pack Execution, Full Receipt Replies & OS-Locked Journal Resume (`44a5016`, `2027-01-01`)
- **`bulkhead-packs`** — Extended `PackOperation` (`#[serde(default)]`, strict `deny_unknown_fields`) with declarative `body_encoding` (`Json` | `FormUrlEncoded` | `RawText`), `query_params`, `header_params`, generic `resource_template`, `param_prefixes`, `allowed_body_fields`, and `pinned_body`.
- **`bulkhead-mcp`** — Upgraded `HttpPackExecutor` with deterministic recursive bracket form encoding, query & header parameter forwarding, `resource_template`/`param_prefixes`/`allowed_body_fields`/`pinned_body` enforcement, and full signed `receipt` replies in `McpServer::call`.
- **`bulkhead-lease` & `bulkhead-cli`** — Added `ReceiptJournal::resume` + OS-locked `JournalLockGuard` (`File::try_lock()`). Verified live end-to-end by `adbarc92/kiln` PR #30 (`tests/kiln-bulkhead-e2e.test.ts`).

### v2.1 Hardening, Perf & Atlas v2 (`213bb65`, `docs/SECURITY.md`, `docs/atlas/`)
- **`bulkhead-guard`** — Single-pass SIMD/DFA `Redactor`/`StreamRedactor` (`9,639 MB/s` release 16 MiB stream).
- **`bulkhead-packs`** — Strict OpenAPI compiler + static ASCII-CI DFAs + frozen 10x `perf_oracle`.
- **`bulkhead-cli`** — Hardened offline `WindowsServiceScaffold` install/uninstall scripts.

### v2.0 Launch-Hardened Protocol & Runtimes (`docs/ARCHITECTURE-V2.md`, `docs/ADR-0001-v2-action-leases.md`)
- **`bulkhead-lease`**, **`bulkhead-packs`**, **`bulkhead-mcp`**, **`bulkhead-cli`**, plus v1 write-only AES-256-GCM vault (`bulkhead-core`, `bulkhead-crypto`, `bulkhead-store`, `bulkhead-adapters`, `bulkhead-server`).

## Open / Owner Tier-2 Actions
1. **`D-remote-publish`:** Decide whether to keep in `ARCHIVE/` or promote to `E:\MajorProjects\INFRA\bulkhead` / `AUTOMATION\bulkhead`, create GitHub remote `adbarc92/bulkhead` (private vs public Apache-2.0), and push `main`.
2. **`D-win-service-install`:** Run `bulkhead service install-script` in elevated PowerShell (optional), run `bulkhead init`, pipe live Stripe / Cloudflare / Metrics secrets once via stdin (`bulkhead secret set ... --targets http:<host>`), issue Kiln Stage-1 leases, and verify with `bulkhead doctor`.
