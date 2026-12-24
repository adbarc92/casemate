# Bulkhead — Repo Status

**Branch:** `feat/bulkhead-v1` | **Status:** v2.0.0 core shipped (10-crate workspace), **193/193 tests green**, release binary built

## What Shipped
Platform-agnostic **Agent Custody & Delegated Authority Broker** in Rust (10-crate workspace, Apache-2.0, zero paywalls, zero system MITM Root CA, `#![forbid(unsafe_code)]` across crypto/lease/packs/mcp/cli):

### v2 Core Protocol & Runtimes (`docs/ARCHITECTURE-V2.md`, `docs/ADR-0001-v2-action-leases.md`)
- **`bulkhead-lease`** — Structurally attenuatable Ed25519 **Action Leases** (monotonic offline delegation narrowing ops/resources/max_calls/TTL/delegable, anti-splice block digests), stateful `LeaseEvaluator`, broker-owned canonical `ApprovalDigest` (zero untrusted agent prose), Ed25519-signed tamper-evident **Receipt Chain** + independent truncation-detecting `ReceiptCheckpoint`, and cross-platform `CustodyBackend`/`ApprovalVerifier` traits (`NT SERVICE\bulkhead` descriptor + honest `SameUidFallback`).
- **`bulkhead-packs`** — Strict `#[serde(deny_unknown_fields)]` declarative **Capability Packs** (`AuditedRegistry` / `LocalCompiled`), literal owner-bound HTTPS origin pinning, **positive JSON response projection** with capability-URL/credential-field rejection + `bulkhead-guard` scrubbing, deterministic **OpenAPI 3.x → fail-closed pack compiler**, and reviewed built-in packs (GitHub, Cloudflare, Private SaaS).
- **`bulkhead-mcp`** — Zero-ambient-authority **MCP JSON-RPC 2.0 `stdio` server** (`initialize`, `tools/list`, `tools/call` with lease enforcement, step-up gating, positive projection, and signed receipts), **AWS `credential_process`** Derived-Disclosed provider (zero listening TCP port), opt-in legacy **`RootDisclosed` pinned runner** (hard-refuses shells/`-c`/`-e` interpreters, strips env, scrubs stdout/stderr), and **`bulkhead adopt`** 60-second `.env`/`mcp.json` scanner & posture scorer.
- **`bulkhead-cli` (v2 subcommands)** — `adopt`, `pack compile|builtin`, `lease digest|verify`, `receipt verify`, `run` alongside all v1 commands (`init`, `serve`, `health`, `secret`, `token`, `approve`, `sync`, `call`, `audit`, `killswitch`).

### v1 Hardened Foundation (161/161 tests preserved)
- **`bulkhead-core`**, **`bulkhead-crypto`** (AES-256-GCM AEAD @ 689k ops/s, Ed25519 seals & kill switch), **`bulkhead-store`** (SQLite WAL, hash-chained audit, atomic `jti`), **`bulkhead-guard`** (378 MB/s multi-encoding DFA streaming redactor, DNS-pinned SSRF egress guard), **`bulkhead-adapters`** (Cloudflare/Fly/HTTP capability), **`bulkhead-server`** (Axum `/v1/*`).

## Verification Evidence
- **Release binary (`2026-12-24`):** `cargo build --release` → `target/release/bulkhead.exe` (`8,506,880` bytes, SHA-256 `6F41EF95B175C061FD9F8DF725E0CEBA462A01EE874B33A6805B0D0674ED365F`).
- **Tests:** **`193 passed; 0 failed`** (`core`: 3, `crypto`: 54, `store`: 9, `guard`: 40, `adapters`: 11, `server`: 14 incl. 6 red-team + 1 perf oracle, `lease`: 9, `packs`: 10, `mcp`: 9, `cli`: 19 unit + 11 v1 E2E + 4 frozen v2 Red E2E oracle).
- **Cross-family review:** v2 architecture converged across 3 rounds of GPT-6.3-Astra ↔ Claude Opus 5.5 adversarial critique; v2 crates implemented with GPT-6.3-Astra + Neon and reviewed/verified by Neon against frozen Red tests.

## Open / Next Owner Actions (Tier 2 & v2.1)
1. **Tier 2 live setup:** Run `bulkhead init --out-dir <private-dir>`, pipe live keys via stdin, and run `bulkhead adopt --dir <repo>` on your active workspaces.
2. **v2.1 fast-follows:** Live HTTP `PackExecutor` wiring + `NT SERVICE\bulkhead` Windows service installer + User-Session Windows Hello companion + macOS Secure Enclave/Touch ID.
