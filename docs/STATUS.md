# Bulkhead — Repo Status

**Branch:** `feat/bulkhead-v2-1` | **Status:** v2.1 hardened (10-crate workspace, Atlas v2 shadow Forms + sabotage fixtures, 10x perf-audit + frozen oracle, hardened offline `NT SERVICE\bulkhead` install/uninstall scaffold), `cargo clippy --workspace --all-targets -- -D warnings` **0 warnings**

## What Shipped
Platform-agnostic **Agent Custody & Delegated Authority Broker** in Rust (10-crate workspace, Apache-2.0, zero paywalls, zero system MITM Root CA, `#![forbid(unsafe_code)]` across core/crypto/lease/packs/mcp/cli):

### v2.1 Hardening, Perf & Atlas v2 (`docs/SECURITY.md`, `docs/atlas/`, `crates/bulkhead-packs/tests/perf_oracle.rs`)
- **`bulkhead-guard`** — Single-pass SIMD/DFA `prefilter` + `Standard` DFA overlapping matcher + single-copy streaming fast path; bounded UTF-8 continuation floor (`<= 3` bytes) and streaming tail-suppression for generic tokens exceeding `max_carry` (zero tail leaks, bounded memory).
- **`bulkhead-packs`** — Typed `serde::Deserialize` OpenAPI compiler (supporting OpenAPI 3.1 nullable type arrays and `x-*` path extensions) + static ASCII-CI DFAs + verified `#/components/schemas/` `$ref` projection cache; static `AhoCorasick` `is_sensitive` + pre-redacted `Selection::prepare_keys`; frozen 10x `perf_oracle`.
- **`bulkhead-cli`** — Hardened offline `service install-script` & `service uninstall-script` (`WindowsServiceScaffold`) with strict ASCII Windows drive-path allowlist (blocking Unicode smart-quote PowerShell injection, UNC paths, wildcards, trailing backslashes, and drive roots), verbatim `Start-Process` `sc.exe binPath=` quoting for PS 5.1/7 compatibility, and Administrator elevation checks on both scripts.
- **Atlas v2 & Governance** — `.atlas/atlas.mjs`, `docs/atlas/` shadow Forms (`bulkhead-lease`, `bulkhead-packs`, `bulkhead-guard`), `gates.json`, CRLF-safe `sabotage.test.mjs`, `docs/SECURITY.md`, `docs/work-graph.json`, and `.agents/skills/verify-bulkhead/SKILL.md`.

### v2.0 Launch-Hardened Protocol & Runtimes (`README.md`, `docs/ARCHITECTURE-V2.md`, `docs/ADR-0001-v2-action-leases.md`)
- **`bulkhead-lease`** — Structurally attenuatable Ed25519 **Action Leases** (monotonic offline narrowing across ops/resources/max_calls/TTL/delegable, anti-splice block digests), thread-safe `ConcurrentLeaseEvaluator` (100-thread race-tested), broker-owned canonical `ApprovalDigest`, Ed25519-signed tamper-evident **Receipt Chain** + independent truncation-detecting `ReceiptCheckpoint`, and cross-platform custody/approval traits (`NT SERVICE\bulkhead` descriptor + honest `SameUidFallback`).
- **`bulkhead-packs`** — Strict `#[serde(deny_unknown_fields)]` declarative **Capability Packs** (`AuditedRegistry` / `LocalCompiled`), literal owner-bound HTTPS origin pinning, **positive JSON response projection** with capability-URL/credential-field rejection + `bulkhead-guard` scrubbing, deterministic **OpenAPI 3.x → fail-closed compiler** (`4 MiB` DoS cap), and reviewed built-in packs (GitHub, Cloudflare, Private SaaS).
- **`bulkhead-mcp`** — Bounded **MCP JSON-RPC 2.0 `stdio` server** (`1 MiB` framing cap, duplicate-key rejection, lease enforcement, step-up gating, positive projection, signed receipts), live HTTPS **`HttpPackExecutor`** (strict path-template param sanitization blocking `/\..?#@`, DNS-pinned SSRF egress guard, `redirect::Policy::none()`, `Accept-Encoding: identity` + compressed-response refusal, `4 MiB` response cap), durable **`PersistentReceiptStore`** (canonical JSONL + `sync_all()` + torn-write detection + atomic checkpoints), **AWS `credential_process`** Derived-Disclosed provider, opt-in legacy **`RootDisclosed` pinned runner**, and **`bulkhead adopt`** (`--apply` safe `.bak` migration + posture scorer).
- **`bulkhead-cli`** — Full v2 command surface (`adopt [--apply]`, `pack compile|builtin`, `lease digest|issue|attenuate|verify`, `mcp serve`, `receipt verify`, `service status|install-script|uninstall-script`, `run`) alongside all v1 commands.

## Verification Evidence (`2026-12-24`)
- **Clippy & Static Analysis (v2.1 final):** `cargo clippy --workspace --all-targets -- -D warnings` (**0 warnings**, MSRV `1.80` preserved); `node .atlas/atlas.mjs map` (10 modules, 0 unmapped), `node .atlas/atlas.mjs lint` (`lint: ok`), `workgraph check docs/work-graph.json` (`green`).
- **Workspace tests & sabotage:** Pre-edit v2.0/v2.1 tests passed for all non-`icacls` crates; **morning unsandboxed run required** for full `cargo test --workspace`, `--release` `perf_oracle` & `v2_launch_torture`, `atlas gates run --where ci` + `parity`, and `sabotage.test.mjs` (Windows AppContainer sandbox blocks MSVC `link.exe` COM discovery & NTFS `WRITE_DAC`).
- **Prior v2.0 `--release` Baseline (`eb4db98`):** Ed25519 Action Lease verify `10,455 ops/sec`, Positive JSON projection + redaction `156,585 ops/sec`, Receipt sign+verify `6,306 ops/sec`, 100-thread race test `7/93` (zero leaks), Vault v2 AEAD `689,284 ops/sec`, Streaming redactor `378.04 MB/s`.

## Open / Owner Tier-2 Actions
1. Create public/private remote (`adbarc92/bulkhead`), cut `main` from `feat/bulkhead-v1`, and push.
2. Run `bulkhead service install-script` in elevated PowerShell if installing `NT SERVICE\bulkhead` locally, or run `bulkhead adopt --dir <repo>` on your active workspaces.
