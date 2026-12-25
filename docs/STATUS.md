# Bulkhead — Repo Status

**Branch:** `main` (v2.1.0) | **Status:** v2.1 hardened and verified (`cargo test --workspace` 100% pass across all 10 crates, `cargo clippy --workspace --all-targets -- -D warnings` **0 warnings**, `--release` `perf_oracle` + `v2_launch_torture` 4/4 pass, Atlas v2 shadow Forms + 3/3 sabotage fixtures pass)

## What Shipped
Platform-agnostic **Agent Custody & Delegated Authority Broker** in Rust (10-crate workspace, Apache-2.0, zero paywalls, zero system MITM Root CA, `#![forbid(unsafe_code)]` across core/crypto/lease/packs/mcp/cli):

### v2.1 Hardening, Perf & Atlas v2 (`docs/SECURITY.md`, `docs/atlas/`, `crates/bulkhead-packs/tests/perf_oracle.rs`)
- **`bulkhead-guard`** — Single-pass `LeftmostFirst`+`DFA` SIMD prefilter + `Standard` DFA overlapping matcher + single-copy streaming fast path; bounded UTF-8 continuation floor (`<= 3` bytes) and streaming tail-suppression for generic tokens exceeding `max_carry` (zero tail leaks, bounded memory).
- **`bulkhead-packs`** — Strict custom `deserialize_paths` OpenAPI compiler (skipping only `x-*` vendor extensions, failing closed on malformed ordinary paths, supporting OpenAPI 3.1 nullable type arrays and nested local JSON Pointer `$ref` traversal under `#/components/schemas/`), static ASCII-CI DFAs, `$ref` projection cache, static `AhoCorasick` `is_sensitive`, and pre-redacted `Selection::prepare_keys`; frozen 10x `perf_oracle` with release regression ceilings.
- **`bulkhead-cli`** — Hardened offline `service install-script` & `service uninstall-script` (`WindowsServiceScaffold`) with strict ASCII Windows drive-path allowlist, top-level Windows system root blocklist (`C:\ProgramData`, `C:\Windows`, `C:\Users`, `C:\Program Files`), `.bulkhead-data-dir` ownership marker + non-reparse-point guard before `-PurgeData`, verbatim `Start-Process` `sc.exe binPath=` quoting for PS 5.1/7 compatibility, and Administrator elevation checks on both scripts.
- **Atlas v2 & Governance** — `.atlas/atlas.mjs`, `docs/atlas/` shadow Forms (`bulkhead-lease`, `bulkhead-packs`, `bulkhead-guard`), `gates.json`, pristine+diagnostic `sabotage.test.mjs`, `docs/SECURITY.md`, `docs/work-graph.json`, and `.agents/skills/verify-bulkhead/SKILL.md`.

### v2.0 Launch-Hardened Protocol & Runtimes (`README.md`, `docs/ARCHITECTURE-V2.md`, `docs/ADR-0001-v2-action-leases.md`)
- **`bulkhead-lease`** — Structurally attenuatable Ed25519 **Action Leases**, thread-safe `ConcurrentLeaseEvaluator` (100-thread race-tested), canonical `ApprovalDigest`, Ed25519-signed tamper-evident **Receipt Chain** + `ReceiptCheckpoint`, and cross-platform custody traits (`NT SERVICE\bulkhead` descriptor + honest `SameUidFallback`).
- **`bulkhead-packs`** — Strict `#[serde(deny_unknown_fields)]` declarative **Capability Packs**, literal owner-bound HTTPS origin pinning, **positive JSON response projection**, deterministic OpenAPI 3.x compiler (`4 MiB` DoS cap), and built-in packs (GitHub, Cloudflare, Private SaaS).
- **`bulkhead-mcp`** — Bounded **MCP JSON-RPC 2.0 `stdio` server** (`1 MiB` cap), live HTTPS **`HttpPackExecutor`** (path sanitization, DNS-pinned SSRF guard, `redirect::Policy::none()`, `Accept-Encoding: identity`, `4 MiB` cap), durable **`PersistentReceiptStore`**, AWS `credential_process`, opt-in legacy `RootDisclosed` pinned runner, and `bulkhead adopt`.
- **`bulkhead-cli`** — Full v2 command surface (`adopt [--apply]`, `pack compile|builtin`, `lease digest|issue|attenuate|verify`, `mcp serve`, `receipt verify`, `service status|install-script|uninstall-script`, `run`) alongside all v1 commands.

## Verification Evidence (`2026-12-25`)
- **Workspace Tests & Clippy:** `cargo test --workspace` (**100% pass across all 10 crates + integration + doc-tests**); `cargo clippy --workspace --all-targets -- -D warnings` (**0 warnings**, MSRV `1.80`).
- **Frozen 10x `--release` `perf_oracle` (`eb4db98 -> v2.1`):**
  - OpenAPI `compile_10x800ops`: `151.19 ms -> 71.68 ms` (**2.11x faster**, ceiling `<500 ms`)
  - Positive JSON `project_10x2000rows`: `168.78 ms -> 74.22 ms` (**2.27x faster**, ceiling `<500 ms`)
  - Redactor `clean_50k_strs`: `19.16 ms -> 4.81 ms` (**3.98x faster**, ceiling `<50 ms`)
  - Streaming `stream_16MiB`: `3.40 ms` (**4,707.1 MB/s**, floor `>1,500 MB/s`)
- **`--release` `v2_launch_torture` (`4/4` pass, `0.39s`):** `project_and_redact` `156,585 -> 237,660 ops/sec` (+52%), `lease_verify` `7,516 ops/sec`, `receipt_sign_and_verify` `6,137 ops/sec`, 100-thread race test pass, live E2E MCP + HTTP + DoS + receipt verify pass.
- **Atlas v2 & Workgraph:** `atlas map` (10 modules, 0 unmapped, Rust crate edges resolved), `atlas lint` (`lint: ok`), `atlas gates run --where ci` + `parity` (`E-level: E0 ratio: 0.86`), `sabotage.test.mjs` (3/3 pristine pass + invariant test failure verified), `workgraph check docs/work-graph.json` (`green`).

## Open / Owner Tier-2 Actions
1. Create public/private remote (`adbarc92/bulkhead`) and push local `main`.
2. Run `bulkhead service install-script` in elevated PowerShell if installing `NT SERVICE\bulkhead` locally, or run `bulkhead adopt --dir <repo>` on your active workspaces.
