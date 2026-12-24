# Bulkhead — Repo Status

**Branch:** `feat/bulkhead-v1` | **Status:** v2.0.0 launch-hardened (10-crate workspace), **204/204 tests green (0 warnings)**, release binary built & torture-verified

## What Shipped
Platform-agnostic **Agent Custody & Delegated Authority Broker** in Rust (10-crate workspace, Apache-2.0, zero paywalls, zero system MITM Root CA, `#![forbid(unsafe_code)]` across crypto/lease/packs/mcp/cli):

### v2 Launch-Hardened Protocol & Runtimes (`README.md`, `docs/ARCHITECTURE-V2.md`, `docs/ADR-0001-v2-action-leases.md`)
- **`bulkhead-lease`** — Structurally attenuatable Ed25519 **Action Leases** (monotonic offline narrowing across ops/resources/max_calls/TTL/delegable, anti-splice block digests), thread-safe `ConcurrentLeaseEvaluator` (100-thread race-tested), broker-owned canonical `ApprovalDigest`, Ed25519-signed tamper-evident **Receipt Chain** + independent truncation-detecting `ReceiptCheckpoint`, and cross-platform custody/approval traits (`NT SERVICE\bulkhead` descriptor + honest `SameUidFallback`).
- **`bulkhead-packs`** — Strict `#[serde(deny_unknown_fields)]` declarative **Capability Packs** (`AuditedRegistry` / `LocalCompiled`), literal owner-bound HTTPS origin pinning, **positive JSON response projection** with capability-URL/credential-field rejection + `bulkhead-guard` scrubbing, deterministic **OpenAPI 3.x → fail-closed compiler** (`4 MiB` DoS cap), and reviewed built-in packs (GitHub, Cloudflare, Private SaaS).
- **`bulkhead-mcp`** — Bounded **MCP JSON-RPC 2.0 `stdio` server** (`1 MiB` framing cap, duplicate-key rejection, lease enforcement, step-up gating, positive projection, signed receipts), live HTTPS **`HttpPackExecutor`** (strict path-template param sanitization blocking `/\..?#@`, DNS-pinned SSRF egress guard, `redirect::Policy::none()`, `Accept-Encoding: identity` + compressed-response refusal, `4 MiB` response cap), durable **`PersistentReceiptStore`** (canonical JSONL + `sync_all()` + torn-write detection + atomic checkpoints), **AWS `credential_process`** Derived-Disclosed provider, opt-in legacy **`RootDisclosed` pinned runner**, and **`bulkhead adopt`** (`--apply` safe `.bak` migration + posture scorer).
- **`bulkhead-cli`** — Full v2 command surface (`adopt [--apply]`, `pack compile|builtin`, `lease digest|issue|attenuate|verify`, `mcp serve`, `receipt verify`, `service status|install-script`, `run`) alongside all v1 commands.

## Verification Evidence (`2026-12-24`)
- **Release binary:** `cargo build --release` → `target/release/bulkhead.exe` (`8,887,296` bytes, SHA-256 `AC48E69E01886A9C2FF0B2B898BBA0EBDA884820F1F64870D2F43CD0662F3539`).
- **Workspace tests:** **`204 passed; 0 failed`** (`0` compiler warnings) across all 10 crates (`core`: 3, `crypto`: 54, `store`: 9, `guard`: 40, `adapters`: 11, `server`: 14 incl. 6 red-team + 1 perf oracle, `lease`: 9, `packs`: 10, `mcp`: 16, `cli`: 19 unit + 11 v1 E2E + 4 v2 Red E2E + 4 v2 launch torture/concurrency/live-HTTP-E2E/perf).
- **`--release` Benchmarks (`cargo test --release --test v2_launch_torture`):**
  - Ed25519 Action Lease verify: **`10,455 ops/sec`** (`95 µs/op`)
  - Positive JSON projection + capability-URL check + multi-encoding redaction: **`156,585 ops/sec`** (`6.4 µs/op`)
  - Ed25519 Receipt sign + full chain & checkpoint verify: **`6,306 ops/sec`**
  - 100-thread race test (`max_calls: 7`): **7 allowed / 93 denied** (zero race leaks)
  - Vault v2 AEAD round-trip: **`689,284 ops/sec`** · Streaming redactor: **`378.04 MB/s`**
- **Cross-family review:** Architecture converged across 3 rounds of GPT-6.3-Astra ↔ Claude Opus 5.5 adversarial critique; implementation reviewed line-by-line by Neon and verified against independent frozen Red + torture suites.

## Open / Owner Tier-2 Actions
1. Create public/private remote (`adbarc92/bulkhead`), cut `main` from `feat/bulkhead-v1`, and push.
2. Run `bulkhead service install-script` in elevated PowerShell if installing `NT SERVICE\bulkhead` locally, or run `bulkhead adopt --dir <repo>` on your active workspaces.
