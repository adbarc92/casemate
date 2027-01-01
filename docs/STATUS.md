# Bulkhead — Repo Status

**Branch:** `main` (v2.2.0) | **Updated:** `2027-01-01` | **Status:** v2.2 live-wire & receipt-continuation verified (`cargo test --workspace` 100% pass across all 10 crates, 0 warnings, Atlas v2 `lint: ok`, verified end-to-end by Kiln PR #30 real compiled-binary loopback E2E harness)

See [`docs/PHILOSOPHY-AND-DECISIONS.md`](PHILOSOPHY-AND-DECISIONS.md) for the consolidated Bulwark automation philosophy, full cross-repo decision ledger, root-cause inventory, and v2.3 finishing roadmap.

## What Shipped
Platform-agnostic **Agent Custody & Delegated Authority Broker** in Rust (10-crate workspace, Apache-2.0, zero paywalls, zero system MITM Root CA, `#![forbid(unsafe_code)]` across core/crypto/lease/packs/mcp/cli):

### v2.2 Live-Wire Pack Execution, Full Receipt Replies & OS-Locked Journal Resume (`44a5016`, `2027-01-01`)
- **`bulkhead-packs`** — Extended `PackOperation` (`#[serde(default)]`, strict `deny_unknown_fields`) with declarative `body_encoding` (`Json` | `FormUrlEncoded` | `RawText`), `query_params`, `header_params` (with forbidden security-header denylist), generic `resource_template`, `param_prefixes`, `allowed_body_fields`, and `pinned_body`. Validated fail-closed in `CapabilityPack::validate()`.
- **`bulkhead-mcp`** — Upgraded `HttpPackExecutor` with deterministic recursive bracket form encoding (`url::form_urlencoded`), query & header parameter forwarding with `resource_template` bindings propagated uniformly across path/query/headers, `param_prefixes` enforcement, `allowed_body_fields` / `pinned_body` enforcement, and `RawText` encoding. `McpServer::call` now returns the full signed `receipt` object alongside `receipt_id` and `receipt_signature_b64` so callers verify Ed25519 signatures + digests + hash chains live per call.
- **`bulkhead-lease` & `bulkhead-cli`** — Added `ReceiptJournal::resume` (verifying existing chain before continuing `seq`/`head_hash`) + `new_receipts()`, wired into `bulkhead mcp serve` behind an OS-backed exclusive `File::try_lock()` guard (`JournalLockGuard`) and strict `ErrorKind::NotFound` metadata handling.
- **`packs/kiln-stage1/`** — Consolidated the 3 live-tested Kiln Stage-1 packs (`stripe-stage1.pack.toml`, `cloudflare-stage1.pack.toml`, `worker-metrics-stage1.pack.toml`) directly into Bulkhead as canonical reference packs.
- **Cross-Repo Live Verification:** Verified end-to-end by `adbarc92/kiln` PR #30 (`tests/kiln-bulkhead-e2e.test.ts`), spawning 3 compiled `bulkhead.exe` daemons over stdio against loopback Stripe, Cloudflare KV, and real `worker.js` Durable Objects, passing both in-flight `node:crypto` Ed25519 verification and `bulkhead receipt verify --checkpoint` across all 3 journals.

### v2.1 Hardening, Perf & Atlas v2 (`213bb65`, `docs/SECURITY.md`, `docs/atlas/`)
- **`bulkhead-guard`** — Single-pass `LeftmostFirst`+`DFA` SIMD prefilter + `Standard` DFA overlapping matcher + single-copy streaming fast path (`4,707 MB/s`); bounded UTF-8 continuation floor (`<= 3` bytes) and streaming tail-suppression.
- **`bulkhead-packs`** — Strict custom `deserialize_paths` OpenAPI compiler (OpenAPI 3.1 nullable type arrays, nested `#/components/schemas/` `$ref` traversal, map-only root/operations), static ASCII-CI DFAs, `$ref` projection cache, frozen 10x `perf_oracle`.
- **`bulkhead-cli`** — Hardened offline `service install-script` & `service uninstall-script` (`WindowsServiceScaffold`) with system-root blocklist, `.bulkhead-data-dir` ownership marker + non-reparse-point guard, and elevation checks.
- **Atlas v2 & Governance** — `.atlas/atlas.mjs`, `docs/atlas/` Forms (`bulkhead-lease`, `bulkhead-packs`, `bulkhead-guard`), `gates.json`, `sabotage.test.mjs`, `docs/SECURITY.md`, `docs/work-graph.json`, `.agents/skills/verify-bulkhead/SKILL.md`.

### v2.0 Launch-Hardened Protocol & Runtimes (`docs/ARCHITECTURE-V2.md`, `docs/ADR-0001-v2-action-leases.md`)
- **`bulkhead-lease`**, **`bulkhead-packs`**, **`bulkhead-mcp`**, **`bulkhead-cli`**, plus v1 write-only AES-256-GCM vault (`bulkhead-core`, `bulkhead-crypto`, `bulkhead-store`, `bulkhead-adapters`, `bulkhead-server`).

## Next Engineering Focus (`v2.3` — See `docs/PHILOSOPHY-AND-DECISIONS.md` & `docs/work-graph.json`)
1. **Vault-backed `bulkhead mcp serve` (`B-v2-3-vault-backed-mcp`):** Resolve secrets from Bulkhead's write-only SQLite vault (`--vault` / `--secret`) + enforce `allowed_targets` origin binding + wire signed kill-switch enforcement into `McpServer`, eliminating `--secret-env` leakage into caller processes.
2. **Key custody & ergonomics (`B-v2-3-key-ergonomics`):** Route `v2.rs::load_signing_key` through `keys.rs` private-ACL checks; add `bulkhead key generate`, `bulkhead key pubkey`, and `bulkhead doctor`.
3. **Cutover packs & Atlas block promotion (`B-v2-3-packs-and-atlas-block`):** Add Cloudflare deploy & Stripe webhook packs, validate all `packs/*.toml` in `cargo test`, add `bulkhead-mcp` Atlas Form, and promote Atlas gates to `block` mode.

## Open / Owner Tier-2 Actions
1. Decide repo directory promotion out of `ARCHIVE/` and create GitHub remote (`adbarc92/bulkhead`, private vs public Apache-2.0), then push `main`.
2. After `v2.3` vault-backed `mcp serve` lands: run `bulkhead init`, seal live Stripe/Cloudflare/Metrics keys via stdin, optionally install `NT SERVICE\bulkhead`, and issue Kiln Stage-1 leases.
