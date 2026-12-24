# Bulkhead — Repo Status

**Branch:** `feat/bulkhead-v1` | **Status:** v0.1.0 complete, 161/161 tests green, release binary built

## What Shipped
Platform-agnostic, write-only Agent Secrets & Capability Broker in Rust (7-crate workspace, Apache-2.0, zero paywalls, zero MITM Root CA):
- **`bulkhead-core`** — `SecretBytes`/`SecretString` (`Zeroizing`, no `Serialize`), strict `CanonicalHost`/`HostPattern`/`CanonicalPath`, duplicate-key-rejecting RFC 8785 canonical JSON, `#[serde(deny_unknown_fields)]` sync manifests.
- **`bulkhead-crypto`** — `#![forbid(unsafe_code)]`, owner-bound v2 `AES-256-GCM` AEAD with cached HKDF subkeys & online key rotation (`old_ciphers` + `rewrap`), zero legacy v1 fallback, HKDF-peppered constant-time bearer tokens (`NO_ROW_HASH`), asymmetric Ed25519 approval seals, Ed25519-signed kill switch, compile-time zero-`std::env` invariant test.
- **`bulkhead-store`** — SQLite WAL (`rusqlite` bundled) `StorageBackend`, write-only secrets + destination-hijack pinning + optimistic version concurrency check, atomic `PRIMARY KEY` single-use `jti` replay protection, SHA-256 hash-chained value-free audit ledger, anti-rollback & same-seq conflict-rejecting kill-switch store.
- **`bulkhead-guard`** — Single-pass DFA Aho-Corasick streaming multi-encoding overlap redactor (raw, hex, base64/base64url, UTF-16LE base64, URL/double-URL, JSON/HTML, head/tail fragments, generic provider tokens; UTF-8 safe & bounded carry), DNS-pinned fail-closed IPv4/IPv6/CGNAT/metadata/RFC2765/NAT64 SSRF egress guard, default-deny policy engine.
- **`bulkhead-adapters`** — Direct HTTPS Cloudflare Pages (`secret_text` + `plain_text`), Cloudflare Workers, Fly GraphQL, and zero-MITM typed `HttpCapabilityAdapter` (strips `Accept-Encoding`/method-override headers & `_method` query, refuses compressed upstream responses fail-closed, scrubs response headers & body).
- **`bulkhead-server`** — Async Axum HTTP service (`#![deny(unsafe_code)]`), constant-time bearer auth, duplicate-key-rejecting `StrictJson`, `RLIMIT_CORE=0` on Unix, full `/v1/*` API + `/healthz`.
- **`bulkhead-cli`** — Single cross-platform binary (`init`, `serve`, `health`, `secret`, `token`, `approve`, `sync`, `call`, `audit`, `killswitch`) with owner-only Windows NTFS ACL hardening (`icacls` SDDL verification, fail-closed on permissive ACLs/inheritance/symlinks), Unix `0600` enforcement, env/keyfile-only secret key loading (CLI `--master-key-*`/`--token-pepper-*` flags removed with scrubbed diagnostics) + hardened non-root `Dockerfile` / `docker-compose.yml` + 9-target `examples/eleuteria-pages.manifest.toml`.

## Verification Evidence
- **Release binary (`2026-12-24`, from `90a1a61`):** `cargo clean -p bulkhead-cli --release && cargo build --release` → `target/release/bulkhead.exe` (`8,093,696` bytes, SHA-256 `470DF32B408F2D208764771864D93D4508F826E518E034D1B9DF31D187A7EE97`). Smoke checks passed (`--version` = `bulkhead 0.1.0`, `init` owner-only NTFS ACL hardening + fail-closed inherited-DACL check, `audit verify` = `valid: true`, `secret list` = `[]`).
- **Tests:** `161 passed; 0 failed` (`core`: 3, `crypto`: 54, `store`: 9, `guard`: 40, `adapters`: 11, `server`: 14 incl. 6 red-team + 1 perf oracle, `cli`: 19 unit + 11 binary E2E).
- **Cross-family reviews:** Every crate independently reviewed across Claude Opus 5.5 and GPT-6.3-Astra; verified High/Medium findings fixed (compressed-response redaction bypass, UTF-8/bounded streaming carry, concurrent rotation version conflict, same-seq kill-switch conflict, manifest `deny_unknown_fields`, active-only admin bootstrap, symlink/non-regular file rejection, SDDL alias/flag/rights validation, `\\?\` verbatim path handling, and publish cleanup error propagation).
- **Neon `perf-audit` (`--release`):**
  - Vault v2 AEAD round-trip: `384,941` → **`689,284 ops/sec`** (`1.79×`)
  - Streaming redactor (50 secrets, 10 MiB / 4 KiB chunks): `336.67` → **`378.04 MB/s`** (`26.45 ms`)
  - Ed25519 approval verify: **`22,502–27,986 ops/sec`**
  - SQLite WAL hash-chained audit (500 appends + full verify): **`10.89–14.71 ms`**

## Open / Next Owner Actions (Tier 2)
1. Run `bulkhead init --out-dir <private-dir>` to mint live keys (`approver.ed25519` stays owner-only).
2. Load Eleuteria secrets via stdin (`bulkhead secret set ...`) and run `bulkhead sync --manifest examples/eleuteria-pages.manifest.toml --dry-run` → `bulkhead approve` → live sync.
3. Optional follow-up outside this repo: patch the 3 Critical bugs in `llm-suite/tools/desk-runner/` if keeping the legacy PowerShell runner active.
