# PR-READY: `bulkhead` v2.1 Hardening + 10x Perf-Audit + Atlas v2 (`feat/bulkhead-v2-1`)

> **Morning Action Required (Sandbox Boundary):** All code, Atlas v2 shadow Forms, `docs/SECURITY.md`, `docs/work-graph.json`, `docs/STATUS.md`, and P0/P1/P2 pre-review fixes are cleanly committed on `feat/bulkhead-v2-1`, with `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings, MSRV 1.80), `atlas map/lint`, `workgraph check`, and `pwsh` AST parsing all passing fresh. Because Windows AppContainer sandbox blocks MSVC `link.exe` COM discovery and NTFS `WRITE_DAC` (`icacls`), run the single unsandboxed verification block below + cross-family Codex review before merging.

## Morning Verification Commands (Unsandboxed)
```powershell
Set-Location E:\MajorProjects\INFRASTRUCTURE\bulkhead-wt\v2-1
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --release -p bulkhead-cli --test v2_launch_torture -- --nocapture
cargo test --release -p bulkhead-packs --test perf_oracle -- --nocapture
node .atlas/atlas.mjs map
node .atlas/atlas.mjs lint
node .atlas/atlas.mjs gates run --where ci --json | Set-Content outcomes.json
node .atlas/atlas.mjs parity --outcomes outcomes.json
Remove-Item -Force outcomes.json -ErrorAction SilentlyContinue
node docs/atlas/sabotage.test.mjs
workgraph check docs/work-graph.json
```

---

## Summary of v2.1 Changes
1. **Hardened Offline Windows Service Scaffold (`crates/bulkhead-cli/src/service_scaffold.rs`, `cli.rs`, `v2.rs`):**
   - Adds `bulkhead service install-script` and `bulkhead service uninstall-script` (`WindowsServiceScaffold::new` / `for_uninstall`) emitting `-WhatIf`-capable PowerShell scripts for `NT SERVICE\bulkhead` (zero live SCM touches).
   - Enforces a strict ASCII allowlist (`^[A-Za-z]:\\`, `[A-Za-z0-9 ._\\-]` only) rejecting Unicode smart quotes (`U+2018`–`U+201B`, which PowerShell lexes as single quotes), PowerShell metacharacters, trailing `\`, drive roots (`C:\`), UNC paths, wildcards, `%`, and `.`/`..` traversal.
   - Uses verbatim `Start-Process -FilePath $ScPath -ArgumentList $ScArgs` with `\"`-escaped `binPath=` for PowerShell 5.1 & 7 quoting parity, and requires Administrator elevation on both install and uninstall scripts (unless `-WhatIf`).
2. **10x Whole-Pipeline Perf-Audit + Streaming Security Hardening (`bulkhead-guard`, `bulkhead-packs`, `bulkhead-mcp`, `bulkhead-server`, `bulkhead-core`):**
   - `crates/bulkhead-guard/src/redactor.rs`: Single-pass SIMD/DFA `prefilter` + `Standard` DFA overlapping matcher + single-copy streaming clean-chunk fast path; caps `floor_utf8_cut` to `<= 3` continuation bytes (blocking non-UTF-8 `0x80..=0xBF` carry-cap bypass); adds `suppress_generic_tail` to prevent plaintext tail leaks when greedy generic tokens (`sk_live_...`, `AIza...`) exceed `max_carry`.
   - `crates/bulkhead-packs/src/compiler.rs`: Typed `serde::Deserialize` OpenAPI compiler supporting OpenAPI 3.1 nullable type arrays and `x-*` path extensions, static ASCII-CI DFAs, and verified `#/components/schemas/` `$ref` projection cache.
   - `crates/bulkhead-packs/src/projector.rs`: Static `AhoCorasick` `is_sensitive` detector + per-selection pre-redacted `Selection::prepare_keys`.
   - `crates/bulkhead-packs/tests/perf_oracle.rs`: Frozen 10x–100x scale oracle (OpenAPI 10x800 ops, 10x2000 rows projection + redaction, 50k clean strings, 16 MiB streaming).
   - `crates/bulkhead-lease`: Audited `lease.rs` + `receipt.rs`; Ed25519 signing/verification dominates (`10.4k` / `6.3k ops/sec`), no further `>= 2x` structural win remains without changing locked crypto primitives.
   - `crates/bulkhead-core/src/lib.rs`: Added `#![forbid(unsafe_code)]` (aligning with `K2`).
   - `crates/bulkhead-server/src/service.rs`: Replaced `contains_key`+`insert` with `BTreeMap::entry` (`Entry::Vacant`) for clean clippy.
   - `crates/bulkhead-cli/Cargo.toml`: Inherited `rust-version.workspace = true` (`1.80`) to enforce workspace MSRV.
3. **Atlas v2 Shadow Forms, Security Threat Model & Governance:**
   - Added `.atlas/atlas.mjs`, `docs/atlas/` shadow Forms (`bulkhead-lease`, `bulkhead-packs`, `bulkhead-guard`), `docs/atlas/gates.json`, CRLF-safe & linker-guarded `docs/atlas/sabotage.test.mjs`, `docs/SECURITY.md`, `docs/work-graph.json`, `.agents/skills/verify-bulkhead/SKILL.md`, and updated `docs/STATUS.md`.

## Local Verification Evidence (Sandbox — Post-Final-Edit)
- `cargo clippy --workspace --all-targets -- -D warnings` (MSRV `1.80`, `CARGO_INCREMENTAL=0`): **exit 0 (0 warnings across all 10 crates + all test targets)**
- `node .atlas/atlas.mjs map`: **exit 0** (`10 modules, 0 unmapped`)
- `node .atlas/atlas.mjs lint`: **exit 0** (`lint: ok`)
- `workgraph check docs/work-graph.json`: **exit 0** (`green`, 0 conflicts)
- Fresh-context `research` pre-review (2 rounds; resolved 1 P0 PowerShell Unicode smart-quote injection, 3 P1s, 2 P2s; verified install & uninstall PS templates with `pwsh` AST parser `PARSE_ERRORS=0`): **PASS**
- **Pending unsandboxed morning verification:** `cargo test --workspace` (re-linking modified crates + 12 `icacls` `WRITE_DAC` tests), `--release` `perf_oracle` & `v2_launch_torture`, `atlas gates run --where ci` + `parity`, `node docs/atlas/sabotage.test.mjs`, and cross-family Codex (`gpt-6.3-astra`) review.
