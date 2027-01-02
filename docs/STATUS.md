# Casemate — Repo Status

**Version:** `2.6.0` (+ Canary Leases `#2`) | **Updated:** `2027-01-01` | **License:** Apache-2.0 | **Status:** Release-ready (`cargo test --workspace` 100% pass across all 10 crates, `cargo clippy --workspace --all-targets -- -D warnings` 0 warnings, Atlas v2 `E2`/`block` with 4/4 sabotage proofs, streaming redaction `~8.9 GB/s`)

See [`docs/PHILOSOPHY-AND-DECISIONS.md`](PHILOSOPHY-AND-DECISIONS.md), [`docs/ARCHITECTURE-V2.md`](ARCHITECTURE-V2.md), and [`docs/SECURITY.md`](SECURITY.md) for the protocol specification and threat model.

## Current State
- **Canary Leases & MCP `strayIn` Auto-Revocation (`#2`, `592280b`)** — Stateless HMAC-SHA256 traceable decoys (`Hex`, `Base64Url`, `Uuid`, prefix-bound `Prefixed`) with `Zeroize` + `ConstantTimeEq` in `casemate-lease`, bounded `strayIn` scanning (`64 KiB` / `256` checks, percent-decode + `Basic` base64), atomic SQLite `canary_revocations` in `casemate-store`, pre-validation MCP inspection (`-32005` + Ed25519 receipt with zero raw token leakage) in `casemate-mcp`, and `casemate canary keygen|mint|verify` + `mcp serve --canary-key` in `casemate-cli`.
- **v2.6.0 Adversarial Hardening & Crash-Durable Receipts (`#1`, `006d74d`)** — Per-call crash-durable receipts (`serve_stdio_with_receipt_hook`), exact `StreamRedactor` overlap/UTF-8 precision, multi-process OAuth2 reload/lock recovery, JSON key+value redaction, strict RFC 6890 IPv6 egress blocks, atomic step-up claim, OS-locked `.admin.lock`, and `O(1)`-memory stdio line draining.
- **v2.3–v2.5 Core Platform** — Vault-backed `casemate mcp serve --secret` with origin pinning & signed `KillSwitchGate` (`-32003`), durable SQLite `O(1)` rolling-window quotas & spend ceilings (`-32004`), unified nested `body_predicates`, interactive Ed25519 step-up approvals + `tools/preflight`, OAuth2 refresh lifecycle, RFC 7578 multipart, audited packs (`packs/`), and offline Windows/systemd/launchd service scaffolds.

## Next Steps (Owner / Tier-2)
- Rebuild & install `casemate.exe` (`cargo build --release`) into `~/.local/bin/` to expose `casemate canary` + `--canary-key`.
- Run owner-only OS service installation (`install-casemate-service.ps1`), seed live secrets into `~/.casemate/casemate.db`, and cut over live Kiln broker (`bootstrap-kiln-vault.ps1 -Apply`).
- Finalize public Apache-2.0 repository publication (`D-public-release`).
