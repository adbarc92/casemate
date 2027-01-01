# Bulkhead — Repo Status

**Version:** `2.5.0` | **Updated:** `2027-01-01` | **License:** Apache-2.0 | **Status:** Release-ready (`cargo test --workspace` 100% pass across all 10 crates, `cargo clippy --workspace --all-targets -- -D warnings` 0 warnings, Atlas v2 `E2`/`block` mode with 4/4 sabotage proofs)

See [`docs/PHILOSOPHY-AND-DECISIONS.md`](PHILOSOPHY-AND-DECISIONS.md), [`docs/ARCHITECTURE-V2.md`](ARCHITECTURE-V2.md), and [`docs/SECURITY.md`](SECURITY.md) for the protocol specification and threat model.

## Release Highlights

### v2.5 Interactive Step-Up Companion, OAuth2 Refresh, Multipart & Cross-Platform Service Custody
- **Interactive Ed25519 Step-Up Approval Companion (`bulkhead-lease`, `bulkhead-cli`)** — Added domain-separated `SignedStepUpApproval` bound to canonical `ApprovalDigest.sha256_hex` + bounded TTL, `bulkhead lease approve-stepup --digest <HEX> --owner-key <PATH> --approval-dir <DIR>`, and optional `--approval-dir` / `--approval-timeout-secs` on `bulkhead mcp serve` with durable SQLite `consumed_jti` single-use replay protection (keeping strict fail-closed headless default when unconfigured).
- **MCP `tools/preflight` (`bulkhead-mcp`)** — Non-mutating preflight JSON-RPC endpoint returning structured `{ allowed, step_up_required, digest_sha256, estimated_spend_cents, denial_code }` without consuming budgets or contacting upstream.
- **Vault-Backed OAuth2 Refresh Lifecycle (`bulkhead-mcp`, `bulkhead-cli`)** — Added `--oauth2-refresh` with strict `allowed_targets` pinning on `token_url` hosts, DNS-pinned HTTPS refresh requests, RFC 8707 `resource` audience binding, automatic re-encrypted SQLite vault persistence on refresh-token rotation, and dynamic response redaction of freshly minted access tokens.
- **RFC 7578 `BodyEncoding::Multipart` (`bulkhead-packs`, `bulkhead-mcp`)** — Zero-dependency pure-Rust multipart encoder (1 MiB bounded, CSPRNG boundary, strict filename/content-type validation) with audited Cloudflare Worker ES-module script upload operation in `packs/cloudflare-deploy.pack.toml`.
- **Cross-Platform Service Scaffolds (`bulkhead-cli`)** — Added hardened offline Linux `systemd` (`bulkhead service systemd-script`) and macOS `launchd` (`bulkhead service launchd-script`) install/uninstall scripts alongside Windows `NT SERVICE\bulkhead` (`install-script` / `uninstall-script`).

### v2.4 Durable Rolling-Window Quotas, Cumulative Spend Ceilings & Body Predicates
- **Durable SQLite Quota & Spend Ledger (`bulkhead-store`, `bulkhead-lease`, `bulkhead-mcp`, `bulkhead-cli`)** — Added `CallWindowQuota` and `max_spend_cents` with monotonic offline attenuation, `O(1)` `lease_usage_totals` + millisecond-indexed `lease_usage_events` inside `TransactionBehavior::Immediate`, fail-closed JSON-RPC `-32004`.
- **Unified `body_predicates` Engine (`bulkhead-packs`, `bulkhead-mcp`)** — Declarative nested dot-path `required_body_fields`, `body_predicates` (`IntRange`, `OneOf`, strict bare-address `EmailDomain`, `MaxArrayLen`, `ScalarString`), and `spend_field` + `spend_scale_div` (`div_ceil`).
- **Audited First-Party Packs (`packs/`)** — Generic packs covering Stripe checkout/webhooks, Cloudflare KV/Workers/Pages deploy, Resend outbound email, GitHub org publishing, edge metrics, and capped ad campaigns.

### v2.3 Vault-Backed MCP Custody, Private-ACL Key Ergonomics & Atlas `E2`/`block`
- Vault-backed `bulkhead mcp serve --secret <NAME>` with `destination_pin_hash` origin binding, live per-call Ed25519 `KillSwitchGate` (`-32003`), `bulkhead key generate`/`pubkey`, `bulkhead doctor`, OS-locked `ReceiptJournal::resume`, and Atlas v2 `E2`/`block` promotion (`lease.G1`, `packs.G1`, `guard.G1`, `mcp.G1`, 4/4 sabotage fixtures).
