# Bulkhead — Consolidated Philosophy, Decisions & Finishing Roadmap

> **Purpose:** Single authoritative consolidation of Bulkhead's ("Bulwark" philosophy) mission, owner-verbatim guiding principles, cross-repo architectural decisions, previously scattered `docs-hub` records, and the concrete finishing roadmap to eliminate recurring manual-credential bottlenecks across Kiln and the entire autonomous fleet.
>
> **Updated:** 2027-01-01 · **Canonical Local Repo:** `E:\MajorProjects\ARCHIVE\bulkhead` (`main`)

---

## 1. Guiding Philosophy (Verbatim Owner Directives)

### Full End-to-End Automation — The Bulwark (Agent Password Manager) Standard (`2027-01-01`)
Captured from Kiln ADR 0047 (`adbarc92/kiln:docs/design/0047-autonomous-philosophy-and-bulwark-adr.md`):

> *"This system should be FULLY automated. If I’m still needing to set up 3, that’s a problem we need to figure out a more durable solution for. That’s the underlying philosophy behind Bulwark—the agent password manager—and we need to more properly adopt that."*

> *"Yes. Then we need to step outside the loop and interrogate the fundamental assumptions this is based on. We should be optimistic, and practical. We should keep iterating until we find as many solutions as possible, exploring every potential surface area with mathematic precision."*

> *"Okay, let's consolidate everything important and relevant--including decisions, philosophy, etc.--in a Bulkhead repository so that we can focus on finishing that piece out correctly and we stop running into this problem."*

### Core Design Axioms
1. **Manual recurring credential setup is a structural defect:** Whenever an autonomous system (Kiln, Eleuteria fleet deploys, gateway syncs, or coding agents) forces the owner to click through dashboards or copy plaintext keys into `.env` / `process.env` per probe or per app, Bulkhead is not finished yet.
2. **Honest physics over security theater:** Enforce real capability boundaries through the **Three Honest Custody Contracts** (`Brokered` default, `Derived-Disclosed` for STS/GitHub App tokens, `Root-Disclosed` opt-in legacy with honest accident-proof redaction labeling), never fake DLP or local MITM Root CAs.
3. **Owner-sealed once, agent-leased narrowly forever:** The owner seals a root credential into Bulkhead's encrypted write-only vault **once** (via stdin / OS custody) and issues narrow, time-bounded, budget-capped, Ed25519-signed **Action Leases**. Agents execute bounded operations via MCP stdio / typed packs with zero raw credentials in their own environment, config, logs, or transcripts — and every action produces a cryptographically verifiable Ed25519 **ActionReceipt** chain.
4. **Fail closed at every layer:** Unknown pack fields, mismatched origins, resource-template violations, forbidden headers, unallowlisted body fields, capability URLs, truncated/tampered receipts, concurrent journal writers, and expired leases all deny cleanly.

---

## 2. Consolidated Decision Ledger

| Date | Decision | Status | Source |
|---|---|---|---|
| **2026-12-23** | **Repo & Binary Name Locked as `bulkhead`** (evaluated Airlock/Deadbolt/Sluice/Blindbox/Lockbox; "Bulwark" refers to the same agent-password-manager philosophy). Owner-only NTFS ACLs enforced in `bulkhead-cli/src/keys.rs` and CLI key argv flags removed (`90a1a61`). | Decided / Shipped | `docs-hub/desk/harvest-decide-bulkhead-rename...`, `overnight/bulkhead-ntfs-acls-and-key-flags` |
| **2026-12-24** | **ADR 0001 — Bulkhead v2 Protocol Spine:** Structurally attenuatable Ed25519 Action Leases (`bulkhead-lease`), Three Honest Custody Contracts, Declarative Capability Packs + OpenAPI Compiler + Positive Response Projection (`bulkhead-packs`), Zero-TCP MCP stdio server + `bulkhead adopt` (`bulkhead-mcp`, `bulkhead-cli`), Windows-first `NT SERVICE\bulkhead`. | Ratified / Shipped | `docs/ADR-0001-v2-action-leases.md`, `docs/ARCHITECTURE-V2.md` |
| **2026-12-25** | **v2.1 Hardening, 10x Perf-Audit & Atlas v2:** Single-pass streaming redactor (`4,707 MB/s`), strict OpenAPI compiler + 2.1x–4.0x speedups, hardened offline `WindowsServiceScaffold`, `docs/SECURITY.md`, Atlas v2 shadow Forms (`bulkhead-lease`, `bulkhead-packs`, `bulkhead-guard`) + 3/3 sabotage proofs. | Shipped (`213bb65`) | `docs/STATUS.md`, `docs/atlas/` |
| **2026-12-30** | **Safe Automation Blueprint (Cloudflare & Stripe Cutover Packs):** Separate unattended Tier-1 automation from atomic Tier-2 owner seal (`bulkhead lease issue`) via declarative Brokered capability packs for Cloudflare (KV/Workers/Pages/secrets) and Stripe (products/prices/payment links/read telemetry/webhooks) + Ed25519 deploy receipts. | Partially Shipped (Kiln Stage-1 packs done; CF deploy & Stripe webhook packs pending) | `docs-hub/overnight/bulkhead-cloudflare-stripe-cutover-packs.json` |
| **2026-12-31** | **Temporary Archival Override (`ADR 0046`):** Bulkhead was placed in `E:\MajorProjects\ARCHIVE\bulkhead` during the Dec 30 Strategy Charter consolidation so build bandwidth concentrated on Kiln. | Superseded by `2027-01-01` re-activation | `adbarc92/kiln:docs/design/0046-system-endstate-adr.md` |
| **2027-01-01** | **Re-Activation as Critical Enabling Substrate (`v2.2`):** Kiln's Stage-1 autonomy audit proved Bulkhead is required on the critical path. Shipped native `BodyEncoding` (`Json`/`FormUrlEncoded`/`RawText`), `query_params`, `header_params`, generic `resource_template`, `param_prefixes`, `allowed_body_fields`, `pinned_body`, full signed `receipt` replies in `tools/call`, and OS-locked (`File::try_lock()`) `ReceiptJournal::resume` (`44a5016`). Verified live end-to-end by Kiln PR #30 (`tests/kiln-bulkhead-e2e.test.ts`). | Shipped (`44a5016`) | `adbarc92/kiln` PR #30, `adbarc92/bulkhead` `44a5016` |
| **2027-01-01** | **Consolidate & Finish Bulkhead Properly:** Consolidate all philosophy, decisions, packs, and open gaps inside the Bulkhead repository and run a dedicated session to finish Bulkhead cleanly so downstream systems stop hitting credential-custody friction. | Active | Owner directive (`2027-01-01`) |

---

## 3. Why We Kept Running Into Friction (Exact Root Causes to Eliminate)

1. **`mcp serve --secret-env` still forces raw secrets into the caller's environment (`crates/bulkhead-cli/src/v2.rs`):**
   - Today `bulkhead mcp serve` reads the upstream API key from `std::env::var(&secret_env)`. That means Kiln (or any MCP host) must still hold the raw secret in its own environment to spawn Bulkhead!
   - Bulkhead ALREADY has a hardened AES-256-GCM write-only SQLite vault (`bulkhead-store` + `bulkhead-crypto`) from v1 — it just isn't wired into `v2.rs`'s `McpCmd::Serve` yet!
2. **Signing-key custody & ergonomics gap (`crates/bulkhead-cli/src/v2.rs` vs `keys.rs`):**
   - `v2.rs::load_signing_key` reads `--daemon-key` / `--owner-key` via plain `fs::read_to_string`, skipping `keys.rs::read_private_key`'s restrictive owner-only ACL enforcement.
   - Missing first-class `bulkhead key generate` and `bulkhead key pubkey` subcommands force callers to write custom crypto scripts just to inspect a public key or mint a daemon keypair.
3. **Pack duplication across downstream repos:**
   - Downstream repos (like Kiln's `config/bulkhead/*.pack.toml`) had to author and maintain Stripe/Cloudflare packs externally, and Cloudflare Worker/Pages deploy + Stripe webhook cutover packs from the Safe Automation Blueprint are not yet shipped as audited first-party packs in Bulkhead.
4. **No GitHub remote & unpromoted Atlas gates:**
   - Bulkhead still lives locally in `E:\MajorProjects\ARCHIVE\bulkhead` with no GitHub remote (`adbarc92/bulkhead` is a Tier-2 owner visibility decision) and Atlas v2 gates still in `shadow` mode instead of `block` mode.
5. **Unwired live Windows service / approval companion:**
   - Offline `WindowsServiceScaffold` scripts exist and are tested, and `NT SERVICE\bulkhead` + step-up approval companion (`FailClosedStepUpApprover` in `v2.rs`) are not yet connected to a live interactive/headless approval channel for mutating/step-up ops.

---

## 4. Concrete Finishing Roadmap (`v2.3` — "Done Correctly")

### Autonomous Engineering Track (Tier 1 — Ready Now)
1. **True Vault-Backed `bulkhead mcp serve` (Kill `--secret-env` Leak):**
   - Wire `McpCmd::Serve` to resolve credentials directly from Bulkhead's write-only vault (`--vault <db> --secret <name> --tenant <t>` / OS Credential Manager / service custody) — keeping `--secret-env` only as an explicit test/CI opt-in or clearly labeled fallback.
   - Enforce owner-bound origin binding between the vault secret record (`allowed_targets`) and `CapabilityPack.origin` so a pack can NEVER redirect a vault secret to an unauthorized host.
   - Wire Bulkhead's signed kill switch (`bulkhead-store`) into `McpServer` so a host kill-switch halt immediately blocks all MCP tool calls!
2. **Key Custody & Operator Ergonomics (`bulkhead key` + `keys.rs` ACLs):**
   - Add `bulkhead key generate --out <path>` (writes 32-byte Ed25519 seed with owner-only NTFS/POSIX ACLs via `keys.rs` and prints public key JSON) and `bulkhead key pubkey --key <path>`.
   - Route `v2.rs::load_signing_key` through `keys.rs` ACL verification (with explicit test-only bypass only if needed on tempdirs, never in production paths).
   - Add `bulkhead doctor` / `bulkhead bootstrap-check` to verify vault, keys, leases, packs, and receipt checkpoints in one command.
3. **Audited First-Party Capability Packs (`packs/`):**
   - Canonical packs already imported into `packs/kiln-stage1/`:
     - `stripe-stage1.pack.toml`
     - `cloudflare-stage1.pack.toml`
     - `worker-metrics-stage1.pack.toml`
   - Add Safe Automation Blueprint packs (`packs/cloudflare-deploy.pack.toml`, `packs/stripe-webhooks.pack.toml`) with frozen Rust schema + wire-contract + negative-policy tests.
   - Verify `packs/` against `CapabilityPack::from_toml` + `validate()` in `cargo test --workspace`.
4. **Atlas v2 `block`-Mode Promotion & Full Clippy/Perf Verification:**
   - Promote `bulkhead-lease.G1`, `bulkhead-packs.G1`, `bulkhead-guard.G1` to `block` mode (matching Kiln's E2 promotion) once verified clean + add a `bulkhead-mcp` Form covering `HttpPackExecutor`, `McpServer`, and `JournalLockGuard`.
   - Re-run `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `--release` `perf_oracle`, `v2_launch_torture`, and Astra (`codex`) cross-family review.

### Tier-2 Owner Cutover Gates (Explicit Owner Approval Required)
1. **Promote & Publish Repo:** Decide whether to move out of `ARCHIVE/` (e.g., `E:\MajorProjects\INFRA\bulkhead` or `E:\MajorProjects\AUTOMATION\bulkhead`) and create GitHub remote `adbarc92/bulkhead` (private vs public Apache-2.0) and push `main`.
2. **Live Vault Init & Service Custody:** Run `bulkhead service install-script` in elevated PowerShell (optional), run `bulkhead init`, pipe live Stripe / Cloudflare / Metrics secrets once via stdin (`bulkhead secret set`), and issue Kiln's 3 Ed25519 leases (`docs-hub/desk/harvest-issue-bulkhead-leases-and-register-kiln-lo-1c5f42721bfe.json`).

---

## 5. Historical `docs-hub` Reference Inventory (Consolidated)
- `bulkhead-ntfs-acls-and-key-flags.json` — **Done** (`90a1a61`).
- `bulkhead-astra-findings-and-clippy-merge.json` — **Done** (resolved in `213bb65` + `44a5016`).
- `bulkhead-cloudflare-stripe-cutover-packs.json` — **Absorbed into v2.3 roadmap §4.3** (Kiln Stage-1 packs live in `packs/kiln-stage1/`; CF deploy & Stripe webhook packs next).
- `bulkhead-create-remote-and-push.json` / `bulkhead-v2-publish-and-service-install.json` — **Absorbed into Tier-2 Gate §4 (D-remote-publish & D-win-service-install)**.
- `harvest-issue-bulkhead-leases-and-register-kiln-lo-1c5f42721bfe.json` — **Open Tier-2 cutover** once v2.3 vault-backed `mcp serve` lands.
