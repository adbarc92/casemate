# ADR 0001: Bulkhead v2 — Action Leases, Three Custody Contracts, Pack Compiler & Dual Attachment

- **Status:** Ratified (2026-12-24)
- **Context:** Bulkhead v0.1 shipped a hardened write-only secret broker for Cloudflare/Fly syncs (7 crates, 161 tests green). Wide ecosystem research and 3 rounds of cross-family adversarial critique (GPT-6.3-Astra ↔ Claude Opus 5.5) established that defending only secret strings is insufficient: agents need generalizable access to high-value APIs and CLIs without leaking secrets into transcripts (`~/.claude/projects/`, `settings.local.json`) or turning the broker into an unconstrained confused deputy.

## Decisions
1. **Product Promise (Insane-Ambition + Honest Physics):** Position Bulkhead v2 as an open **Action Lease + Signed Receipt** custody and delegated-authority protocol (with optional OS-enforced Sealed Egress Mode in v2.1+). Explicitly separate credential custody from general outbound DLP.
2. **Three Honest Contracts + 60-Second Upgrade Funnel:** Adopt `Brokered` (default), `Derived-Disclosed` (AWS `credential_process`, GitHub App tokens), and `Root-Disclosed` (opt-in legacy compatibility with pinned exe/args/cwd, interpreter `-c`/`-e` refusal, and honest "accident-proof zero-transcript" labeling). Ship `bulkhead adopt` to migrate `.env` / `mcp.json` in <60s and ratchet posture toward Brokered.
3. **Deterministic Pack Compiler + Positive Response Projection:** Generate fail-closed capability packs from OpenAPI (`LocalCompiled`) alongside reviewed `AuditedRegistry` packs. Enforce positive JSON response projection, default-deny credential-minting endpoints, and capability-URL rejection.
4. **Windows-First Privileged Principal + Cross-Platform & A2A Protocol Spine:** Design cross-platform custody/approval traits and structurally attenuatable Ed25519 leases in the wire format from Day 1, prove Slice #1 on Windows (`NT SERVICE\bulkhead` + User-Session Approval Companion, dual `bulkhead launch` + `bulkhead mcp serve` attachment, zero loopback TCP), and fast-follow with macOS Secure Enclave/Touch ID and A2A subagent attenuation.

## Consequences
- All 161 v0.1 tests remain green; v2 capabilities land in 3 new modular crates (`bulkhead-lease`, `bulkhead-packs`, `bulkhead-mcp`) wired into `bulkhead-cli`.
- Every adversarial attack identified in Rounds 1–3 (attenuation escalation, receipt tampering/truncation, capability-URL leakage, `sh -c` escape, cross-repo escalation, budget exhaustion) is encoded as a frozen Red test.
