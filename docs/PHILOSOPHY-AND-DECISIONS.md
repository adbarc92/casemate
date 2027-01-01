# Bulkhead — Design Philosophy & Architectural Principles

> **Mission:** Local-first, Apache-2.0 agent credential custody and delegated authority broker. Root credentials are sealed once by the owner and never enter agent prompts, MCP configs, environment variables, logs, or session transcripts.

---

## Core Design Axioms

1. **Zero recurring manual credential wiring:** Autonomous agents should never require copying plaintext keys into `.env`, `mcp.json`, or host process environments. Seal credentials once into the write-only encrypted vault, then delegate narrow, time-bounded, budget-capped **Action Leases**.
2. **Honest physics over security theater:** Enforce real capability boundaries through the **Three Honest Custody Contracts**:
   - **Brokered *(default)*:** Root secret never leaves the broker; every call is checked against a declarative **Capability Pack**, Ed25519 **Action Lease**, durable SQLite quota/spend ledger, live kill switch, and positive scalar response projection.
   - **Derived-Disclosed:** Broker mints narrow, short-lived derivatives (e.g. AWS `credential_process`, GitHub App installation tokens).
   - **Root-Disclosed *(opt-in legacy)*:** Explicitly labeled accident-proof transcript defense-in-depth for legacy CLIs, never claiming adversarial confidentiality once a root key is disclosed to a child process.
3. **Zero system MITM Root CA:** Never weaken host TLS trust stores or break certificate pinning with a transparent interception proxy. Route agent actions through explicit MCP `stdio` tools and owner-pinned HTTPS origins.
4. **Independently verifiable authority and audit:**
   - **Offline-attenuatable Ed25519 Action Leases:** An orchestrator can monotonically narrow an owner's lease for a subagent offline without talking to a central control plane.
   - **Cryptographic ActionReceipts & Checkpoints:** Every tool call produces an Ed25519-signed, hash-chained receipt verifiable offline with `bulkhead receipt verify`.
   - **Single-use signed step-up approvals:** High-risk mutations require an Ed25519 owner approval bound to the canonical `ApprovalDigest` SHA-256 and protected by durable SQLite `jti` replay tracking.
5. **Fail closed at every boundary:** Unknown pack fields, unpinned API or OAuth2 token origins, resource-template mismatches, forbidden headers, unallowlisted body fields, capability URLs, truncated/tampered receipts, concurrent journal writers, stale kill-switch heartbeats, and exhausted quotas all deny cleanly.

---

## Architectural Decision Index

- [`docs/ADR-0001-v2-action-leases.md`](ADR-0001-v2-action-leases.md) — Action Leases, Three Honest Custody Contracts, Capability Packs, and Receipt Chains.
- [`docs/ARCHITECTURE-V2.md`](ARCHITECTURE-V2.md) — Protocol wire schemas, crate boundaries, and execution flow.
- [`docs/SECURITY.md`](SECURITY.md) — Trust boundaries, in-scope threats, non-goals, and accepted risks.
- [`docs/atlas/decisions/`](atlas/decisions/) — Executable Atlas v2 invariant Form decisions (`lease.G1`, `packs.G1`, `guard.G1`, `mcp.G1`).
