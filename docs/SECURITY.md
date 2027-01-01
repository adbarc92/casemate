# Security & Threat Model — bulkhead

Owner: Alex · Updated: 2026-12-24

## Trust boundaries
1. **Owner -> Broker (Root Authority):** Owner signs root Ed25519 Action Leases and audits Capability Packs.
2. **Broker -> Agent (Untrusted Caller):** Agents hold attenuated Ed25519 leases and call MCP `stdio` tools or HTTP proxy routes; agents must never observe raw upstream credentials, capability URLs, or unscrubbed responses.
3. **Broker -> Upstream HTTPS APIs:** Broker resolves DNS once, blocks private/loopback/link-local/metadata IPs, disables redirects, rejects compressed responses (`Accept-Encoding: identity`), and projects responses positively.
4. **Custody Boundary (`NT SERVICE\bulkhead` vs `SameUidFallback`):** Vault keys and receipt signing keys stay under isolated service custody on Windows (`NT SERVICE\bulkhead`) or explicitly labeled `SameUidFallback` in dev mode.

## Assets
- Upstream API secrets in `bulkhead-store` (AES-256-GCM AEAD + HKDF) and broker memory (`Zeroizing`).
- Owner & daemon Ed25519 signing keys (`bulkhead-lease` action leases and tamper-evident receipt chains).
- Capability Pack schemas (`bulkhead-packs`) and durable receipt checkpoints (`PersistentReceiptStore`).

## In-scope threats
- **Lease privilege escalation or splicing** -> Monotonic offline attenuation + anti-splice block digests + `ConcurrentLeaseEvaluator` atomic call budgets -> `bulkhead-lease` unit + 100-thread race tests & Atlas gate `lease.G1`.
- **Credential exfiltration via raw/encoded echoes or capability URLs** -> Positive scalar JSON projection + `is_sensitive` capability-URL blocker + multi-encoding DFA `Redactor`/`StreamRedactor` -> `bulkhead-guard` + `bulkhead-packs` tests & Atlas gates `packs.G1`, `guard.G1`.
- **SSRF / DNS rebinding / redirect / path-traversal bypass** -> DNS-pinned egress client (`is_ip_blocked`), `redirect::Policy::none()`, strict path-template param sanitizer blocking `/\..?#@` -> `bulkhead-guard::egress` + `bulkhead-mcp` tests.
- **Receipt log truncation or tampering** -> Chained Ed25519 receipts + independent `ReceiptCheckpoint` + atomic `sync_all()` writes -> `bulkhead-lease` + `bulkhead-mcp` receipt tests.
- **DoS via oversized JSON-RPC / OpenAPI / upstream payloads** -> Hard caps (`1 MiB` JSON-RPC, `4 MiB` OpenAPI & HTTP response, bounded `StreamRedactor` carry) -> `bulkhead-packs` + `bulkhead-mcp` DoS tests.
- **CLI secret leakage via argv / core dumps** -> `disable_core_dumps()`, removed secret CLI flags, stdin/env-only secrets, `#![forbid(unsafe_code)]` -> `bulkhead-cli` tests.

## Non-goals
- System-wide MITM Root CA interception (rejected by design; explicit Capability Packs + MCP/HTTP proxy only).
- Defending against a compromised OS kernel or a local Administrator modifying `NT SERVICE\bulkhead` binaries/ACLs.
- Protecting `RootDisclosed` legacy subprocesses (`bulkhead run --root-disclosed-opt-in`) from exfiltrating env vars once explicitly opted in.

## Accepted risks
- **Same-UID local dev mode (`SameUidFallback`):** Same-UID processes can inspect broker memory until installed under `NT SERVICE\bulkhead` (Owner: Alex, explicitly surfaced by `bulkhead service status`).
- **Offline `LocalCompiled` packs:** OpenAPI-compiled packs default to fail-closed projections/step-up, but human review is required before promoting to `AuditedRegistry` (Owner: Alex).

## Security seams & Atlas Forms
- `docs/atlas/forms/bulkhead-lease.md` — Ed25519 monotonic attenuation, anti-splice digests, race-free call budgets, receipt chain (`block`).
- `docs/atlas/forms/bulkhead-packs.md` — Fail-closed OpenAPI compilation, positive scalar JSON projection, capability-URL blocking, audited `packs/` registry (`block`).
- `docs/atlas/forms/bulkhead-guard.md` — Multi-encoding streaming redaction & DNS-pinned SSRF egress guard (`block`).
- `docs/atlas/forms/bulkhead-mcp.md` — MCP JSON-RPC stdio server, per-call `KillSwitchGate`, owner-pinned `HttpPackExecutor`, and `PersistentReceiptStore` integrity (`block`).
