# Security & Threat Model — casemate

Maintainers: Casemate Maintainers · Updated: 2027-01-01

## Trust boundaries
1. **Owner -> Broker (Root Authority):** Owner signs root Ed25519 Action Leases, Ed25519 single-use step-up approvals, and audits Capability Packs.
2. **Broker -> Agent (Untrusted Caller):** Agents hold attenuated Ed25519 leases and call MCP `stdio` tools or HTTP proxy routes; agents must never observe raw upstream credentials, OAuth2 refresh/access tokens, capability URLs, or unscrubbed responses.
3. **Broker -> Upstream HTTPS APIs:** Broker resolves DNS once, blocks private/loopback/link-local/metadata IPs, disables redirects, rejects compressed responses (`Accept-Encoding: identity`), pins OAuth2 `token_url` hosts in vault `allowed_targets`, and projects responses positively.
4. **Custody Boundary (Service Account vs `SameUidFallback`):** Vault keys and receipt signing keys stay under isolated service custody (`NT SERVICE\casemate` on Windows, dedicated `casemate` user on Linux `systemd`, `_casemate` LaunchDaemon on macOS) or explicitly labeled `SameUidFallback` in dev mode.

## Assets
- Upstream API secrets and OAuth2 refresh credentials in `casemate-store` (AES-256-GCM AEAD + HKDF) and broker memory (`Zeroizing`).
- Owner & daemon Ed25519 signing keys (`casemate-lease` action leases, single-use step-up approvals, and tamper-evident receipt chains).
- Capability Pack schemas (`casemate-packs`), durable rolling-window & cumulative-spend ledgers (`casemate-store`), and durable receipt checkpoints (`PersistentReceiptStore`).

## In-scope threats
- **Lease privilege escalation or splicing** -> Monotonic offline attenuation + anti-splice block digests + `ConcurrentLeaseEvaluator` atomic call budgets + durable SQLite `lease_usage_totals`/`lease_usage_events` -> `casemate-lease` + `casemate-store` tests & Atlas gate `lease.G1`.
- **Credential exfiltration via raw/encoded echoes or capability URLs** -> Positive scalar JSON projection + `is_sensitive` capability-URL blocker + multi-encoding DFA `Redactor`/`StreamRedactor` (including dynamic OAuth2 access-token redaction) -> `casemate-guard` + `casemate-packs` + `casemate-mcp` tests & Atlas gates `packs.G1`, `guard.G1`.
- **SSRF / DNS rebinding / redirect / path-traversal / token-endpoint hijack** -> DNS-pinned egress client (`is_ip_blocked`), `redirect::Policy::none()`, strict path-template param sanitizer blocking `/\..?#@`, vault `allowed_targets` pinning for both API origin and OAuth2 `token_url` -> `casemate-guard::egress` + `casemate-mcp` tests.
- **Step-up approval forgery or replay** -> Domain-separated Ed25519 `SignedStepUpApproval` bound to canonical `ApprovalDigest.sha256_hex` + bounded TTL + atomic SQLite `consumed_jti` replay protection -> `casemate-lease` + `casemate-cli` E2E tests.
- **Receipt log truncation or tampering** -> Chained Ed25519 receipts + independent `ReceiptCheckpoint` + atomic `sync_all()` writes + OS-locked `ReceiptJournal::resume` -> `casemate-lease` + `casemate-mcp` receipt tests.
- **DoS via oversized JSON-RPC / OpenAPI / multipart / upstream payloads** -> Hard caps (`1 MiB` JSON-RPC & multipart, `4 MiB` OpenAPI & HTTP response, `64 KiB` OAuth2 token response, bounded `StreamRedactor` carry) -> `casemate-packs` + `casemate-mcp` DoS tests.
- **CLI secret leakage via argv / core dumps** -> `disable_core_dumps()`, removed secret CLI flags, stdin/env-only secrets, private-ACL key verification, `#![forbid(unsafe_code)]` -> `casemate-cli` tests.

## Non-goals
- System-wide MITM Root CA interception (rejected by design; explicit Capability Packs + MCP/HTTP proxy only).
- Defending against a compromised OS kernel or a local Administrator/root modifying the service binaries or ACLs.
- Protecting `RootDisclosed` legacy subprocesses (`casemate run --root-disclosed-opt-in`) from exfiltrating env vars once explicitly opted in.

## Accepted risks
- **Same-UID local dev mode (`SameUidFallback`):** Same-UID processes can inspect broker memory until installed under a dedicated OS service principal (explicitly surfaced by `casemate service status` and `casemate doctor`).
- **Offline `LocalCompiled` packs:** OpenAPI-compiled packs default to fail-closed projections/step-up, and human review is required before promoting to `AuditedRegistry`.

## Security seams & Atlas Forms
- `docs/atlas/forms/casemate-lease.md` — Ed25519 monotonic attenuation, anti-splice digests, race-free call budgets, receipt chain (`block`).
- `docs/atlas/forms/casemate-packs.md` — Fail-closed OpenAPI compilation, positive scalar JSON projection, capability-URL blocking, audited `packs/` registry (`block`).
- `docs/atlas/forms/casemate-guard.md` — Multi-encoding streaming redaction & DNS-pinned SSRF egress guard (`block`).
- `docs/atlas/forms/casemate-mcp.md` — MCP JSON-RPC stdio server, per-call `KillSwitchGate`, owner-pinned `HttpPackExecutor`, and `PersistentReceiptStore` integrity (`block`).
