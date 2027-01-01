# Casemate

**Local-First Agent Credential Custody & Delegated Authority Broker in Rust** (Apache-2.0, zero paywalls, zero system MITM Root CA, `#![forbid(unsafe_code)]`).

> Seal root API keys and OAuth2 refresh tokens **once** in a write-only encrypted SQLite vault. Delegate narrow, **offline-attenuatable Ed25519 Action Leases** with durable rolling-window quotas, cumulative spend ceilings, nested request predicates, default-deny scalar response projection, interactive single-use step-up approvals, and independently verifiable **Ed25519 receipt chains**.

---

## Why Casemate Exists

AI coding and operations agents routinely receive plaintext `.env` files or raw `env` blocks in `.cursor/mcp.json` and `claude_desktop_config.json`. Static credentials leak into session transcripts, prompt injections, and overscoped tokens that can delete production.

Most alternatives force a bad trade-off:
- **Transparent MITM proxies** require installing a custom Root CA in containers/sandboxes and break certificate pinning.
- **Hosted OAuth/tool gateways** move your credentials onto a third-party cloud and cannot verify authority offline.
- **Simple `.env` injectors** still hand plaintext secrets to child processes with no per-call policy, spend cap, or cryptographic receipt.

Casemate keeps every root credential inside a local write-only broker (zero MITM CA, zero cloud control plane required) and exposes strictly typed **Capability Packs** over MCP JSON-RPC 2.0 `stdio` or direct HTTPS sync.

---

## Three Honest Security Contracts

| Contract | Root Key Leaves Broker? | Per-Action Policy, Quotas & Receipts? | Use Case |
|---|---|---|---|
| **Brokered** *(default)* | **No** | Yes (operation, resource, body predicates, rolling quotas, spend caps, kill switch, step-up) | HTTP APIs, Stripe, Cloudflare, GitHub, Resend, OAuth2 APIs via `casemate mcp serve` |
| **Derived-Disclosed** | **No** *(short-lived derivative minted)* | Provider-enforced + immediate cutoff | AWS `credential_process`, GitHub App installation tokens |
| **Root-Disclosed** *(opt-in legacy)* | **Yes** *(trusted-tool TCB)* | Launch-time only; multi-encoding redaction is **accident-proof zero-transcript defense-in-depth**, not adversarial confidentiality | Legacy CLIs via pinned `casemate run --root-disclosed-opt-in` |

---

## Architectural Comparison

| Capability | Casemate (v2.5) | Local MITM Proxy | Hosted OAuth Gateway | Plain `.env` Injector |
|---|---|---|---|---|
| Zero system MITM Root CA | **Yes** | No | Yes | Yes |
| 100% local-first / offline verifiable | **Yes (Apache-2.0)** | Partial | No | Yes |
| Offline-attenuatable Ed25519 Action Leases | **Yes** | No | No | No |
| Durable SQLite rolling quotas & cumulative spend caps | **Yes (`O(1)` totals)** | Rarely | Hosted only | No |
| Nested request predicates + default-deny scalar response projection | **Yes** | No | Partial | No |
| Vault-backed OAuth2 refresh + RFC 8707 + rotated token persistence | **Yes** | No | Yes | No |
| Interactive single-use Ed25519 step-up approval + `tools/preflight` | **Yes** | No | Hosted | No |
| Independently verifiable Ed25519 receipt chain + checkpoint | **Yes** | No | Hosted logs | No |

---

## Quickstart (Zero Raw Secrets in Agent Config)

### 1. Initialize the Vault, Store a Secret Once, and Generate a Daemon Key
```pwsh
# Initialize AES-256-GCM vault keys + owner Ed25519 approver/killswitch keys (owner-only ACLs)
casemate init --out-dir ./keys

# Pipe an upstream credential once via stdin, pinned to its exact HTTPS host
$env:MY_KEY | casemate secret set GITHUB_TOKEN --tenant acme --vault prod --targets http:api.github.com --stdin

# Generate a dedicated daemon receipt-signing keypair (private ACL enforced)
casemate key generate --out ./keys/daemon.ed25519 --pub-out ./keys/daemon.pub
```

### 2. Audit & Migrate an Existing Workspace
```pwsh
# Scan .env, .env.local, .cursor/mcp.json, claude_desktop_config.json (never prints raw values)
casemate adopt --dir .

# Back up .cursor/mcp.json and write the secret-free Casemate MCP config
casemate adopt --dir . --apply
```

### 3. Issue & Offline-Attenuate an Action Lease (With Quotas & Spend Caps)
```pwsh
# Render broker-owned canonical approval digest (zero untrusted agent prose)
casemate lease digest --spec ./lease-spec.json

# Owner signs root Action Lease
casemate lease issue --spec ./lease-spec.json --owner-key ./keys/approver.ed25519 --holder-pubkey-b64 <AGENT_A_PUB> --out ./root.lease.json

# Agent A offline-attenuates a strictly narrower lease for Subagent B (narrower ops, resources, window & spend cap)
casemate lease attenuate --lease ./root.lease.json --holder-key ./agent_a.key --next-holder-pubkey-b64 <AGENT_B_PUB> `
  --actor-id subagent-reviewer --op github.pr.read --resource acme/app `
  --max-calls-cap 10 --max-calls-per-window-limit 3 --max-calls-per-window-secs 60 --out ./child.lease.json
```

### 4. Serve Vault-Backed MCP Over `stdio` (With Optional OAuth2 Refresh & Live Step-Up)
```pwsh
# Zero raw credentials in agent env; vault enforces origin pinning, kill switch, and durable quotas
casemate mcp serve --db ./casemate.db --keys-dir ./keys `
  --pack github --lease ./child.lease.json --owner-pubkey-file ./keys/approver.pub `
  --daemon-key ./keys/daemon.ed25519 --secret GITHUB_TOKEN --tenant acme --vault prod `
  --approval-dir ./approvals --approval-timeout-secs 60 `
  --receipts-file ./receipts.jsonl --checkpoint-file ./checkpoint.json

# For OAuth2-backed APIs, store the OAuth2TokenRecord JSON in the vault (pinned to both API + token_url hosts)
# and pass --oauth2-refresh for automatic refresh, RFC 8707 audience binding, and rotated refresh-token persistence.

# Approve a live step-up digest (returned by MCP tools/preflight or JSON-RPC -32001)
casemate lease approve-stepup --digest <64_HEX_SHA256> --owner-key ./keys/approver.ed25519 --approval-dir ./approvals

# Verify vault health, ACLs, audit chain, kill switch, packs, leases, and receipt checkpoints in one command
casemate doctor --db ./casemate.db --keys-dir ./keys --pack github --secret GITHUB_TOKEN --tenant acme --vault prod `
  --lease ./child.lease.json --receipts ./receipts.jsonl --checkpoint ./checkpoint.json --daemon-pubkey-b64 <DAEMON_PUB>
```

### 5. Cross-Platform OS Service Isolation Scaffolds
```pwsh
casemate service status
casemate service install-script > install-casemate-service.ps1    # Windows (NT SERVICE\casemate)
casemate service systemd-script > install-casemate-systemd.sh     # Linux (hardened systemd unit)
casemate service launchd-script > install-casemate-launchd.sh     # macOS (LaunchDaemon plist)
```

---

## First-Party Capability Packs (`packs/`)
Every pack in [`packs/`](packs/) is schema-validated in `cargo test` (`deny_unknown_fields`, positive scalar projections, capability-URL blocking, destructive ops denied by default):
- `packs/cloudflare-deploy.pack.toml` — Workers settings, deployments, multipart ES-module script upload (`step_up`), secret put (`pinned_body`), Pages deployments, KV write.
- `packs/cloudflare-kv-router.pack.toml` — Prefix-pinned multi-tenant KV writes (`param_prefixes`).
- `packs/stripe-checkout.pack.toml` — Products, prices, payment links (`FormUrlEncoded`, `Idempotency-Key`), pinned deactivation, read-only session/refund/dispute telemetry; payouts/transfers/refund creation denied.
- `packs/stripe-webhooks.pack.toml` — Webhook endpoint management with signing-secret stripping.
- `packs/resend-outbound.pack.toml` — Domain-pinned outbound email (`EmailDomain` on `from`/`reply_to`, scalar `to`, no `cc`/`bcc`, batch & key-minting denied).
- `packs/github-org-publish.pack.toml` — Org/repo scoped publishing; repo delete, membership, and Actions secret writes denied.
- `packs/ads-campaign-capped.pack.toml` — Cumulative spend-capped campaign creation (`spend_field`, `IntRange`, required `end_time`, pinned `USD`).
- `packs/edge-metrics.pack.toml` — Read-only edge visitor telemetry.

Compile any OpenAPI 3.x document into a fail-closed pack with `casemate pack compile --id <id> --openapi ./spec.json --out ./pack.toml`.

---

## Architecture (10-Crate Rust Workspace)
- `casemate-core` — `Zeroizing` secret wrappers (no `Serialize`), RFC 8785 canonical JSON, duplicate-key-rejecting parser, strict host/path types.
- `casemate-crypto` — `#![forbid(unsafe_code)]`, owner-bound AES-256-GCM AEAD, HKDF subkeys, Ed25519 approval seals & anti-rollback kill switch.
- `casemate-store` — SQLite WAL vault, destination-hijack pinning, atomic single-use `jti` replay protection, `O(1)` durable quota & cumulative spend ledger, SHA-256 hash-chained audit log.
- `casemate-guard` — Single-pass DFA Aho-Corasick streaming multi-encoding redactor, DNS-pinned fail-closed SSRF egress guard.
- `casemate-lease` — Offline-attenuatable Ed25519 Action Leases, single-use Ed25519 `SignedStepUpApproval`, thread-safe `ConcurrentLeaseEvaluator`, Ed25519 Receipt Chain + `ReceiptCheckpoint`.
- `casemate-packs` — Strict declarative packs (`Json`, `FormUrlEncoded`, `RawText`, `Multipart`), nested `body_predicates`, positive scalar JSON projection, capability-URL blocking, OpenAPI 3.x compiler.
- `casemate-mcp` — Bounded MCP JSON-RPC 2.0 `stdio` server (1 MiB cap, `tools/list`, `tools/preflight`, `tools/call`), `HttpPackExecutor`, vault-backed `OAuth2CredentialManager`, AWS `credential_process`, pinned `RootDisclosed` runner, `adopt` scanner.
- `casemate-adapters`, `casemate-server`, `casemate-cli` — Direct HTTPS sync adapters (Cloudflare, Fly), Axum HTTP broker, single cross-platform CLI binary.

See [docs/ARCHITECTURE-V2.md](docs/ARCHITECTURE-V2.md), [docs/ADR-0001-v2-action-leases.md](docs/ADR-0001-v2-action-leases.md), and [docs/SECURITY.md](docs/SECURITY.md).

---

## Verified `--release` Security & Performance Benchmarks
- **Test suite & static gates:** 100% pass across all 10 crates, `cargo clippy --workspace --all-targets -- -D warnings` (`0` warnings), Atlas v2 `E2`/`block` invariant gates (`4/4` sabotage self-tests pass).
- **Streaming multi-encoding redactor (16 MiB stream):** **`~9.6 GB/s`** (`1.66 ms`)
- **Ed25519 Action Lease verify:** **`10,000+ ops/sec`** (`<100 µs/op`)
- **Positive JSON response projection + capability-URL screening + redaction:** **`150,000+ ops/sec`** (`~6.4 µs/op`)
- **Vault v2 AES-256-GCM AEAD round-trip:** **`680,000+ ops/sec`**
