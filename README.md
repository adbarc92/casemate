# Bulkhead

**Agent Custody & Delegated Authority Broker in Rust** (Apache-2.0, zero paywalls, zero system MITM Root CA).

> Your agent can execute high-value work across your tools and APIs without ever receiving your root keys—under a job-scoped **Action Lease**, with zero transcript leakage and independently verifiable **Ed25519-signed receipts**.

---

## Why Bulkhead Exists

AI agents need access to real infrastructure, repos, cloud accounts, and SaaS APIs. Today, people hand them `.env` files and plaintext `env` blocks in `.cursor/mcp.json` and `claude_desktop_config.json`—which routinely leak into session transcripts (`~/.claude/projects/`), permission allowlists (`settings.local.json`), and prompt-injection exfiltrations.

Bulkhead moves credentials out of the agent's context window and replaces ambient authority with **bounded, attenuatable Action Leases**.

---

## Three Honest Security Contracts

| Contract | Root Key Leaves Broker? | Per-Action Policy & Cutoff? | Use Case |
|---|---|---|---|
| **Brokered** *(default)* | **No** | Yes (operation, resource, budget, TTL, step-up) | HTTP APIs, GitHub, Cloudflare, SaaS, MCP (`bulkhead mcp serve`) |
| **Derived-Disclosed** | **No** *(narrow short-lived derivative minted)* | Provider-enforced + immediate future cutoff | AWS `credential_process`, GitHub App tokens |
| **Root-Disclosed** *(opt-in legacy)* | **Yes** *(trusted-tool TCB)* | Launch-time only; multi-encoding redaction is **accident-proof zero-transcript defense-in-depth**, not adversarial confidentiality | Legacy CLIs via pinned `bulkhead run --root-disclosed-opt-in` |

---

## 60-Second Quickstart

### 1. Audit & Migrate an Existing Workspace
```pwsh
# Scan .env, .env.local, .cursor/mcp.json, claude_desktop_config.json (never prints raw values)
bulkhead adopt --dir .

# Back up .cursor/mcp.json and write the secret-free Bulkhead MCP config
bulkhead adopt --dir . --apply
```

### 2. Compile Any OpenAPI 3.x Spec into a Fail-Closed Capability Pack
```pwsh
# Reads auto-projected; mutations step-up; credential-minting/download endpoints denied by default
bulkhead pack compile --id billing --openapi ./openapi.json --out ./billing.pack.toml

# Or inspect a reviewed built-in pack (github, cloudflare, saas)
bulkhead pack builtin --name github
```

### 3. Issue, Offline-Attenuate, and Serve Under an Action Lease
```pwsh
# Render broker-owned canonical approval digest (zero untrusted agent prose)
bulkhead lease digest --spec ./lease-spec.json

# Owner signs root lease
bulkhead lease issue --spec ./lease-spec.json --owner-key ./owner.key --holder-pubkey-b64 <AGENT_A_PUB> --out ./root.lease.json

# Agent A offline-attenuates a strictly narrower lease for Subagent B
bulkhead lease attenuate --lease ./root.lease.json --holder-key ./agent_a.key --next-holder-pubkey-b64 <AGENT_B_PUB> --actor-id subagent-reviewer --op github.pr.read --resource org/repo --max-calls-cap 5 --out ./child.lease.json

# Attach Cursor / Antigravity / Claude Code via MCP JSON-RPC 2.0 stdio
bulkhead mcp serve --pack github --lease ./child.lease.json --owner-pubkey-b64 <OWNER_PUB> --daemon-key ./daemon.key --secret-env GITHUB_TOKEN --receipts-file ./receipts.jsonl --checkpoint-file ./checkpoint.json

# Independently verify the Ed25519 receipt chain and truncation checkpoint
bulkhead receipt verify --receipts ./receipts.jsonl --daemon-pubkey-b64 <DAEMON_PUB> --checkpoint ./checkpoint.json
```

### 4. Windows Service Isolation
```pwsh
bulkhead service status
bulkhead service install-script > install-bulkhead-service.ps1
```

---

## Architecture (10-Crate Rust Workspace)
- `bulkhead-core` — `Zeroizing` secret wrappers (no `Serialize`), RFC 8785 canonical JSON, duplicate-key-rejecting parser, strict host/path types.
- `bulkhead-crypto` — `#![forbid(unsafe_code)]`, owner-bound AES-256-GCM AEAD (689k ops/s), HKDF subkeys, Ed25519 approval seals & kill switch.
- `bulkhead-store` — SQLite WAL vault, destination-hijack pinning, atomic single-use `jti` replay protection, SHA-256 hash-chained audit ledger.
- `bulkhead-guard` — Single-pass DFA Aho-Corasick streaming multi-encoding redactor (**378 MB/s** across raw, hex, base64/url, UTF-16LE base64, URL/double-URL, JSON/HTML, fragments), DNS-pinned fail-closed SSRF egress guard.
- `bulkhead-lease` — Structurally attenuatable Ed25519 Action Leases, thread-safe `ConcurrentLeaseEvaluator`, Ed25519-signed Receipt Chain + independent `ReceiptCheckpoint`, cross-platform custody traits.
- `bulkhead-packs` — Strict declarative packs, positive JSON response projection, capability-URL rejection, deterministic OpenAPI 3.x compiler, built-in packs.
- `bulkhead-mcp` — Bounded MCP JSON-RPC 2.0 `stdio` server (1 MiB framing cap), live `HttpPackExecutor` (strict path-template sanitization, `redirect::Policy::none()`, compressed-response refusal), AWS `credential_process`, pinned `RootDisclosed` runner, `adopt` scanner & migrator.
- `bulkhead-adapters`, `bulkhead-server`, `bulkhead-cli` — Direct HTTPS sync adapters (Cloudflare, Fly), Axum broker, single cross-platform binary.

See [docs/ARCHITECTURE-V2.md](docs/ARCHITECTURE-V2.md) and [docs/ADR-0001-v2-action-leases.md](docs/ADR-0001-v2-action-leases.md) for the full protocol specification and threat model.

---

## Verified `--release` Performance & Stress Benchmarks
- **Test suite:** `204 passed; 0 failed` across all 10 crates (`0` warnings), including 100-thread race stress (`max_calls: 7` → exactly 7 allowed / 93 denied) and live loopback HTTP E2E tests of `bulkhead mcp serve`.
- **Ed25519 Action Lease verify:** **`10,455 ops/sec`** (`95 µs/op`)
- **Positive JSON response projection + capability-URL screening + multi-encoding redaction:** **`156,585 ops/sec`** (`6.4 µs/op`)
- **Ed25519 Receipt sign + full hash-chain & checkpoint verify:** **`6,306 ops/sec`**
- **Vault v2 AES-256-GCM AEAD round-trip:** **`689,284 ops/sec`**
- **Streaming multi-encoding redactor (50 secrets, 10 MiB / 4 KiB chunks):** **`378.04 MB/s`**
