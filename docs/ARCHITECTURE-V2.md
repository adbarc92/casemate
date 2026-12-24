# Bulkhead v2 — Open Action Lease & Custody Protocol Specification

## 1. Thesis & Product Promise
Bulkhead v2 is an **open, agent-agnostic custody and delegated-authority substrate** for autonomous agents:
> **"Your agent can execute high-value work across your tools and APIs without ever receiving your root keys—under a job-scoped Action Lease, with zero transcript leakage and independently verifiable signed receipts."**

## 2. Three Honest Security Contracts
| Contract | Custody | Per-Action Enforcement | Revocation / Cutoff | Positioning |
|---|---|---|---|---|
| **Brokered** | Root stays in broker; caller receives only bounded, projected results. | Yes (operation, resource, budget, TTL, step-up). | Immediate for all future calls. | Default for APIs, GitHub, SaaS, MCP. |
| **Derived-Disclosed** | Root stays in broker; broker mints a short-lived, resource-scoped derivative (AWS STS via `credential_process`, GitHub App installation token via `git` HTTPS helper). | Provider-enforced via session policy/permissions. | Immediate for future issuance; residual TTL surfaced explicitly. | First-class compatibility for CLIs/SDKs. |
| **Root-Disclosed** | Plaintext resolved at spawn time into minimal allowlisted `envp` for a pinned executable/args/cwd (`sh -c`/`node -e`/`python -c` hard-refused), with 378 MB/s multi-encoding stdout/stderr redaction. | Launch-time only. | Launch-time only. Redaction is **accident-proof zero-transcript defense-in-depth**, not adversarial confidentiality. | Opt-in legacy compatibility (`bulkhead run`, `bulkhead mcp-wrap`, `bulkhead adopt`). |

## 3. Core Primitives

### 3.1 Structurally Attenuatable Action Leases (`bulkhead-lease`)
- **Root Lease (`LeaseGrant`):** Signed by the owner's Ed25519 key over canonical JSON (RFC 8785 via `bulkhead-core::canonical`). Contains:
  - `lease_id`, `principal`, `issued_at`, `expires_at`, `policy_version`, `delegable: bool`, `max_delegation_depth: u8`
  - `contract: CustodyContract` (`Brokered | DerivedDisclosed | RootDisclosed`)
  - `rules: Vec<OperationRule>` (`operation`, `resources: Vec<String>`, `max_calls: u32`, `step_up: bool`, `risk_class: RiskClass`)
- **Offline Attenuation (`AttenuationBlock`):** Any holder of a delegable lease (Agent A) can mint a narrower child lease for Subagent B by appending an Ed25519-signed `AttenuationBlock` that monotonically narrows:
  - `allowed_operations` (must be a subset of parent)
  - `allowed_resources` (must be a subset of parent)
  - `max_calls` (must be `<=` parent)
  - `expires_at` (must be `<=` parent)
  - `delegable` (once `false`, cannot be re-enabled)
- **Verification (`verify_lease_chain`):** Verifies every signature from root to leaf, enforces monotonic narrowing at every hop, checks `now < effective_expires_at`, and checks `depth <= max_delegation_depth`.
- **Approval Digest (`render_approval_digest`):** Renders a deterministic canonical approval summary exclusively from broker-owned structured fields (zero untrusted agent prose) plus its SHA-256 digest.

### 3.2 Signed, Tamper-Evident Receipt Chain (`bulkhead-lease`)
- Every authorized/denied action emits an Ed25519-signed `ActionReceipt`:
  - `seq`, `prev_hash`, `receipt_id`, `lease_id`, `delegation_depth`, `operation`, `resource`, `contract`, `decision`, `outcome`, `policy_version`, `request_digest`, `response_digest`, `flow_labels`, `timestamp`, `signature`.
- **Truncation Detection:** Independent `ReceiptCheckpoint` (`seq`, `head_hash`, `timestamp`, `signature`) allows external verifiers to detect silent tail truncation.
- Transcripts cite `receipt_id` instead of raw credentials or sensitive payloads.

### 3.3 Declarative Capability Packs & OpenAPI Compiler (`bulkhead-packs`)
- **Owner-bound origin pinning:** Secrets are bound to their allowed origin at vault creation; packs describe API shape and can never redirect a secret to a different origin.
- **Two trust tiers:** `AuditedRegistry` (reviewed first-party/community packs) and `LocalCompiled` (generated in 60 seconds via `bulkhead pack compile` from OpenAPI 3.x JSON/YAML).
- **Positive response projection (`project_response_json`):** Whitelists explicit JSON field paths (e.g. `number`, `title`, `user.login`, `head.sha`), strips unknown fields, rejects/scrubs capability-bearing URLs (`download_url`, `access_token`, `client_secret`, signed query strings), and applies `bulkhead-guard` multi-encoding scrubbing.
- **Fail-closed OpenAPI compiler:** Classifies endpoints by HTTP method + path/schema heuristics: credential-minting paths (`token`, `secret`, `oauth`, `session`, `key`, `download`) are denied (`MintsCredential`) by default; mutations are `step-up`; reads get auto-generated positive projections from response schemas.

### 3.4 Zero-Ambient-Authority Attachment & Upgrade Funnel (`bulkhead-mcp` + `bulkhead-cli`)
- **No listening loopback TCP proxy in v2.0** (eliminates browser CSRF / DNS rebinding).
- **CLI attachment:** `bulkhead launch` / `bulkhead aws credential-process` (stdio, zero listening port).
- **Existing-IDE attachment:** `bulkhead mcp serve` (JSON-RPC 2.0 over `stdio`) for Cursor, Antigravity, Claude Code, and Windsurf—zero plaintext keys in `.cursor/mcp.json`.
- **60-second upgrade funnel:** `bulkhead adopt` scans `.env` / `.cursor/mcp.json` / `claude_desktop_config.json`, classifies secrets into Brokered-ready / Derived-ready / Legacy-Disclosed, reports a live posture score, and generates secret-free replacement configs.
- **Cross-platform custody traits:** Windows-first (`NT SERVICE\bulkhead` + User-Session Approval Companion via Windows Hello / WebAuthn), with explicit honest `SameUid` labeling on macOS/Linux until native LaunchDaemon/Touch ID and `systemd`/`pidfd` ship.
