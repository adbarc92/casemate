# Bulkhead — Platform-Agnostic Agent Secrets & Capability Broker

## 1. Mission & Competitive Edge
Bulkhead is a fail-closed, write-only, platform-agnostic **Secrets & Capability Broker** built in Rust for autonomous AI agents and multi-app production fleets.

Unlike traditional secret vaults (which hand plaintext to processes) and MITM proxies (which require trusting custom Root CAs, suffer from path/DNS parser differentials, skip response redaction, and cannot push secrets to deployment targets), Bulkhead enforces a watertight partition between untrusted agents and production credentials across **both** workflows:
1. **Job B — Blind Target Secret Sync:** Declaratively push, rotate, and drift-check secrets to Cloudflare Pages, Cloudflare Workers, Fly, and future targets directly over HTTPS using vault-held deploy tokens—never CLI argv, never ambient `process.env`, never plaintext output.
2. **Job A — Zero-MITM Typed Capability Execution:** Execute allowlisted outbound HTTP API calls by secret handle with canonicalized host/path validation, DNS-pinned SSRF protection, no local Root CA required, and streaming multi-encoding response redaction.

## 2. Hard Security Invariants (Non-Negotiable)
1. **Write-Only Vault + Owner-Bound AEAD (`bulkhead-crypto`):**
   - `AES-256-GCM` with fresh CSPRNG 96-bit nonces and frozen AAD: `bulkhead:v2|key=<key_id>|tenant=<tenant>|vault=<vault>|secret=<name>|ver=<ver>`.
   - Zero legacy AAD-less fallback paths. Online zero-downtime key rotation via `old_keys` + `rewrap`.
   - Strict HKDF-SHA256 domain separation: master KEK is never reused as token pepper or fingerprint key.
   - `SecretBytes`/`SecretString` wrap `Zeroizing<T>`, print `"[REDACTED]"` in `Debug`/`Display`, and deliberately omit `serde::Serialize`.
   - Changing `allowed_targets` on an existing secret requires resupplying the secret value (defeats destination-hijack exfiltration).
2. **Asymmetric Ed25519 Owner Approvals + Single-Use `jti` (`bulkhead-crypto` + `bulkhead-store`):**
   - Owner CLI holds Ed25519 private signing key; Broker holds ONLY pinned public keys by `key_id`. Compromising the broker cannot forge approvals.
   - Signed canonical RFC 8785 JSON binds: `domain`, `jti`, `tenant`, `vault`, `action`, `target`, `secret_names`, **`payload_sha256`** (full buffered payload/manifest hash—eliminates streaming TOCTOU), `max_spend_cents`, `issued_at`, `expires_at` (`<= 168h`), `approver_key_id`.
   - Atomic SQLite `INSERT INTO consumed_jti` (`PRIMARY KEY (jti)`) prevents concurrent or post-execution replay.
3. **Signed Non-Bypassable Kill Switch (`bulkhead-crypto` + `bulkhead-store`):**
   - Ed25519-signed state (`level: 0..4`, `seq: u64`, `heartbeat_at: RFC3339`).
   - Persists highest verified `seq` (anti-rollback). Zero environment-variable bypasses.
   - Missing, corrupt, invalid signature, future skew `> 5m`, stale heartbeat `> 168h`, or unknown action fails closed.
4. **Ingress Canonicalization & Default-Deny Policy (`bulkhead-core` + `bulkhead-guard`):**
   - Reject unnormalized paths (`..`, `.`, `\`, `//`, `%2e`, `%2f`, `%5c`, control chars) and uncanonical hosts (trailing `.`, userinfo, ports, spaces, uppercase, trailing wildcards `api.example.*`, bare `*`) *before* policy evaluation or URL construction.
   - Strict domain-boundary matching (never substring `.contains()`).
5. **DNS-Pinned Fail-Closed Egress (`bulkhead-guard`):**
   - Single DNS resolution per request; rejects loopback, RFC 1918, CGNAT `100.64.0.0/10` (incl. `100.100.100.200`), link-local/metadata `169.254.0.0/16` / `fe80::/10`, multicast, unspecified, IPv4-mapped `::ffff:0:0/96`, and IPv4-translated `::ffff:0:0:0/96`.
   - Pins validated `SocketAddr` directly to `reqwest`, requires `https://`, sets `redirect::Policy::none()`, fails closed on lookup errors.
6. **Streaming Multi-Encoding Overlap Redactor (`bulkhead-guard`):**
   - Single-pass Aho-Corasick over raw, hex (lower/upper), base64 (std/url, padded/unpadded), UTF-16LE base64, URL-encoded, double-URL-encoded, JSON-escaped, HTML-escaped, prefix truncation probes, plus high-entropy secret patterns.
   - Overlap carry buffer (`max_pattern_len - 1`) guarantees zero chunk-boundary leakage.
7. **Hash-Chained Value-Free Audit Ledger (`bulkhead-store`):**
   - Append-only SQLite table (`prev_hash`, `entry_hash`) structurally omitting any secret value column; records only secret names + keyed HMAC fingerprints (`fp_v1_<16-hex>`). Full chain verifiable via `GET /v1/audit/verify` and `bulkhead audit verify`.

## 3. Workspace Layout
- `crates/bulkhead-core` — Zeroizing secret types, canonical host/path/JSON, domain errors, traits
- `crates/bulkhead-crypto` — v2 AEAD + key rotation, HKDF tokens, Ed25519 approval seals, signed kill switch
- `crates/bulkhead-store` — SQLite (bundled WAL) write-only vault, atomic `jti`, hash-chained audit ledger, anti-rollback kill switch
- `crates/bulkhead-guard` — Streaming Aho-Corasick redactor, DNS-pinned SSRF egress, fail-closed policy engine
- `crates/bulkhead-adapters` — Direct HTTPS adapters: Cloudflare Pages, Cloudflare Workers, Fly, Typed HTTP capability
- `crates/bulkhead-server` — Async Axum HTTP service, constant-time bearer auth, `RLIMIT_CORE=0`
- `crates/bulkhead-cli` — Cross-platform binary (`init`, `serve`, `secret`, `token`, `approve`, `sync`, `call`, `audit`, `killswitch`)
- `tests/security_redteam.rs` — Frozen adversarial red-team test oracle
- `benches/hotpath_bench.rs` — Frozen performance & throughput benchmark oracle
- `Dockerfile` & `docker-compose.yml` — Hardened non-root container (`cap_drop: ALL`, `read_only: true`)
- `examples/eleuteria-pages.manifest.toml` — Declarative fleet manifest for all 8 Eleuteria Pages apps + gateway + revenue-engine
