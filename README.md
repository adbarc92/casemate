# Bulkhead

**Platform-agnostic, write-only Agent Secrets & Capability Broker in Rust.**

Bulkhead isolates autonomous AI agents from production credentials across two workflows:
1. **Blind Target Secret Sync (Job B):** Declaratively push, rotate, and drift-check secrets into Cloudflare Pages, Cloudflare Workers, Fly, and future targets directly over HTTPS using vault-held deploy tokens—never CLI argv, never ambient `process.env`, never plaintext output.
2. **Zero-MITM Typed Capability Execution (Job A):** Execute allowlisted outbound HTTP API calls by secret handle with strict ingress host/path canonicalization, DNS-pinned SSRF protection, zero custom Root CA trust hacks, and streaming multi-encoding overlap response redaction.

## Security Guarantees
- **Owner-bound AEAD v2 (`AES-256-GCM`):** Frozen `bulkhead:v2|key=|tenant=|vault=|secret=|ver=` AAD prevents cross-tenant/row ciphertext swapping, with online zero-downtime key rotation (`old_keys` + `rewrap`) and zero legacy AAD-less fallback.
- **Destination-Hijack Defense:** Changing a secret's `allowed_targets` requires resupplying the secret value.
- **Asymmetric Ed25519 Approvals + Atomic Single-Use `jti`:** Owner holds the Ed25519 private signing key; the broker holds only pinned public keys. Approvals bind canonical RFC 8785 JSON + full buffered `payload_sha256` (eliminating streaming-body TOCTOU) and consume `jti` atomically in SQLite WAL.
- **Signed Non-Bypassable Kill Switch:** Ed25519-signed `level` (`0..4`) + monotonic `seq` (anti-rollback) + strict heartbeat TTL, with zero environment-variable bypasses.
- **Streaming Multi-Encoding Overlap Redactor:** Single-pass Aho-Corasick over raw, hex, base64/base64url, UTF-16LE base64, URL/double-URL, JSON/HTML-escaped, truncated prefixes, and high-entropy patterns with cross-chunk overlap buffering.
- **Hash-Chained Value-Free Audit Ledger:** Append-only SHA-256 chain recording only key names + keyed HMAC fingerprints (`fp_v1_*`), verifiable via `bulkhead audit verify`.

## Quickstart
```bash
# 1. Generate keys (KEK, token pepper, separate Ed25519 owner approval & kill-switch keypairs)
bulkhead init --out-dir ./keys

# 2. Store a secret via stdin (never CLI argv)
printf '%s' "$STRIPE_SECRET_KEY" | bulkhead secret set STRIPE_SECRET_KEY \
  --tenant openbarclay --vault eleuteria-prod \
  --targets cf-worker:openbarclay-gateway,cf-pages:cutcard

# 3. Dry-run declarative sync plan & compute payload_sha256
bulkhead sync --manifest examples/eleuteria-pages.manifest.toml --dry-run

# 4. Owner signs single-use Ed25519 approval seal
bulkhead approve --manifest examples/eleuteria-pages.manifest.toml \
  --key ./keys/approver.ed25519 --out ./seal.json

# 5. Execute blind sync (outputs key names + fingerprints only)
bulkhead sync --manifest examples/eleuteria-pages.manifest.toml --approval ./seal.json

# 6. Verify hash-chained audit ledger
bulkhead audit verify
```

## Architecture
See [docs/DESIGN.md](docs/DESIGN.md).
