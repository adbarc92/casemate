# 0003 bulkhead-guard Form

## Status
Accepted (shadow mode; awaiting owner verification of `<!-- UNVERIFIED -->` entries)

## Context
`bulkhead-guard` is the last-line defense against credential exfiltration (multi-encoding streaming redaction) and SSRF (private/loopback/metadata IP rejection). Optimizations to the hot path (e.g. SIMD prefiltering) must never weaken coverage.

## Decision
Adopt `docs/atlas/forms/bulkhead-guard.md` guarded by shadow gate `guard.G1` (`cargo test -p bulkhead-guard --quiet`). Sabotage fixture lives in `docs/atlas/sabotage.test.mjs` (`guard.G1` sabotage case).

## Alternatives considered
- Auditing redactor/egress changes manually only: easy to miss a chunk-boundary or IPv4-mapped IPv6 regression.

## Consequences
Changes to `crates/bulkhead-guard/**` surface the Form and execute `guard.G1` in shadow mode until Alex promotes it to block.
