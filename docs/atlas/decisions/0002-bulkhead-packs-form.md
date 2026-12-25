# 0002 bulkhead-packs Form

## Status
Accepted (shadow mode; awaiting owner verification of `<!-- UNVERIFIED -->` entries)

## Context
`bulkhead-packs` compiles untrusted OpenAPI specs and projects upstream HTTP JSON responses before returning data to agents. Any regression in positive scalar projection or capability-URL blocking leaks upstream secrets.

## Decision
Adopt `docs/atlas/forms/bulkhead-packs.md` guarded by shadow gate `packs.G1` (`cargo test -p bulkhead-packs --lib --quiet`). Sabotage fixture lives in `docs/atlas/sabotage.test.mjs` (`packs.G1` sabotage case).

## Alternatives considered
- Documenting projection rules only in `README.md`: prose drifts and carries no mechanical sabotage-tested gate.

## Consequences
Changes to `crates/bulkhead-packs/**` surface the Form and execute `packs.G1` in shadow mode until Alex promotes it to block.
