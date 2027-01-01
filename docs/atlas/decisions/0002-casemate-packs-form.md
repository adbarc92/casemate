# 0002 casemate-packs Form

## Status
Accepted (block mode)

## Context
`casemate-packs` compiles untrusted OpenAPI specs and projects upstream HTTP JSON responses before returning data to agents. Any regression in positive scalar projection or capability-URL blocking leaks upstream secrets.

## Decision
Adopt `docs/atlas/forms/casemate-packs.md` guarded by block-mode gate `packs.G1` (`cargo test -p casemate-packs --quiet`). Sabotage fixture lives in `docs/atlas/sabotage.test.mjs` (`packs.G1` sabotage case).

## Alternatives considered
- Documenting projection rules only in `README.md`: prose drifts and carries no mechanical sabotage-tested gate.

## Consequences
Changes to `crates/casemate-packs/**` surface the Form and execute `packs.G1` in block mode.
