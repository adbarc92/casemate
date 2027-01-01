# 0001 casemate-lease Form

## Status
Accepted (block mode)

## Context
`casemate-lease` owns Ed25519 Action Lease attenuation, concurrent call-budget enforcement, and tamper-evident receipt chains. Silent weakening of any of these checks could pass superficial code review while allowing privilege escalation or audit truncation.

## Decision
Adopt `docs/atlas/forms/casemate-lease.md` guarded by block-mode gate `lease.G1` (`cargo test -p casemate-lease --quiet`). Sabotage fixture lives in `docs/atlas/sabotage.test.mjs` (`lease.G1` sabotage case).

## Alternatives considered
- Relying only on workspace-wide `cargo test` without an explicit invariant Form: hides anti-splice and concurrency hazards during scoped edits.

## Consequences
Changes to `crates/casemate-lease/**` surface the Form and execute `lease.G1` in block mode.
