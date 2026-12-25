# 0001 bulkhead-lease Form

## Status
Accepted (shadow mode; awaiting owner verification of `<!-- UNVERIFIED -->` entries)

## Context
`bulkhead-lease` owns Ed25519 Action Lease attenuation, concurrent call-budget enforcement, and tamper-evident receipt chains. Silent weakening of any of these checks could pass superficial code review while allowing privilege escalation or audit truncation.

## Decision
Adopt `docs/atlas/forms/bulkhead-lease.md` guarded by shadow gate `lease.G1` (`cargo test -p bulkhead-lease --quiet`). Sabotage fixture lives in `docs/atlas/sabotage.test.mjs` (`lease.G1` sabotage case).

## Alternatives considered
- Relying only on workspace-wide `cargo test` without an explicit invariant Form: hides anti-splice and concurrency hazards during scoped edits.

## Consequences
Changes to `crates/bulkhead-lease/**` surface the Form and execute `lease.G1` in shadow mode until Alex promotes it to block.
