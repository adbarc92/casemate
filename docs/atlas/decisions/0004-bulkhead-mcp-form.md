# 0004 bulkhead-mcp Form

## Status
Accepted (block mode)

## Context
`bulkhead-mcp` owns the MCP JSON-RPC 2.0 stdio runtime, owner-pinned `HttpPackExecutor` wire contract (form/query/header/resource-template/pinned-body enforcement), per-call `KillSwitchGate` enforcement, and durable `PersistentReceiptStore`. Any regression here could allow path/header injection, bypass an active host kill switch, or silently accept truncated receipt logs.

## Decision
Adopt `docs/atlas/forms/bulkhead-mcp.md` guarded by block-mode gate `mcp.G1` (`cargo test -p bulkhead-mcp --quiet`), backed by a sabotage proof in `docs/atlas/sabotage.test.mjs` (`mcp.G1` sabotage case).

## Alternatives considered
- Leaving `bulkhead-mcp` unguarded by Atlas while guarding only `lease`, `packs`, and `guard`: misses runtime kill-switch gating and wire-contract regressions.

## Consequences
Changes to `crates/bulkhead-mcp/**` enforce `mcp.G1` in block mode in CI and commit checks.
