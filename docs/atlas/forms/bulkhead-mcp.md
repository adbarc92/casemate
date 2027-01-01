---
form: bulkhead-mcp
owner: maintainers
status: active
globs: ["crates/bulkhead-mcp/**"]
level: E2
last-drill: 2027-01-01
---

## Purpose
Serve Brokered Capability Packs over JSON-RPC 2.0 stdio with owner-pinned HTTP execution, dynamic kill-switch gating, and durable receipt storage.

## Interface
See map module `bulkhead-mcp` (`crates/bulkhead-mcp/src/lib.rs`).

## Invariants
I1: `McpServer::execute()` enforces `KillSwitchGate` before authorization and upstream execution, failing closed with JSON-RPC `-32003` and recording a signed `Denied` receipt when active.
I2: `HttpPackExecutor` rejects path-traversal/special-char template substitutions, forbidden parameter headers, unallowlisted body fields, non-HTTPS origins, and non-loopback HTTP overrides.
I3: `PersistentReceiptStore` writes canonical newline-terminated JSONL records and atomic checkpoints so torn writes or truncated journals fail closed on load/verify.

## Hidden decisions
- `McpServer` bounds JSON-RPC stdio frames to `MAX_JSONRPC_LINE_BYTES` (1 MiB) and drains oversized lines so framing stays synchronized without OOM.
- `McpServer::call` returns the full signed `receipt` alongside `receipt_id` and `receipt_signature_b64` so callers verify Ed25519 receipts live per tool call.

## Hazards
- Skipping `KillSwitchGate` inside `McpServer::execute()` lets a running stdio session keep mutating upstream APIs after a host kill-switch halt.
- Allowing arbitrary `header_params` or unvalidated path segments lets an agent overwrite `Authorization`/`Host` or escape the owner-pinned API route.

## Gates
| ID | Guards | Mode |
|----|--------|------|
| mcp.G1 | I1, I2, I3 | block |

## Unenforced
None.

## Decisions
- [0004 bulkhead-mcp Form](../decisions/0004-bulkhead-mcp-form.md)
