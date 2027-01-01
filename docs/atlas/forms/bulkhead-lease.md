---
form: bulkhead-lease
owner: maintainers
status: active
globs: ["crates/bulkhead-lease/**"]
level: E2
last-drill: 2027-01-01
---

## Purpose
Enforce offline-attenuatable Ed25519 Action Leases, atomic call budgets, and tamper-evident signed receipt chains.

## Interface
See map module `bulkhead-lease` (`crates/bulkhead-lease/src/lib.rs`).

## Invariants
I1: Every `SignedLease::attenuate()` call strictly narrows or preserves parent operations, resources, max_calls, TTL, and delegable flags, and binds each block to its predecessor digest (`<!-- UNVERIFIED -->`).
I2: `ConcurrentLeaseEvaluator` enforces `max_calls` atomically across concurrent callers with zero over-admission (`<!-- UNVERIFIED -->`).
I3: `verify_receipt_chain()` rejects any tampered entry, reordered link, or log truncation against `ReceiptCheckpoint` (`<!-- UNVERIFIED -->`).

## Hidden decisions
- Attenuation is verified offline from the owner root public key so delegated agents never need broker round-trips to narrow scope (`<!-- UNVERIFIED -->`).
- Same-UID dev mode is labeled `SameUidFallback` rather than pretending OS service isolation (`<!-- UNVERIFIED -->`).

## Hazards
- Removing or reordering block digests in `SignedLease` lets an attacker splice an attenuation block onto a different root lease while individual signatures still pass (`<!-- UNVERIFIED -->`).
- Checking and decrementing `max_calls` outside a single lock leaks extra calls under concurrent MCP/HTTP traffic (`<!-- UNVERIFIED -->`).

## Gates
| ID | Guards | Mode |
|----|--------|------|
| lease.G1 | I1, I2, I3 | block |

## Unenforced
None.

## Decisions
- [0001 bulkhead-lease Form](../decisions/0001-bulkhead-lease-form.md)
