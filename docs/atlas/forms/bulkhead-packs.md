---
form: bulkhead-packs
owner: maintainers
status: active
globs: ["crates/bulkhead-packs/**", "packs/**"]
level: E2
last-drill: 2027-01-01
---

## Purpose
Compile OpenAPI 3.x specs fail-closed into Capability Packs and apply positive scalar JSON response projection.

## Interface
See map module `bulkhead-packs` (`crates/bulkhead-packs/src/lib.rs`).

## Invariants
I1: `compile_openapi_json()` rejects documents over `MAX_OPENAPI_BYTES` (4 MiB), non-HTTPS/wildcard origins, and strips sensitive fields (`token`, `secret`, `password`, `key`, `download_url`, `signed_url`, `credential`) from derived projections (`<!-- UNVERIFIED -->`).
I2: `project_response_json()` returns only explicitly allowlisted scalar leaves and rejects capability URLs or credential-bearing values with `PackError::CapabilityUrlBlocked` when `deny_capability_urls` is true (`<!-- UNVERIFIED -->`).

## Hidden decisions
- Terminal projection paths allow scalars only, never arbitrary nested objects or arrays, preventing unexpected upstream schema expansion from leaking secrets (`<!-- UNVERIFIED -->`).
- Redacted key collisions fail closed (`PackError::InvalidProjection`) instead of overwriting sibling fields (`<!-- UNVERIFIED -->`).

## Hazards
- Checking `is_sensitive` only on values and skipping keys allows credential-named keys to pass through projection (`<!-- UNVERIFIED -->`).
- Allowing `http://` or wildcard origins during pack compilation bypasses owner-bound origin pinning (`<!-- UNVERIFIED -->`).

## Gates
| ID | Guards | Mode |
|----|--------|------|
| packs.G1 | I1, I2 | block |

## Unenforced
None.

## Decisions
- [0002 bulkhead-packs Form](../decisions/0002-bulkhead-packs-form.md)
