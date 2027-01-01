---
form: casemate-guard
owner: maintainers
status: active
globs: ["crates/casemate-guard/**"]
level: E2
last-drill: 2027-01-01
---

## Purpose
Scrub multi-encoding secrets in raw and streaming payloads and block SSRF to private, loopback, link-local, and metadata IPs.

## Interface
See map module `casemate-guard` (`crates/casemate-guard/src/lib.rs`).

## Invariants
I1: `Redactor` and `StreamRedactor` redact raw, hex, base64/URL-safe, UTF-16LE base64, percent/double-percent, JSON/HTML-escaped, 12-byte head/tail fragments, and generic provider tokens across arbitrary chunk boundaries (`<!-- UNVERIFIED -->`).
I2: `is_ip_blocked()` and `resolve_and_validate()` reject loopback, RFC1918, link-local, metadata (`169.254.169.254`), and IPv4-mapped IPv6 equivalents (`<!-- UNVERIFIED -->`).

## Hidden decisions
- The fast-path pre-screen automaton combines all secret variants with the 6 generic-token prefixes under `MatchKind::Standard` + `AhoCorasickKind::DFA` (falling back to `LeftmostFirst` only on build error) so clean inputs take a single SIMD/DFA pass while exact overlapping extraction runs `Standard` DFA (`<!-- UNVERIFIED -->`).
- Automaton build failure fails closed by replacing all output with `[REDACTED]` (`<!-- UNVERIFIED -->`).

## Hazards
- Dropping `GENERIC_TOKEN_PREFIXES` from `prefilter` silently skips generic provider token redaction on clean-looking inputs (`<!-- UNVERIFIED -->`).
- Skipping IPv4-mapped IPv6 unwrapping (`::ffff:127.0.0.1`) allows SSRF past IPv4 loopback blocks (`<!-- UNVERIFIED -->`).

## Gates
| ID | Guards | Mode |
|----|--------|------|
| guard.G1 | I1, I2 | block |

## Unenforced
None.

## Decisions
- [0003 casemate-guard Form](../decisions/0003-casemate-guard-form.md)
