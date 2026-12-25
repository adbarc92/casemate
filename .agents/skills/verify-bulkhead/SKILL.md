---
name: verify-bulkhead
description: "Verify bulkhead end-to-end (Rust workspace tests, clippy -D warnings, release torture & 10x perf oracle, offline Windows service scaffold, and Atlas v2 gates + sabotage fixtures). Use before committing or merging bulkhead changes."
disable-model-invocation: true
---

# Verify Bulkhead

Run from the bulkhead repo or worktree root. Zero live credentials, zero live `NT SERVICE\bulkhead` installs, zero network calls.

## 1. Build, Lint & Full Workspace Tests
```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```
Done when: all workspace tests pass (`0 failed`) and clippy exits `0` with `0` warnings.

## 2. Release Torture & 10x Performance Oracle
```powershell
cargo test --release -p bulkhead-cli --test v2_launch_torture -- --nocapture
cargo test --release -p bulkhead-packs --test perf_oracle -- --nocapture
```
Done when: 100-thread race test leaks `0` calls, live-loopback HTTP E2E passes, and `PERF_ORACLE` numbers meet or beat recorded ceilings in `docs/STATUS.md`.

## 3. Offline Windows Service Scaffold Check (No Live Install)
```powershell
cargo test -p bulkhead-cli service_scaffold
```
Done when: path-injection rejection, `-WhatIf` dry-run rendering, `NT SERVICE\bulkhead` SID/ACL assertions, and rollback uninstall generation all pass offline.

## 4. Atlas v2 Lint, Shadow Gates, Parity & Sabotage Fixtures
```powershell
node .atlas/atlas.mjs map
node .atlas/atlas.mjs lint
node .atlas/atlas.mjs gates run --where ci --json | Set-Content outcomes.json
node .atlas/atlas.mjs parity --outcomes outcomes.json
node docs/atlas/sabotage.test.mjs
Remove-Item outcomes.json -ErrorAction SilentlyContinue
```
Done when: `lint` emits 0 messages, every CI gate passes (0 could-not-run), `parity` exits `0`, and every sabotage fixture proves its target gate fails on deliberate violation.

## 5. Cleanup
Remove temporary `outcomes.json` and confirm `git status --porcelain` is clean of untracked artifacts.
