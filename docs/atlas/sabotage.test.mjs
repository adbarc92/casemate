// Atlas v2 sabotage fixtures for bulkhead: proves every gate in docs/atlas/gates.json fails non-zero
// on a deliberate violation of its guarded invariant. Runs against an isolated temp copy sharing target/.
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const GATES = JSON.parse(fs.readFileSync(path.join(ROOT, 'docs/atlas/gates.json'), 'utf8')).gates;
const TARGET_DIR = path.join(ROOT, 'target');

function copyWorkspace(dest) {
  for (const name of ['Cargo.toml', 'Cargo.lock', 'crates']) {
    fs.cpSync(path.join(ROOT, name), path.join(dest, name), { recursive: true });
  }
}

function runGateExpectFail(gateId, mutate) {
  const gate = GATES.find((g) => g.id === gateId);
  assert.ok(gate, `gate ${gateId} must exist in docs/atlas/gates.json`);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `atlas-sabotage-${gateId}-`));
  try {
    copyWorkspace(tmp);
    mutate(tmp);
    let failed = false;
    try {
      execSync(gate.check, {
        cwd: tmp,
        env: { ...process.env, CARGO_TARGET_DIR: TARGET_DIR },
        stdio: 'pipe',
        timeout: 300_000,
      });
    } catch (err) {
      assert.notEqual(err.code, 'ETIMEDOUT', `sabotage fixture for ${gateId} timed out instead of failing cleanly`);
      assert.equal(err.signal, null, `sabotage fixture for ${gateId} was killed by signal ${err.signal}`);
      const stderr = String(err.stderr || '');
      assert.ok(
        !/linker .* not found/i.test(stderr),
        `sabotage fixture for ${gateId} failed due to missing linker instead of gate test failure:\n${stderr}`,
      );
      failed = typeof err.status === 'number' && err.status !== 0;
    }
    assert.equal(failed, true, `sabotage fixture for ${gateId} must cause "${gate.check}" to exit non-zero`);
    console.log(`PASS sabotage ${gateId}: gate caught deliberate violation`);
  } finally {
    try {
      fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 10, retryDelay: 250 });
    } catch { /* best-effort cleanup if Windows Defender holds a transient handle */ }
  }
}

// 1. lease.G1: sabotage receipt chain verification to always return Ok(())
runGateExpectFail('lease.G1', (tmp) => {
  const f = path.join(tmp, 'crates/bulkhead-lease/src/receipt.rs');
  const src = fs.readFileSync(f, 'utf8');
  const next = src.replace(
    'pub fn verify_receipt_chain(',
    'pub fn verify_receipt_chain_orig(',
  ) + '\npub fn verify_receipt_chain(_r: &[ActionReceipt], _k: &VerifyingKey, _c: Option<&ReceiptCheckpoint>) -> Result<(), LeaseError> { Ok(()) }\n';
  assert.notEqual(next, src);
  fs.writeFileSync(f, next, 'utf8');
});

// 2. packs.G1: sabotage capability-URL detector is_sensitive() to return false
runGateExpectFail('packs.G1', (tmp) => {
  const f = path.join(tmp, 'crates/bulkhead-packs/src/projector.rs');
  const src = fs.readFileSync(f, 'utf8');
  const next = src.replace(
    /pub\(crate\) fn is_sensitive\(text: &str\) -> bool \{\r?\n\s*sensitive_automaton\(\)\.is_match\(text\.as_bytes\(\)\)\r?\n\}/,
    'pub(crate) fn is_sensitive(_text: &str) -> bool {\n    false\n}',
  );
  assert.notEqual(next, src, 'expected is_sensitive pattern in projector.rs');
  fs.writeFileSync(f, next, 'utf8');
});

// 3. guard.G1: sabotage SSRF IP blocker is_ip_blocked() to return false
runGateExpectFail('guard.G1', (tmp) => {
  const f = path.join(tmp, 'crates/bulkhead-guard/src/egress.rs');
  const src = fs.readFileSync(f, 'utf8');
  const next = src.replace(
    'pub fn is_ip_blocked(ip: IpAddr) -> bool {',
    'pub fn is_ip_blocked(_ip: IpAddr) -> bool { if true { return false; }',
  );
  assert.notEqual(next, src, 'expected is_ip_blocked pattern in egress.rs');
  fs.writeFileSync(f, next, 'utf8');
});

console.log('ALL bulkhead Atlas v2 sabotage fixtures passed (3/3 gates caught violations).');
