// Atlas v2 sabotage fixtures for casemate: proves every gate in docs/atlas/gates.json fails non-zero
// on a deliberate violation of its guarded invariant. Runs against an isolated temp copy sharing target/.
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const GATES = JSON.parse(fs.readFileSync(path.join(ROOT, 'docs/atlas/gates.json'), 'utf8')).gates;
const TARGET_DIR = process.env.CARGO_TARGET_DIR
  ? path.join(process.env.CARGO_TARGET_DIR, 'atlas-sabotage')
  : path.join(ROOT, 'target', 'atlas-sabotage');
const WORK_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'casemate-atlas-sabotage-'));

function syncWorkspace(dest) {
  for (const name of ['Cargo.toml', 'Cargo.lock', 'crates', 'packs']) {
    fs.cpSync(path.join(ROOT, name), path.join(dest, name), { recursive: true, force: true });
  }
}

function runGateExpectFail(gateId, pkgName, targetRelPath, mutate) {
  const gate = GATES.find((g) => g.id === gateId);
  assert.ok(gate, `gate ${gateId} must exist in docs/atlas/gates.json`);
  const env = { ...process.env, CARGO_TARGET_DIR: TARGET_DIR };
  const targetFile = path.join(WORK_DIR, targetRelPath);
  const original = fs.readFileSync(targetFile, 'utf8');
  try {
    // 0. Clear only this crate's cached artifacts so repeated runs never reuse a sabotaged binary.
    execSync(`cargo clean -p ${pkgName}`, { cwd: WORK_DIR, env, stdio: 'pipe', timeout: 120_000 });
    // 1. Verify pristine gate compiles and passes before mutation.
    execSync(gate.check, { cwd: WORK_DIR, env, stdio: 'pipe', timeout: 600_000 });
    // 2. Apply deliberate invariant violation and prove it still compiles and fails an invariant test.
    mutate(WORK_DIR);
    execSync(`cargo clean -p ${pkgName}`, { cwd: WORK_DIR, env, stdio: 'pipe', timeout: 120_000 });
    let failed = false;
    try {
      execSync(gate.check, { cwd: WORK_DIR, env, stdio: 'pipe', timeout: 600_000 });
    } catch (err) {
      assert.notEqual(err.code, 'ETIMEDOUT', `sabotage fixture for ${gateId} timed out instead of failing cleanly`);
      assert.equal(err.signal, null, `sabotage fixture for ${gateId} was killed by signal ${err.signal}`);
      const stdout = String(err.stdout || '');
      const stderr = String(err.stderr || '');
      assert.ok(
        !/linker .* not found/i.test(stderr),
        `sabotage fixture for ${gateId} failed due to missing linker instead of gate test failure:\n${stderr}`,
      );
      assert.match(
        `${stdout}\n${stderr}`,
        /test result: FAILED\./,
        `sabotage fixture for ${gateId} must compile cleanly and fail an invariant test:\n${stdout}\n${stderr}`,
      );
      failed = typeof err.status === 'number' && err.status !== 0;
    }
    assert.equal(failed, true, `sabotage fixture for ${gateId} must cause "${gate.check}" to exit non-zero`);
    console.log(`PASS sabotage ${gateId}: pristine passed, gate caught deliberate violation`);
  } finally {
    fs.writeFileSync(targetFile, original, 'utf8');
  }
}

try {
  syncWorkspace(WORK_DIR);

  // 1. lease.G1: sabotage receipt chain verification to always return Ok(())
  runGateExpectFail('lease.G1', 'casemate-lease', 'crates/casemate-lease/src/receipt.rs', (tmp) => {
    const f = path.join(tmp, 'crates/casemate-lease/src/receipt.rs');
    const src = fs.readFileSync(f, 'utf8');
    const next = src.replace(
      'pub fn verify_receipt_chain(',
      'pub fn verify_receipt_chain_orig(',
    ) + '\npub fn verify_receipt_chain(_r: &[ActionReceipt], _k: &VerifyingKey, _c: Option<&ReceiptCheckpoint>) -> Result<(), LeaseError> { Ok(()) }\n';
    assert.notEqual(next, src);
    fs.writeFileSync(f, next, 'utf8');
  });

  // 2. packs.G1: sabotage capability-URL detector is_sensitive() to return false
  runGateExpectFail('packs.G1', 'casemate-packs', 'crates/casemate-packs/src/projector.rs', (tmp) => {
    const f = path.join(tmp, 'crates/casemate-packs/src/projector.rs');
    const src = fs.readFileSync(f, 'utf8');
    const next = src.replace(
      /pub\(crate\) fn is_sensitive\(text: &str\) -> bool \{\r?\n\s*sensitive_automaton\(\)\.is_match\(text\.as_bytes\(\)\)\r?\n\}/,
      'pub(crate) fn is_sensitive(_text: &str) -> bool {\n    false\n}',
    );
    assert.notEqual(next, src, 'expected is_sensitive pattern in projector.rs');
    fs.writeFileSync(f, next, 'utf8');
  });

  // 3. guard.G1: sabotage SSRF IP blocker is_ip_blocked() to return false (while still compiling cleanly)
  runGateExpectFail('guard.G1', 'casemate-guard', 'crates/casemate-guard/src/egress.rs', (tmp) => {
    const f = path.join(tmp, 'crates/casemate-guard/src/egress.rs');
    const src = fs.readFileSync(f, 'utf8');
    const next = src.replace(
      'pub fn is_ip_blocked(ip: IpAddr) -> bool {',
      'pub fn is_ip_blocked(ip: IpAddr) -> bool { let _ = ip; if true { return false; }',
    );
    assert.notEqual(next, src, 'expected is_ip_blocked pattern in egress.rs');
    fs.writeFileSync(f, next, 'utf8');
  });

  // 4. mcp.G1: sabotage McpServer kill-switch enforcement so check_operation is skipped
  runGateExpectFail('mcp.G1', 'casemate-mcp', 'crates/casemate-mcp/src/server.rs', (tmp) => {
    const f = path.join(tmp, 'crates/casemate-mcp/src/server.rs');
    const src = fs.readFileSync(f, 'utf8');
    const next = src.replace(
      'gate.check_operation(op, now)?;',
      'let _ = (gate, op, now);',
    );
    assert.notEqual(next, src, 'expected kill-switch gate call in server.rs');
    fs.writeFileSync(f, next, 'utf8');
  });
} finally {
  try {
    fs.rmSync(WORK_DIR, { recursive: true, force: true, maxRetries: 10, retryDelay: 250 });
  } catch { /* best-effort cleanup on Windows transient handles */ }
}

console.log('ALL casemate Atlas v2 sabotage fixtures passed (4/4 gates caught violations).');
