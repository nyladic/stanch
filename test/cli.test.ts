import test from 'node:test';
import { STRIPE_LIVE_ALPHABET, STRIPE_LIVE_CANARY } from './fake-secrets.js';
import { BUILT, type Raw } from './helpers.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fxFilled } from './helpers.js';

const bin = path.join(BUILT, 'bin/stanch.js');
function copyFx(name: Raw) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-cli-'));
  fs.cpSync(fxFilled(name), d, { recursive: true });
  return d;
}
test('scan writes envelope scan.json and map.json, prints a summary, twice identical', () => {
  const d = copyFx('secrets-pos');
  const run = () => spawnSync('node', [bin, 'scan', d, '--no-audit', '--no-history'], { encoding: 'utf8' });
  const a = run();
  assert.equal(a.status, 0, a.stderr);
  const s1 = fs.readFileSync(path.join(d, '.stanch/scan.json'), 'utf8');
  assert.ok(fs.existsSync(path.join(d, '.stanch/map.json')));
  const env = JSON.parse(s1);
  for (const k of ['stanch', 'kind', 'pass', 'status', 'fingerprint', 'scope', 'excluded', 'errors', 'claims', 'findings']) assert.ok(k in env, k);
  assert.equal(env.kind, 'scan'); assert.match(env.fingerprint, /^[0-9a-f]{64}$/);
  for (const f of env.findings) for (const k of ['id', 'check', 'resource', 'class', 'severity', 'confidence', 'file', 'line', 'title', 'evidence', 'fix', 'sources']) assert.ok(k in f, k);
  assert.match(a.stdout, /finding/);
  run();
  const s2 = fs.readFileSync(path.join(d, '.stanch/scan.json'), 'utf8');
  const bare = (text: string): unknown => { const { run, ...rest } = JSON.parse(text) as Record<string, unknown>; assert.match(String(run), /^[0-9a-f]{32}$/); return rest; };
  assert.deepEqual(bare(s2), bare(s1), 'second run: same scan.json apart from its run token');
  assert.notEqual(JSON.parse(s2).run, env.run, 'every scan makes a new run token');
});
test('canary: short, long and multiline secrets never appear in any output', () => {
  const d = copyFx('canary');
  const r = spawnSync('node', [bin, 'scan', d, '--no-audit', '--no-history'], { encoding: 'utf8' });
  const out = r.stdout + r.stderr + fs.readFileSync(path.join(d, '.stanch/scan.json'), 'utf8') + fs.readFileSync(path.join(d, '.stanch/map.json'), 'utf8');
  for (const c of ['hunter2hunter', 'CANARYlongvalue1234567890abcdef', STRIPE_LIVE_CANARY.slice(0, 14), 'CANARYMULTILINEBODYLINE1', 'CANARYMULTILINEBODYLINE2', 'zzzzSIGNATURE', 'cmVmIjoi']) assert.ok(!out.includes(c), c);
  const env = JSON.parse(fs.readFileSync(path.join(d, '.stanch/scan.json'), 'utf8'));
  assert.ok(env.findings.length >= 3);
});
test('mask rules', async () => {
  const { maskValue } = await import('../src/mask.js');
  assert.equal(maskValue('short', 'password').includes('short'), false);
  assert.match(maskValue('abcdefghijklmnop', 'x'), /^\[x secret, 16 chars\]$/);
  const m = maskValue(STRIPE_LIVE_ALPHABET, 'stripe key');
  assert.equal(m, 'sk_l[masked]');
});
