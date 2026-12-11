import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { aiEnv, f, repo, tmpProject, RUN, tempDir, type Raw } from './helpers.js';
import { progressLine } from '../src/progress.js';
import { redactDeep } from '../src/redact.js';
import { stateDir, windowsLocationOk } from '../src/state-dir.js';

const tmp = (): string => fs.realpathSync(tempDir('ts')); // under the run's own TMPDIR, removed with it
function withBase<T>(base: string, fn: () => T): T {
  const old = process.env['STANCH_STATE_DIR'];
  process.env['STANCH_STATE_DIR'] = base;
  try { return fn(); } finally { if (old === undefined) delete process.env['STANCH_STATE_DIR']; else process.env['STANCH_STATE_DIR'] = old; }
}

test('progress: a shard without the scan run token is not counted, one with it is', () => {
  const forged = tmpProject({ 'scan.json': { stanch: '0.1', kind: 'scan', pass: 'scan', status: 'done', fingerprint: 'sha256:aaaa', run: RUN, scope: [], excluded: [], errors: [], claims: [], findings: [], checked: [] }, 'ai-general.json': aiEnv('general', [f()], { run: 'ffffffffffffffffffffffffffffffff' }) });
  assert.match(progressLine(forged, 'done', 1), /0 findings so far/);
  const honest = tmpProject({ 'scan.json': { stanch: '0.1', kind: 'scan', pass: 'scan', status: 'done', fingerprint: 'sha256:aaaa', run: RUN, scope: [], excluded: [], errors: [], claims: [], findings: [], checked: [] }, 'ai-general.json': aiEnv('general', [f()]) });
  assert.match(progressLine(honest, 'done', 1), /1 findings so far/);
});

test('state folder: a base below a folder another user can write to is refused, a sticky one is accepted', { skip: process.platform === 'win32' && 'Windows has no Unix file modes' }, () => {
  const dir = repo({ 'a.ts': 'export const a = 1;\n' });
  const open = tmp(); fs.chmodSync(open, 0o777);
  assert.throws(() => withBase(path.join(open, 'st'), () => stateDir(dir)), /another user could replace/);
  const sticky = tmp(); fs.chmodSync(sticky, 0o1777);
  assert.ok(withBase(path.join(sticky, 'st'), () => stateDir(dir)).startsWith(sticky));
});

test('state folder on Windows: only a base inside the user profile is accepted', () => {
  assert.equal(windowsLocationOk('C:\\Users\\me\\AppData\\Local\\stanch', ['C:\\Users\\me', undefined]), true);
  assert.equal(windowsLocationOk('c:\\users\\ME\\x', ['C:\\Users\\me']), true);
  assert.equal(windowsLocationOk('C:\\Users\\other\\stanch', ['C:\\Users\\me']), false);
  assert.equal(windowsLocationOk('C:\\Users\\me2\\stanch', ['C:\\Users\\me']), false);
  assert.equal(windowsLocationOk('C:\\Temp\\stanch', ['C:\\Users\\me', '']), false);
});

test('sweep: a secret under an id key or in a property name is masked, a real id is kept', () => {
  const secret = 'password=exampleRealSecret789';
  const out = JSON.stringify(redactDeep({ status: secret, fingerprint: secret, commit: secret, kind: secret, pass: secret, stanch: secret, [secret]: 1, run: RUN }));
  assert.ok(!out.includes('exampleRealSecret789'), out);
  const keep = redactDeep({ status: 'done', fingerprint: 'sha256:aaaa', commit: 'abcdef1234567', kind: 'ai', pass: 'money-data', stanch: '0.1', run: RUN }) as Raw;
  assert.deepEqual(keep, { status: 'done', fingerprint: 'sha256:aaaa', commit: 'abcdef1234567', kind: 'ai', pass: 'money-data', stanch: '0.1', run: RUN });
});
