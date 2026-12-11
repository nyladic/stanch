import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { tempDir } from './helpers.js';

const HOOK = path.resolve('dist/src/hooks/done-gate.js');
const ENV = { ...process.env, STANCH_STATE_DIR: tempDir('done-state') };

function project(files: Record<string, string>, git = true): string {
  const dir = tempDir('done');
  for (const [f, text] of Object.entries(files)) fs.writeFileSync(path.join(dir, f), text);
  if (git) {
    const g = (...a: string[]): void => { execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...a], { cwd: dir, stdio: 'ignore' }); };
    g('init'); g('add', '-A'); g('commit', '-m', 'start');
  }
  return dir;
}
function stop(dir: string, extra: Record<string, unknown> = {}): { blocked: boolean; reason: string; code: number | null } {
  const input = JSON.stringify({ cwd: dir, hook_event_name: 'Stop', stop_hook_active: false, last_assistant_message: 'All done, the feature is ready.', ...extra });
  const r = spawnSync('node', [HOOK], { input, encoding: 'utf8', env: ENV });
  const out = (r.stdout ? JSON.parse(r.stdout) : {}) as { decision?: string; reason?: string };
  return { blocked: out.decision === 'block', reason: out.reason ?? '', code: r.status };
}
const APP = { 'PROMISES.md': '# Promises\n\n- A new user gets a welcome email\n', 'app.js': 'one' };

test('blocks once when the work is claimed done, and names the agent', () => {
  const dir = project(APP);
  const first = stop(dir);
  assert.equal(first.blocked, true);
  assert.match(first.reason, /stanch:done/);
  assert.equal(stop(dir).blocked, false);
});
test('asks again after the code changes, and for a new file', () => {
  const dir = project(APP);
  stop(dir);
  fs.writeFileSync(path.join(dir, 'app.js'), 'two');
  assert.equal(stop(dir).blocked, true);
  assert.equal(stop(dir).blocked, false);
  fs.writeFileSync(path.join(dir, 'new.js'), 'x');
  assert.equal(stop(dir).blocked, true);
  fs.writeFileSync(path.join(dir, 'new.js'), 'y');
  assert.equal(stop(dir).blocked, true);
});
test('a commit alone is not a code change', () => {
  const dir = project(APP);
  fs.writeFileSync(path.join(dir, 'app.js'), 'two');
  stop(dir);
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-am', 'same code'], { cwd: dir, stdio: 'ignore' });
  assert.equal(stop(dir).blocked, false);
});
test('silent when it already blocked this turn', () => {
  const dir = project(APP);
  assert.equal(stop(dir, { stop_hook_active: true }).blocked, false);
});
test('silent without promises, with an empty list, and outside git', () => {
  const a = project({ 'app.js': 'one' }), b = project({ 'PROMISES.md': '# Promises\n', 'app.js': 'one' }), c = project(APP, false);
  for (const d of [a, b, c]) assert.equal(stop(d).blocked, false);
});
test('silent when the message does not claim the work is finished', () => {
  const dir = project(APP);
  for (const m of ['Which colour do you want?', 'The work is not done yet.', 'I have not finished.']) assert.equal(stop(dir, { last_assistant_message: m }).blocked, false, m);
});
test('finds the list from a subfolder', () => {
  const dir = project(APP);
  fs.mkdirSync(path.join(dir, 'sub'));
  assert.equal(stop(path.join(dir, 'sub')).blocked, true);
});
test('bad input never breaks the turn, nothing is written into the project, and a linked list is not read', () => {
  const r = spawnSync('node', [HOOK], { input: 'not json', encoding: 'utf8', env: ENV });
  assert.equal(r.status, 0);
  assert.equal(r.stdout, '');
  const dir = project(APP);
  assert.equal(stop(dir).blocked, true);
  assert.deepEqual(fs.readdirSync(dir).sort(), ['.git', 'PROMISES.md', 'app.js']);
  if (process.platform === 'win32') return;
  const linked = project({ 'app.js': 'one' });
  fs.symlinkSync(path.join(dir, 'PROMISES.md'), path.join(linked, 'PROMISES.md'));
  assert.equal(stop(linked).blocked, false);
});
test('a file in the project cannot claim the check was already asked', () => {
  const dir = project(APP);
  stop(dir);
  fs.writeFileSync(path.join(dir, 'app.js'), 'two');
  fs.mkdirSync(path.join(dir, '.stanch'));
  fs.writeFileSync(path.join(dir, '.stanch', 'done.json'), '{"asked":"anything"}');
  assert.equal(stop(dir).blocked, true);
});
test('a huge or blank list ends at once, and files are never read to tell whether they changed', () => {
  const dir = project(APP);
  for (const text of ['\n'.repeat(400_000), '- a promise\n'.repeat(400_000)]) {
    fs.writeFileSync(path.join(dir, 'PROMISES.md'), text);
    const began = Date.now();
    assert.equal(stop(dir).blocked, false);
    assert.ok(Date.now() - began < 3000);
  }
  fs.writeFileSync(path.join(dir, 'PROMISES.md'), '- A new user gets a welcome email\n');
  if (process.platform === 'win32' || process.getuid?.() === 0) return;
  fs.chmodSync(path.join(dir, 'app.js'), 0o000);
  assert.equal(stop(dir).blocked, true);
  assert.equal(stop(dir).blocked, false);
});
