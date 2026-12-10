import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';

const HOOK = path.resolve('dist/src/hooks/done-gate.js');

function project(files: Record<string, string>, git = true): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-done-'));
  for (const [f, text] of Object.entries(files)) fs.writeFileSync(path.join(dir, f), text);
  if (git) {
    const g = (...a: string[]): void => { execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...a], { cwd: dir, stdio: 'ignore' }); };
    g('init'); g('add', '-A'); g('commit', '-m', 'start');
  }
  return dir;
}
function stop(dir: string, extra: Record<string, unknown> = {}): { blocked: boolean; reason: string; code: number | null } {
  const input = JSON.stringify({ cwd: dir, hook_event_name: 'Stop', stop_hook_active: false, last_assistant_message: 'All done, the feature is ready.', ...extra });
  const r = spawnSync('node', [HOOK], { input, encoding: 'utf8' });
  const out = (r.stdout ? JSON.parse(r.stdout) : {}) as { decision?: string; reason?: string };
  return { blocked: out.decision === 'block', reason: out.reason ?? '', code: r.status };
}
const APP = { 'PROMISES.md': '# Promises\n\n- A new user gets a welcome email\n', 'app.js': 'one' };

test('blocks once when the work is claimed done, and names the agent', (t) => {
  const dir = project(APP); t.after(() => { fs.rmSync(dir, { recursive: true, force: true }); });
  const first = stop(dir);
  assert.equal(first.blocked, true);
  assert.match(first.reason, /stanch:done/);
  assert.equal(stop(dir).blocked, false);
});
test('asks again after the code changes, and for a new file', (t) => {
  const dir = project(APP); t.after(() => { fs.rmSync(dir, { recursive: true, force: true }); });
  stop(dir);
  fs.writeFileSync(path.join(dir, 'app.js'), 'two');
  assert.equal(stop(dir).blocked, true);
  assert.equal(stop(dir).blocked, false);
  fs.writeFileSync(path.join(dir, 'new.js'), 'x');
  assert.equal(stop(dir).blocked, true);
  fs.writeFileSync(path.join(dir, 'new.js'), 'y');
  assert.equal(stop(dir).blocked, true);
});
test('a commit alone is not a code change', (t) => {
  const dir = project(APP); t.after(() => { fs.rmSync(dir, { recursive: true, force: true }); });
  fs.writeFileSync(path.join(dir, 'app.js'), 'two');
  stop(dir);
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-am', 'same code'], { cwd: dir, stdio: 'ignore' });
  assert.equal(stop(dir).blocked, false);
});
test('silent when it already blocked this turn', (t) => {
  const dir = project(APP); t.after(() => { fs.rmSync(dir, { recursive: true, force: true }); });
  assert.equal(stop(dir, { stop_hook_active: true }).blocked, false);
});
test('silent without promises, with an empty list, and outside git', (t) => {
  const a = project({ 'app.js': 'one' }), b = project({ 'PROMISES.md': '# Promises\n', 'app.js': 'one' }), c = project(APP, false);
  t.after(() => { for (const d of [a, b, c]) fs.rmSync(d, { recursive: true, force: true }); });
  for (const d of [a, b, c]) assert.equal(stop(d).blocked, false);
});
test('silent when the message does not claim the work is finished', (t) => {
  const dir = project(APP); t.after(() => { fs.rmSync(dir, { recursive: true, force: true }); });
  for (const m of ['Which colour do you want?', 'The work is not done yet.', 'I have not finished.']) assert.equal(stop(dir, { last_assistant_message: m }).blocked, false, m);
});
test('finds the list from a subfolder', (t) => {
  const dir = project(APP); t.after(() => { fs.rmSync(dir, { recursive: true, force: true }); });
  fs.mkdirSync(path.join(dir, 'sub'));
  assert.equal(stop(path.join(dir, 'sub')).blocked, true);
});
test('bad input never breaks the turn, and no file is written through a symlink', (t) => {
  const r = spawnSync('node', [HOOK], { input: 'not json', encoding: 'utf8' });
  assert.equal(r.status, 0);
  assert.equal(r.stdout, '');
  if (process.platform === 'win32') return;
  const dir = project(APP), other = fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-other-'));
  t.after(() => { for (const d of [dir, other]) fs.rmSync(d, { recursive: true, force: true }); });
  fs.symlinkSync(other, path.join(dir, '.stanch'));
  stop(dir);
  assert.deepEqual(fs.readdirSync(other), []);
});
