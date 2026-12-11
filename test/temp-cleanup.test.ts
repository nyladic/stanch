import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';
import { BUILT, ROOT, tempDir } from './helpers.js';

// Lesson 42: the suite once left 310,000 folders in the system temp dir and filled the inodes.
const HELPERS = path.join(BUILT, 'test', 'helpers.js');

/** The environment with the system temp folder moved to `root`. Windows reads TEMP and TMP. */
const tempIn = (root: string): NodeJS.ProcessEnv => ({ ...process.env, TMPDIR: root, TEMP: root, TMP: root });

/** Run a tiny script that makes temp folders through the helper, with the system temp folder pointed at a private root, and list what is left. */
function leftAfter(ending: string): { left: string[]; made: number; status: number | null; signal: string | null } {
  const root = tempDir('guard');
  const script = `import(${JSON.stringify(pathToFileURL(HELPERS).href)}).then((h) => {
    for (let i = 0; i < 25; i++) { const d = h.tempDir('probe'); require('node:fs').writeFileSync(require('node:path').join(d, 'fake-osv.js'), 'x'); }
    h.repo({ 'a.txt': 'a' }); h.tmpProject({});
    ${ending}
  });`;
  const r = spawnSync(process.execPath, ['-e', script], { env: tempIn(root), encoding: 'utf8' });
  const left = fs.readdirSync(root);
  return { left, made: 27, status: r.status, signal: r.signal };
}

test('temp folders made through tempDir are gone when the process ends normally', () => {
  assert.deepEqual(leftAfter('').left, []);
});
test('temp folders are gone when the process throws', () => {
  const r = leftAfter('throw new Error("boom");');
  assert.notEqual(r.status, 0);
  assert.deepEqual(r.left, []);
});
test('temp folders are gone when the process is interrupted', { skip: process.platform === 'win32' && 'POSIX signals' }, () => {
  assert.deepEqual(leftAfter('process.kill(process.pid, "SIGTERM"); setTimeout(() => {}, 5000);').left, []);
});
test('fix worktrees a run puts beside a temp project go with it', () => {
  const root = tempDir('guard3');
  const script = `import(${JSON.stringify(pathToFileURL(HELPERS).href)}).then((h) => { const d = h.tempDir('wt'); const w = require('node:path').join(require('node:path').dirname(d), '.stanch-worktrees', require('node:path').basename(d) + '-S-001'); require('node:fs').mkdirSync(w, { recursive: true }); });`;
  spawnSync(process.execPath, ['-e', script], { env: tempIn(root) });
  assert.deepEqual(fs.readdirSync(path.join(root, '.stanch-worktrees')), []);
});
test('the guard really sees leftovers: a folder made outside the helper stays', () => {
  const root = tempDir('guard2');
  spawnSync(process.execPath, ['-e', `require('node:fs').mkdirSync(require('node:path').join(process.env.TMPDIR, 'stanch-x-1'))`], { env: tempIn(root) });
  assert.equal(fs.readdirSync(root).length, 1);
});

test('no test file makes temp folders itself: only helpers.ts calls the system temp functions', () => {
  const banned = [['os', 'tmpdir('].join('.'), ['mkd', 'temp'].join('')];
  const walk = (d: string): string[] => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? (e.name === 'fixtures' ? [] : walk(path.join(d, e.name))) : e.name.endsWith('.ts') ? [path.join(d, e.name)] : []));
  const offenders = walk(path.join(ROOT, 'test')).filter((f) => path.basename(f) !== 'helpers.ts').filter((f) => { const s = fs.readFileSync(f, 'utf8'); return banned.some((b) => s.includes(b)); });
  assert.deepEqual(offenders.map((f) => path.relative(ROOT, f)), []);
});
