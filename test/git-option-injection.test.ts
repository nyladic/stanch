// The findings memory under .stanch can be supplied by the scanned repository, so a stored commit id is untrusted text.
// It must never reach git as an option. `--output=<path>` makes `git diff` write a file, which is the attack shown here.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { renamesSince, currentHead } from '../src/git.js';
import { isObjectId } from '../src/ids.js';
import { open } from '../src/store/index.js';
import { parseFixScope } from '../src/parse.js';
import { existsAtBase } from '../src/fix/scope.js';

const sh = (cwd: string, ...args: string[]): string => {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', ...args], { cwd, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout.trim();
};
function repo(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-gitopt-'));
  sh(d, 'init', '-q');
  fs.writeFileSync(path.join(d, 'a.txt'), 'one\n');
  sh(d, 'add', 'a.txt');
  sh(d, 'commit', '-q', '-m', 'one');
  sh(d, 'mv', 'a.txt', 'b.txt');
  sh(d, 'commit', '-q', '-m', 'rename');
  return d;
}
const outside = (): string => path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-gitopt-out-')), 'planted.txt');

test('a stored head that is an option writes no file and reads no renames', () => {
  const d = repo();
  const target = outside();
  assert.deepEqual(renamesSince(d, `--output=${target}`), {});
  assert.equal(fs.existsSync(target), false);
});

test('the head comes back from the real store the way recordRun reads it, and is still refused', () => {
  const d = repo();
  const target = outside();
  const s = open(d);
  s.syncRun({ complete: true, head: `--output=${target}`, exists: () => true }, [], { files: [] });
  s.close();
  const again = open(d);
  const previous = again.lastRun();
  again.close();
  assert.equal(previous?.head, `--output=${target}`);
  assert.deepEqual(renamesSince(d, previous?.head), {});
  assert.equal(fs.existsSync(target), false);
});

test('other option shapes and short or branch-like values are refused', () => {
  const d = repo();
  for (const bad of ['-p', '--help', '--no-index', 'HEAD', 'HEAD~1', 'main', 'abc1234', '', ' ' + 'a'.repeat(40), 'a'.repeat(39), 'a'.repeat(41), 'a'.repeat(63), 'g'.repeat(40), `${'a'.repeat(40)}\n--output=x`]) {
    assert.equal(isObjectId(bad), false, JSON.stringify(bad));
    assert.deepEqual(renamesSince(d, bad), {}, JSON.stringify(bad));
  }
});

test('a full object id still finds the renames since it', () => {
  const d = repo();
  const first = sh(d, 'rev-parse', 'HEAD~1');
  assert.equal(isObjectId(first), true);
  assert.deepEqual(renamesSince(d, first), { 'a.txt': 'b.txt' });
  assert.equal(isObjectId('a'.repeat(64)), true);
  assert.equal(currentHead(d), sh(d, 'rev-parse', 'HEAD'));
});

test('a fix scope whose base is an option is refused before any git call', () => {
  const target = outside();
  const scope = { version: 1, id: 'S-001', branch: 'stanch/fix-S-001', base: `--output=${target}`, projectDir: '/p', allowedFiles: [], allowedDirs: [], denied: [], deniedExisting: [] };
  assert.throws(() => parseFixScope(scope), /not a full git commit id/);
  assert.doesNotThrow(() => parseFixScope({ ...scope, base: 'b'.repeat(40) }));
  // the helper called straight with a bad base, as a stale caller might, must not write either
  const d = repo();
  existsAtBase(d, `--output=${target}`, 'a.txt');
  assert.equal(fs.existsSync(target), false);
});
