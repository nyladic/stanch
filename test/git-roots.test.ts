import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { untrustedRoots } from '../src/exec.js';

function withGitFile(gitdir: string, check: (sub: string, parent: string) => void): void {
  const parent = fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-roots-'));
  try {
    const sub = path.join(parent, 'libs', 'x');
    fs.mkdirSync(sub, { recursive: true });
    fs.writeFileSync(path.join(sub, '.git'), `gitdir: ${gitdir}\n`);
    check(sub, parent);
  } finally {
    fs.rmSync(parent, { recursive: true, force: true });
  }
}

test('untrustedRoots: a plain repository is only itself', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-roots-'));
  try {
    fs.mkdirSync(path.join(dir, '.git'));
    assert.deepEqual([...untrustedRoots(dir)], [dir]);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('untrustedRoots: a linked worktree also distrusts the main repository', () => {
  withGitFile('../../.git/worktrees/x', (sub, parent) => { assert.deepEqual([...untrustedRoots(sub)], [sub, path.resolve(parent)]); });
});

test('untrustedRoots: a submodule also distrusts its parent repository', () => {
  withGitFile('../../.git/modules/libs/x', (sub, parent) => { assert.deepEqual([...untrustedRoots(sub)], [sub, path.resolve(parent)]); });
});

test('untrustedRoots: a worktree of a submodule distrusts the outermost parent', () => {
  withGitFile('../../.git/modules/libs/x/worktrees/w', (sub, parent) => { assert.deepEqual([...untrustedRoots(sub)], [sub, path.resolve(parent)]); });
});
