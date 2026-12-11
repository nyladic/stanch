import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { tempDir } from './helpers.js';
import { ownerFromGitdir, untrustedRoots } from '../src/exec.js';

function withGitFile(gitdir: string, check: (sub: string, parent: string) => void): void {
  const parent = tempDir('roots');
  try {
    const sub = path.join(parent, 'libs', 'x');
    fs.mkdirSync(sub, { recursive: true });
    fs.writeFileSync(path.join(sub, '.git'), `gitdir: ${gitdir}\n`);
    check(sub, parent);
  } finally {
    fs.rmSync(parent, { recursive: true, force: true });
  }
}

test('untrustedRoots: the owner is found on Windows, where git writes forward slashes', () => {
  for (const target of ['../../.git/worktrees/x', '..\\..\\.git\\worktrees\\x', '../../.git/modules/libs/x/worktrees/w']) assert.equal(ownerFromGitdir('C:\\w\\libs\\x', target, path.win32), 'C:\\w', target);
  assert.equal(ownerFromGitdir('C:\\w\\libs\\x', 'D:/main/.git/worktrees/x', path.win32), 'D:\\main');
  assert.equal(ownerFromGitdir('/w/x', '/main\\.git\\worktrees\\x', path.posix), null, 'a backslash is part of a name on POSIX');
});

test('untrustedRoots: a plain repository is only itself', () => {
  const dir = tempDir('roots');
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
