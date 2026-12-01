import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { canonicalPath, isSamePath } from '../src/paths.js';
import { isTopLevel } from '../src/git.js';
import { repo } from './helpers.js';

test('windows paths match across slash style, drive letter case and trailing separators', () => {
  const same = (a: string, b: string): boolean => isSamePath(a, b, path.win32);
  assert.ok(same('D:/a/stanch/stanch', 'D:\\a\\stanch\\stanch'));
  assert.ok(same('d:\\a\\Stanch', 'D:/A/stanch/'));
  assert.ok(!same('D:/a/stanch', 'D:/a/other'));
  assert.ok(!same('C:/a', 'D:/a'));
});

test('posix paths stay case sensitive', () => {
  assert.ok(isSamePath('/work/app/', '/work/app', path.posix));
  assert.ok(!isSamePath('/work/App', '/work/app', path.posix));
});

test('canonicalPath resolves a link and a relative segment to the real folder', () => {
  const real = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-canon-')));
  fs.mkdirSync(path.join(real, 'a'));
  const link = path.join(real, 'link');
  try { fs.symlinkSync(path.join(real, 'a'), link, 'dir'); } catch { return; }
  assert.equal(canonicalPath(path.join(link, '..', 'a')), path.join(real, 'a'));
  assert.equal(canonicalPath(link), path.join(real, 'a'));
});

test('isTopLevel accepts the same repository root spelled through a link or a trailing slash', () => {
  const dir = repo({ 'a.txt': 'x\n' }, { git: true });
  const link = `${dir}-link`;
  try { fs.symlinkSync(dir, link, 'dir'); } catch { return; }
  assert.ok(isTopLevel(dir));
  assert.ok(isTopLevel(`${dir}${path.sep}`));
  assert.ok(isTopLevel(link));
  assert.ok(!isTopLevel(path.join(dir, 'sub')));
});
