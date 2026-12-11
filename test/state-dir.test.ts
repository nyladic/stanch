import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { stateDir } from '../src/state-dir.js';
import { repo, ROOT, tempDir } from './helpers.js';

const posixOnly = process.platform === 'win32' && 'uses links and Unix file modes';

const tmp = (): string => fs.realpathSync(tempDir('sd'));
function withBase<T>(base: string | undefined, fn: () => T): T {
  const old = process.env['STANCH_STATE_DIR'];
  if (base === undefined) delete process.env['STANCH_STATE_DIR']; else process.env['STANCH_STATE_DIR'] = base;
  try { return fn(); } finally { if (old === undefined) delete process.env['STANCH_STATE_DIR']; else process.env['STANCH_STATE_DIR'] = old; }
}

test('state folder: it is made private and sits outside the project', () => {
  const dir = repo({ 'a.ts': 'export const a = 1;\n' });
  const s = stateDir(dir);
  assert.ok(path.relative(fs.realpathSync(dir), s).startsWith('..'));
  if (process.platform !== 'win32') assert.equal(fs.statSync(s).mode & 0o777, 0o700);
});
test('real paths are read one way, so a Windows short name such as RUNNER~1 never looks like another folder', () => {
  const walk = (d: string): string[] => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
  const offenders = walk(path.join(ROOT, 'src')).filter((file) => fs.readFileSync(file, 'utf8').includes('realpathSync('));
  assert.deepEqual(offenders, [], 'use canonicalPath, which calls realpathSync.native');
});
test('state folder: a base inside the project is refused', () => {
  const dir = repo({ 'a.ts': 'export const a = 1;\n' });
  assert.throws(() => withBase(path.join(dir, 'st'), () => stateDir(dir)), /inside the project/);
});
test('state folder: a base that is a link into the project is refused', { skip: posixOnly }, () => {
  const dir = repo({ 'a.ts': 'export const a = 1;\n' });
  const link = path.join(tmp(), 'link');
  fs.symlinkSync(dir, link);
  assert.throws(() => withBase(link, () => stateDir(dir)), /link/);
});
test('state folder: a relative base is refused', () => {
  const dir = repo({ 'a.ts': 'export const a = 1;\n' });
  assert.throws(() => withBase('rel/state', () => stateDir(dir)), /absolute/);
});
test('state folder: the project folder inside the base being a link is refused', { skip: posixOnly }, () => {
  const dir = repo({ 'a.ts': 'export const a = 1;\n' });
  const base = tmp();
  const folder = withBase(base, () => stateDir(dir));
  fs.rmSync(folder, { recursive: true });
  const target = tmp();
  fs.chmodSync(target, 0o755);
  fs.symlinkSync(target, folder);
  assert.throws(() => withBase(base, () => stateDir(dir)), /link/);
  assert.equal(fs.statSync(target).mode & 0o777, 0o755, 'the folder behind the link was changed');
});
