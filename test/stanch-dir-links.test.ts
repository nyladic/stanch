// The scanned repository is attacker-controlled, so it may commit .stanch as a link. Stanch must never read, rewrite,
// chmod or create anything through such a link, in any command. Every case compares a real folder outside the project.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { BUILT } from './helpers.js';
import { STRIPE_LIVE_CANARY } from './fake-secrets.js';
import { privateFile, writeAtomic, privateDir } from '../src/fsutil.js';
import { writeOutputs } from '../src/scan.js';
import { open } from '../src/store/index.js';
import { sweepStanch } from '../src/envelope.js';

const skip = process.platform === 'win32' && 'making a symlink needs a privilege on Windows';
const bin = path.join(BUILT, 'bin/stanch.js');
const tmp = (name: string): string => fs.mkdtempSync(path.join(os.tmpdir(), `stanch-${name}-`));

/** A stand-in for a folder such as the user's ssh folder: raw secrets, loose modes, a shard-shaped file. */
function outsideFolder(): string {
  const d = tmp('outside');
  fs.writeFileSync(path.join(d, 'notes.txt'), `token ${STRIPE_LIVE_CANARY}\n`, { mode: 0o644 });
  fs.writeFileSync(path.join(d, 'ai-access.json'), JSON.stringify({ key: STRIPE_LIVE_CANARY }), { mode: 0o644 });
  fs.writeFileSync(path.join(d, 'verify-S-001.json'), JSON.stringify({ k: STRIPE_LIVE_CANARY }), { mode: 0o644 });
  fs.mkdirSync(path.join(d, 'sub'), { mode: 0o755 });
  fs.writeFileSync(path.join(d, 'sub', 'deep.txt'), `x ${STRIPE_LIVE_CANARY}\n`, { mode: 0o644 });
  return d;
}
type Snap = Record<string, string>;
function snapshot(dir: string, rel = ''): Snap {
  const out: Snap = {};
  for (const e of fs.readdirSync(path.join(dir, rel), { withFileTypes: true })) {
    const r = path.join(rel, e.name);
    const st = fs.lstatSync(path.join(dir, r));
    if (e.isDirectory()) { out[r] = `dir ${(st.mode & 0o777).toString(8)}`; Object.assign(out, snapshot(dir, r)); }
    else out[r] = `file ${(st.mode & 0o777).toString(8)} ${fs.readFileSync(path.join(dir, r), 'utf8')}`;
  }
  return out;
}
function project(): string {
  const d = tmp('proj');
  fs.writeFileSync(path.join(d, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
  fs.writeFileSync(path.join(d, 'index.js'), 'console.log(1);\n');
  return d;
}
const run = (args: string[]) => spawnSync('node', [bin, ...args], { encoding: 'utf8' });

const COMMANDS: string[][] = [
  ['scan', '--no-audit', '--no-history'],
  ['report'],
  ['status'],
  ['shards'],
  ['progress', '.', 'done', '1'],
  ['checklist', '--pass=access'],
  ['reported', '--pass=access'],
];

for (const cmd of COMMANDS) {
  test(`stanch ${cmd[0]} refuses a .stanch link and leaves the target untouched`, { skip }, () => {
    const outside = outsideFolder();
    const before = snapshot(outside);
    const proj = project();
    fs.symlinkSync(outside, path.join(proj, '.stanch'), 'dir');
    const args = cmd[0] === 'progress' ? [cmd[0], proj, ...cmd.slice(2)] : [cmd[0] ?? '', proj, ...cmd.slice(1)];
    const r = run(args);
    assert.notEqual(r.status, 0, r.stdout);
    assert.match(r.stdout + r.stderr, /\.stanch is a link/);
    assert.deepEqual(snapshot(outside), before);
  });
}

test('a link inside .stanch to a folder or a file is refused and leaves the target untouched', { skip }, () => {
  for (const kind of ['folder', 'file'] as const) {
    const outside = outsideFolder();
    const before = snapshot(outside);
    const proj = project();
    fs.mkdirSync(path.join(proj, '.stanch'));
    if (kind === 'folder') fs.symlinkSync(outside, path.join(proj, '.stanch', 'sub'), 'dir');
    else fs.symlinkSync(path.join(outside, 'notes.txt'), path.join(proj, '.stanch', 'scan.json'));
    for (const cmd of [['scan', proj, '--no-audit', '--no-history'], ['status', proj], ['report', proj]]) {
      const r = run(cmd);
      assert.notEqual(r.status, 0, `${kind} ${cmd[0]}`);
      assert.match(r.stdout + r.stderr, /is a link/);
    }
    assert.deepEqual(snapshot(outside), before);
  }
});

test('.stanch that is a plain file is refused', () => {
  const proj = project();
  fs.writeFileSync(path.join(proj, '.stanch'), 'x');
  const r = run(['scan', proj, '--no-audit', '--no-history']);
  assert.notEqual(r.status, 0);
  assert.match(r.stdout + r.stderr, /not a real folder/);
  assert.equal(fs.readFileSync(path.join(proj, '.stanch'), 'utf8'), 'x');
});

test('the write helpers never follow a link at the target', { skip }, () => {
  const outside = outsideFolder();
  const before = snapshot(outside);
  const proj = project();
  fs.mkdirSync(path.join(proj, '.stanch'));
  const target = path.join(outside, 'notes.txt');
  const link = path.join(proj, '.stanch', 'report.md');
  fs.symlinkSync(target, link);
  assert.throws(() => { privateFile(link, 'new'); }, /is a link/);
  assert.throws(() => { writeAtomic(link, 'new'); }, /is a link/);
  assert.throws(() => { open(proj); }, /is a link/);
  assert.throws(() => { sweepStanch(proj); }, /is a link/);
  assert.deepEqual(snapshot(outside), before);
});

test('library writers refuse a linked .stanch folder', { skip }, () => {
  const outside = outsideFolder();
  const before = snapshot(outside);
  const proj = project();
  fs.symlinkSync(outside, path.join(proj, '.stanch'), 'dir');
  assert.throws(() => { privateDir(path.join(proj, '.stanch')); }, /is a link/);
  assert.throws(() => { writeOutputs(proj, { scan: {} as never, map: {} as never }); }, /is a link/);
  assert.throws(() => { open(proj, { readonly: true }); }, /is a link/);
  assert.deepEqual(snapshot(outside), before);
});

test('a normal .stanch folder still works', () => {
  const proj = project();
  const r = run(['scan', proj, '--no-audit', '--no-history']);
  assert.equal(r.status, 0, r.stderr);
  assert.ok(fs.existsSync(path.join(proj, '.stanch', 'scan.json')));
  const again = run(['scan', proj, '--no-audit', '--no-history']);
  assert.equal(again.status, 0, again.stderr);
});

test('a hard-linked file in .stanch is refused and the other name is untouched', { skip }, () => {
  const outside = outsideFolder();
  const proj = project();
  fs.mkdirSync(path.join(proj, '.stanch'));
  fs.linkSync(path.join(outside, 'notes.txt'), path.join(proj, '.stanch', 'report.md'));
  const before = snapshot(outside);
  assert.throws(() => { privateFile(path.join(proj, '.stanch', 'report.md'), 'new'); }, /hard link/);
  const r = run(['status', proj]);
  assert.notEqual(r.status, 0);
  assert.match(r.stdout + r.stderr, /hard link/);
  assert.deepEqual(snapshot(outside), before);
});

test('a linked .stanch/.gitignore is refused before it is read', { skip }, () => {
  const outside = outsideFolder();
  fs.writeFileSync(path.join(outside, 'ignore'), '*\n');
  const proj = project();
  fs.mkdirSync(path.join(proj, '.stanch'));
  fs.symlinkSync(path.join(outside, 'ignore'), path.join(proj, '.stanch', '.gitignore'));
  assert.throws(() => { privateDir(path.join(proj, '.stanch')); }, /is a link/);
});

test('harden refuses a tree holding a hard link, a link or a folder link, and changes no mode anywhere', { skip }, async () => {
  const { harden } = await import('../src/fsutil.js');
  const kinds: Record<string, (fix: string, outside: string) => void> = {
    'hard link': (fix, outside) => { fs.linkSync(path.join(outside, 'notes.txt'), path.join(fix, 'extra.txt')); },
    'nested hard link': (fix, outside) => { fs.mkdirSync(path.join(fix, 'a')); fs.linkSync(path.join(outside, 'notes.txt'), path.join(fix, 'a', 'extra.txt')); },
    'file link': (fix, outside) => { fs.symlinkSync(path.join(outside, 'notes.txt'), path.join(fix, 'extra.txt')); },
    'folder link': (fix, outside) => { fs.symlinkSync(outside, path.join(fix, 'sub'), 'dir'); },
  };
  for (const [name, plant] of Object.entries(kinds)) {
    const outside = outsideFolder();
    const proj = project();
    const fix = path.join(proj, '.stanch-fix');
    fs.mkdirSync(fix, { mode: 0o755 });
    fs.writeFileSync(path.join(fix, 'result.json'), '{}', { mode: 0o644 });
    plant(fix, outside);
    const before = snapshot(outside);
    assert.throws(() => { harden(fix); }, Error, name);
    assert.deepEqual(snapshot(outside), before, `${name}: the outside folder changed`);
    assert.equal(fs.statSync(path.join(fix, 'result.json')).mode & 0o777, 0o644, `${name}: a mode was changed before the refusal`);
  }
});

test('openInside and recheck hashing refuse a ../, an absolute and a link-out path from a carried file', { skip }, async () => {
  const { isFileInside } = await import('../src/fsutil.js');
  const { hashFiles, windowHash } = await import('../src/recheck.js');
  const outside = outsideFolder();
  const proj = project();
  fs.writeFileSync(path.join(proj, 'ok.txt'), 'in\n');
  fs.symlinkSync(path.join(outside, 'notes.txt'), path.join(proj, 'out-file'));
  fs.symlinkSync(outside, path.join(proj, 'out-dir'), 'dir');
  const bad = [`../${path.basename(outside)}/notes.txt`, path.join(outside, 'notes.txt'), 'out-file', 'out-dir/notes.txt', 'a/../../x', ''];
  for (const rel of bad) {
    assert.equal(isFileInside(proj, rel), false, rel);
    assert.deepEqual(hashFiles(proj, [rel]), {}, rel);
    assert.equal(windowHash(proj, rel, 1), null, rel);
  }
  assert.ok(isFileInside(proj, 'ok.txt'));
  assert.equal(Object.keys(hashFiles(proj, ['ok.txt', 'missing.txt'])).join(), 'ok.txt');
  assert.ok(windowHash(proj, 'ok.txt', 1));
});

test('harden changes modes through the checked descriptors and still tightens a plain tree', { skip: skip || process.platform === 'win32' }, async () => {
  const { harden } = await import('../src/fsutil.js');
  const proj = project();
  const fix = path.join(proj, '.stanch-fix');
  fs.mkdirSync(path.join(fix, 'a'), { recursive: true, mode: 0o755 });
  fs.writeFileSync(path.join(fix, 'a', 'r.json'), '{}', { mode: 0o644 });
  harden(fix);
  assert.equal(fs.statSync(path.join(fix, 'a', 'r.json')).mode & 0o777, 0o600);
  assert.equal(fs.statSync(path.join(fix, 'a')).mode & 0o777, 0o700);
  assert.equal(fs.statSync(fix).mode & 0o777, 0o700);
});
