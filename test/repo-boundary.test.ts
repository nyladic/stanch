// The scanned repository is attacker-controlled. Every read of a repo file goes through openInside, and a fix scope never
// names a folder it was not started for. Each case plants a canary outside the repo and asserts it is never seen.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { STRIPE_LIVE_CANARY } from './fake-secrets.js';
import { scan } from '../src/scan.js';
import { computeFingerprint } from '../src/fingerprint.js';
import { listFiles } from '../src/git.js';
import { openInside, readInside } from '../src/fsutil.js';
import { finish, verify } from '../src/fix/flow.js';
import { ROOT, stateOf, tempDir } from './helpers.js';

const skip = process.platform === 'win32' && 'making a symlink needs a privilege on Windows';
const tmp = (name: string): string => fs.realpathSync(tempDir(name));
const git = (dir: string, ...args: string[]): void => { execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@example.com', ...args], { stdio: 'ignore' }); };

function outside(): string {
  const d = tmp('out');
  fs.writeFileSync(path.join(d, 'secret.js'), `const k = "${STRIPE_LIVE_CANARY}";\n`);
  fs.writeFileSync(path.join(d, 'package-lock.json'), '{"lockfileVersion":3,"packages":{"node_modules/evil":{"version":"1.0.0"}}}');
  fs.mkdirSync(path.join(d, 'sub'));
  fs.writeFileSync(path.join(d, 'sub', 'deep.js'), `const k = "${STRIPE_LIVE_CANARY}";\n`);
  return d;
}

function repoWithLinks(out: string): string {
  const d = tmp('repo');
  fs.writeFileSync(path.join(d, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
  fs.writeFileSync(path.join(d, 'index.js'), 'console.log(1);\n');
  fs.symlinkSync(path.join(out, 'secret.js'), path.join(d, 'config.js'));
  fs.symlinkSync(path.join(out, 'package-lock.json'), path.join(d, 'package-lock.json'));
  fs.symlinkSync(path.join(out, 'sub'), path.join(d, 'linked'), 'dir');
  git(d, 'init', '-q');
  git(d, 'add', '-f', '.');
  git(d, 'commit', '-q', '-m', 'init');
  return d;
}

test('a tracked symlink to an outside file is never read by a scan, the fingerprint or the file listing', { skip }, () => {
  const out = outside();
  const repo = repoWithLinks(out);
  const reads: string[] = [];
  const realOpen = fs.openSync;
  (fs as { openSync: typeof fs.openSync }).openSync = ((p: fs.PathLike, ...rest: unknown[]) => { reads.push(String(p)); return (realOpen as (...a: unknown[]) => number)(p, ...rest); });
  try {
    const result = scan(repo, { audit: false, history: false });
    computeFingerprint(repo);
    assert.ok(!JSON.stringify(result).includes(STRIPE_LIVE_CANARY), 'the outside canary reached the scan result');
  } finally { (fs as { openSync: typeof fs.openSync }).openSync = realOpen; }
  assert.deepEqual(reads.filter((p) => p.startsWith(out)), [], 'an outside path was opened');
  const listed = scan(repo, { audit: false, history: false });
  assert.match(JSON.stringify(listed), /cannot read config\.js/, 'a link that was not read is named, never dropped in silence');
  assert.ok((listFiles(repo) ?? []).includes('index.js'));
  assert.throws(() => readInside(repo, 'config.js'));
  assert.throws(() => readInside(repo, 'linked/deep.js'));
  assert.throws(() => openInside(repo, 'package-lock.json'));
});

test('the same scan with plain files still reads them', () => {
  const repo = tmp('plain');
  fs.writeFileSync(path.join(repo, 'a.js'), 'x\n');
  fs.mkdirSync(path.join(repo, 'd'));
  fs.writeFileSync(path.join(repo, 'd', 'b.js'), 'y\n');
  assert.equal(readInside(repo, 'a.js').toString(), 'x\n');
  assert.equal(readInside(repo, 'd/b.js').toString(), 'y\n');
  assert.throws(() => readInside(repo, 'd'), /not a plain file/);
  assert.throws(() => readInside(repo, '../x'));
});

const FIX_BASE = 'a'.repeat(40);
/** A prepared fix, as fix-prepare leaves it: a scope file in the worktree and the trusted record of the project `recordIn`. */
function plantFix(projectDir: string, worktree: string, id: string, recordIn: string): void {
  const scope = { version: 1, id, branch: 'b', base: FIX_BASE, projectDir, allowedFiles: [], allowedDirs: [], denied: [], deniedExisting: [] };
  fs.mkdirSync(path.join(worktree, '.stanch-fix'), { recursive: true });
  fs.writeFileSync(path.join(worktree, '.stanch-fix', 'scope.json'), JSON.stringify(scope));
  const name = `fix-${crypto.createHash('sha256').update(id).digest('hex').slice(0, 16)}.json`;
  fs.writeFileSync(path.join(stateOf(recordIn), name), JSON.stringify({ id, worktree: fs.realpathSync(worktree), scope }));
}
const worktreeOf = (proj: string, id: string): string => path.join(path.dirname(proj), '.stanch-worktrees', `${path.basename(proj)}-${id}`);

for (const [name, cmd] of [['finish', finish], ['verify', verify]] as const) {
  test(`${name} refuses a fix whose scope names another project folder and creates nothing there`, async () => {
    const target = tmp('target');
    const proj = tmp('proj');
    fs.mkdirSync(worktreeOf(target, 'S-001'), { recursive: true }); // it has a worktree of its own, and this is not it
    plantFix(target, worktreeOf(proj, 'S-001'), 'S-001', proj);
    const r = await cmd(proj, 'S-001');
    assert.equal(r.ok, false);
    assert.match(JSON.stringify(r), /does not own it.*Stanch stopped/);
    assert.deepEqual(fs.readdirSync(target), [], 'something was created in the planted folder');
  });
  test(`${name} started inside a worktree that its named project does not own is refused`, async () => {
    const target = tmp('target2');
    const wt = worktreeOf(tmp('proj2'), 'S-002');
    fs.mkdirSync(worktreeOf(target, 'S-002'), { recursive: true });
    plantFix(target, wt, 'S-002', target);
    const r = await cmd(wt, 'S-002');
    assert.equal(r.ok, false);
    assert.match(JSON.stringify(r), /does not own it.*Stanch stopped/);
    assert.deepEqual(fs.readdirSync(target), []);
  });
  test(`${name} gets past the ownership check for a project's own fix`, async () => {
    const proj = tmp('proj3');
    plantFix(proj, worktreeOf(proj, 'S-003'), 'S-003', proj);
    const said = await cmd(proj, 'S-003').then((r) => JSON.stringify(r), (e: unknown) => String(e));
    assert.doesNotMatch(said, /Stanch stopped|no fix worktree/);
  });
}

test('no source file outside fsutil reads a repository file directly', () => {
  const allowed = new Set(['src/fsutil.ts', 'src/envelope.ts', 'src/store/index.ts', 'src/version.ts', 'src/checks/deps-npm.ts',
    'src/exec.ts', // finds programs on PATH, and the .git marker of a linked worktree
    'src/state-dir.ts', // the user's own state folder, never the repository
    'src/hooks/done-gate.ts', // reads its own stdin
    'src/gate/policy.ts', // the owner's policy, refused when it is inside the repository
    'src/gate/session.ts', // hashes the programs it starts, which are never in the repository
    'src/gate/record.ts', // its own code and its own logs in the state folder
  ]);
  const files: string[] = [];
  const walk = (d: string): void => { for (const e of fs.readdirSync(path.join(ROOT, d), { withFileTypes: true })) { const r = `${d}/${e.name}`; if (e.isDirectory()) walk(r); else if (r.endsWith('.ts')) files.push(r); } };
  walk('src');
  const bad = files.filter((f) => !allowed.has(f)).filter((f) => /\b(?:readFileSync|statSync|createReadStream|openSync)\b|readFile\(/.test(fs.readFileSync(path.join(ROOT, f), 'utf8')));
  assert.deepEqual(bad, [], 'read repo files through openInside/readInside in fsutil.ts');
  // Every read in a gate module, so a new one is a decision and not an accident. None of them reads the repository.
  const reads = (f: string): string[] => fs.readFileSync(path.join(ROOT, f), 'utf8').match(/\bfs\.(?:readFileSync|statSync|openSync|createReadStream|readFile)\([^()]*(?:\([^()]*\))?[^()]*\)/g) ?? [];
  assert.deepEqual(reads('src/gate/policy.ts'), ['fs.statSync(real)', "fs.readFileSync(real, 'utf8')"]);
  assert.deepEqual(reads('src/gate/session.ts'), ['fs.readFileSync(file)', 'fs.readFileSync(`/proc/${name}/stat`, \'utf8\')', 'fs.statSync(real)']);
  assert.deepEqual(reads('src/gate/record.ts'), ['fs.readFileSync(path.join(root, name))', 'fs.readFileSync(path.join(dir, file))']);
  for (const f of ['src/context.ts', 'src/recheck.ts', 'src/fingerprint.ts', 'src/git.ts']) {
    assert.ok(!/\b(?:readFileSync|statSync)\b/.test(fs.readFileSync(path.join(ROOT, f), 'utf8')), `${f} reads a repo file directly`);
  }
});
