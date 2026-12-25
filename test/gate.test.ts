// `stanch gate`, run as the real command on small made-up repositories. The contract is the plan agreed on 11 December 2026.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { gate } from '../bin/gate.js';
import { AREAS, OTHER_AREAS, REQUIRED_AREAS } from '../src/gate/areas.js';
import { judge } from '../src/gate/gate.js';
import { Evidence, gateIdentity, verifyRecord } from '../src/gate/record.js';
import { CleanupFailed, Session } from '../src/gate/session.js';
import { GITHUB_FINE_CANARY, GITHUB_PAT_CANARY, STRIPE_LIVE_CANARY } from './fake-secrets.js';
import { BUILT, linkFolder, repo, tempDir, type Raw } from './helpers.js';

const onLinux = { skip: process.platform !== 'linux' && 'stanch gate runs on Linux only' };
const STANCH = path.join(BUILT, 'bin', 'stanch.js');
const CHECK_JS = `const fs = require('fs');
if (fs.readFileSync('value.txt', 'utf8') !== 'good\\n') { console.log('BROKEN value'); process.exit(1); }
console.log('fine');
`;
const PATCH = `diff --git a/value.txt b/value.txt
--- a/value.txt
+++ b/value.txt
@@ -1 +1 @@
-good
+bad
`;
const FILES = { 'check.js': CHECK_JS, 'value.txt': 'good\n' };
const COVERED = AREAS.filter((area) => area !== 'evidence' && area !== 'release-gate');
const REVIEW_LATER = { area: 'release-gate', reason: 'Read by hand.', until: '2999-01-01' };
const check = (o: Raw = {}): Raw => ({ id: 'value', areas: COVERED, method: 'static', run: ['node', 'check.js'], timeoutSeconds: 30, limits: 'Only value.txt.', canary: { patch: 'value.patch', expect: 'BROKEN value' }, ...o });
const policyOf = (o: Raw = {}): Raw => ({ version: 1, project: 'shop', checks: [check()], accepted: [REVIEW_LATER], ...o });
/** A check that is a small script. It passes the canary rule by failing on the planted value like any other. */
const script = (code: string, o: Raw = {}): Raw => check({ run: ['node', '-e', `${code}\nif (require('fs').readFileSync('value.txt', 'utf8') !== 'good\\n') { console.log('BROKEN value'); process.exitCode = 1; }`], ...o });

interface Done { status: number | null; out: string; err: string; all: string; state: string; temp: string; record: Raw; run: string }
interface Extra { env?: Record<string, string>; files?: Record<string, string>; at?: string }

const ownerFolder = (policy: Raw, files: Record<string, string> = {}): string => {
  const dir = tempDir('owner');
  for (const [name, content] of Object.entries({ 'value.patch': PATCH, ...files })) fs.writeFileSync(path.join(dir, name), content);
  fs.writeFileSync(path.join(dir, 'policy.json'), typeof policy === 'string' ? policy : JSON.stringify(policy));
  return path.join(dir, 'policy.json');
};
const runFolders = (state: string): string[] => fs.existsSync(state) ? fs.readdirSync(state).flatMap((project) => { const dir = path.join(state, project, 'gate'); return fs.existsSync(dir) ? fs.readdirSync(dir).map((name) => path.join(dir, name)) : []; }) : [];

function run(dir: string, policy: Raw, { env = {}, files = {}, at }: Extra = {}): Done {
  const state = tempDir('gate-state'); const temp = tempDir('gate-tmp');
  const r = spawnSync(process.execPath, [STANCH, 'gate', dir, '--policy', at ?? ownerFolder(policy, files)], { encoding: 'utf8', env: { ...process.env, STANCH_STATE_DIR: state, TMPDIR: temp, ...env }, timeout: 120_000 });
  const done = runFolders(state);
  const record = done.length === 1 ? JSON.parse(fs.readFileSync(path.join(done[0]!, 'record.json'), 'utf8')) : null;
  assert.deepEqual(fs.readdirSync(temp), [], 'the scratch folder is gone');
  return { status: r.status, out: r.stdout, err: r.stderr, all: r.stdout + r.stderr, state, temp, record, run: done[0] ?? '' };
}
const shop = (files: Record<string, string> = {}): string => repo({ ...FILES, ...files }, { git: true });
const areaOf = (done: Done, area: string): Raw => done.record.areas.find((state: Raw) => state.area === area);
const refused = (done: Done, why: RegExp): void => { assert.equal(done.status, 3, done.all); assert.match(done.err.replace(/\s+/g, ' '), why); assert.deepEqual(runFolders(done.state), [], 'nothing was recorded'); };

test('1 everything passes: exit 0, and all twenty areas appear once', onLinux, () => {
  const done = run(shop(), policyOf());
  assert.equal(done.status, 0, done.all);
  assert.equal(AREAS.length, 20);
  for (const area of AREAS) assert.equal(done.out.split('\n').filter((line) => line.split(/\s+/)[0] === area && !line.includes('Read by hand')).length, 1, area);
  assert.deepEqual(done.record.areas.map((state: Raw) => state.area), [...AREAS]);
  assert.equal(done.record.result, 'passed');
  assert.equal(done.record.checks[0].canary.noticed, true);
  assert.equal(areaOf(done, 'release-gate').status, 'not checked', 'accepting it never changes what it is');
  assert.match(done.out, /release-gate +not checked, accepted\./);
  assert.match(done.out, /Only value\.txt\./, 'what a passed check leaves out is shown');
});

test('1 the same without the acceptance is incomplete', onLinux, () => {
  const done = run(shop(), policyOf({ accepted: [] }));
  assert.equal(done.status, 2, done.all);
  assert.match(done.out, /Incomplete\. 1 required area not checked\./);
});

test('2 a required check fails: exit 1, named, with a log that exists', onLinux, () => {
  const done = run(shop({ 'value.txt': 'bad\n' }), policyOf());
  assert.equal(done.status, 1, done.all);
  assert.match(done.out, /value failed with exit code 1\./);
  const log = /\/\S+value\.log/.exec(done.out)![0];
  assert.match(fs.readFileSync(log, 'utf8'), /BROKEN value/);
});

test('3 only an area that is not required fails: exit 0, and it is shown and recorded', onLinux, () => {
  const done = run(shop(), policyOf({ checks: [check({ areas: COVERED.filter((area) => REQUIRED_AREAS.some((name) => name === area)) }), check({ id: 'slow', areas: [...OTHER_AREAS], run: ['node', '-e', 'process.exit(4)'] })] }));
  assert.equal(done.status, 0, done.all);
  assert.match(done.out, /performance +failed\. slow failed with exit code 4\./);
  assert.equal(areaOf(done, 'performance').status, 'failed');
});

test('4 the program is missing: not checked, exit 2', onLinux, () => {
  const done = run(shop(), policyOf({ checks: [check({ run: ['no-such-program-here'] })] }));
  assert.equal(done.status, 2, done.all);
  assert.match(done.out, /could not start, because no-such-program-here was not found/);
});

const TREE = `const { spawn } = require('child_process'); const fs = require('fs');
const stubborn = "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000)";
const child = spawn(process.execPath, ['-e', "const c = require('child_process').spawn(process.execPath, ['-e', " + JSON.stringify(stubborn) + "], { stdio: 'ignore' }); require('fs').writeFileSync(process.env.MARK, String(c.pid)); setInterval(() => {}, 1000)"], { stdio: 'ignore' });
`;
const mark = (): string => path.join(tempDir('mark'), 'pid');
const alive = (pid: number): boolean => { try { process.kill(pid, 0); return !/^State:\s+Z/m.test(fs.readFileSync(`/proc/${pid}/status`, 'utf8')); } catch { return false; } };

test('5 a check past its time is not checked, and its children are gone, even one that ignores the request', onLinux, () => {
  const MARK = mark();
  const done = run(shop(), policyOf({ env: { MARK }, checks: [check({ run: ['node', '-e', `${TREE} setInterval(() => {}, 1000)`], timeoutSeconds: 2 })] }));
  assert.equal(done.status, 2, done.all);
  assert.match(done.out, /did not finish in 2 seconds/);
  assert.equal(alive(Number(fs.readFileSync(MARK, 'utf8'))), false);
});

test('5 a check that ends and leaves a child running is not checked, and the child is gone', onLinux, () => {
  const MARK = mark();
  const done = run(shop(), policyOf({ env: { MARK }, checks: [check({ run: ['node', '-e', `${TREE} child.unref(); const wait = setInterval(() => { if (fs.existsSync(process.env.MARK)) clearInterval(wait); }, 20)`] })] }));
  assert.equal(done.status, 2, done.all);
  assert.match(done.out, /left processes running/);
  assert.equal(alive(Number(fs.readFileSync(MARK, 'utf8'))), false);
});

test('5 a program that cannot be stopped ends the whole run', onLinux, async () => {
  const session = new Session([], {});
  const kill = process.kill.bind(process);
  let group = 0;
  // Requests to the group are lost, so the program goes on.
  process.kill = (pid: number, signal?: string | number) => { if (pid >= 0) return kill(pid, signal); group = pid; return true; };
  try { await assert.rejects(session.run(['node', '-e', 'setInterval(() => {}, 1000)'], session.scratch, 1), CleanupFailed); } finally { process.kill = kill; if (group !== 0) kill(group, 'SIGKILL'); session.close(); }
});

test('5 ended processes that nobody collected do not count, and a new one that starts while they are read does', onLinux, async () => {
  const real = { kill: process.kill.bind(process), readdir: fs.readdirSync, read: fs.readFileSync };
  const look = async (scans: string[][]): Promise<string> => {
    const session = new Session([], {});
    let group = 0; let scan = -1;
    process.kill = (pid: number, signal?: string | number) => { if (pid >= 0) return real.kill(pid, signal); group = -pid; return true; };
    fs.readdirSync = ((dir: string, ...rest: Raw[]) => { if (dir !== '/proc') return (real.readdir as Raw)(dir, ...rest); scan += 1; return (scans[Math.min(scan, scans.length - 1)] ?? []).map((entry) => entry.split(':')[0]); }) as Raw;
    fs.readFileSync = ((file: string, ...rest: Raw[]) => { const name = /^\/proc\/(\d+)\/stat$/.exec(file)?.[1]; if (name === undefined) return (real.read as Raw)(file, ...rest); const state = scans[Math.min(scan, scans.length - 1)]!.find((entry) => entry.startsWith(`${name}:`))!.split(':')[1]; if (state === 'gone') throw new Error('ENOENT'); return `${name} (a) b) ${state} 1 ${group} 0`; }) as Raw;
    try { return (await session.run(['node', '-e', '0'], session.scratch, 10)).ended.kind; } catch (cause) { return cause instanceof CleanupFailed ? 'cleanup failed' : String(cause); } finally { process.kill = real.kill; fs.readdirSync = real.readdir; fs.readFileSync = real.read; session.close(); }
  };
  assert.equal(await look([['900001:Z']]), 'exit');
  assert.equal(await look([['900001:Z'], ['900001:Z', '900002:S']]), 'cleanup failed', 'a child that the first look missed');
  assert.equal(await look([['900001:Z'], ['900002:Z'], ['900003:Z'], ['900004:S']]), 'cleanup failed', 'one after another');
  assert.equal(await look([['900001:Z', '900002:gone'], ['900001:Z', '900003:gone'], ['900001:Z', '900004:gone'], ['900001:Z', '900005:S']]), 'cleanup failed', 'one after another, each collected before it is read');
  assert.equal(await look([['900001:Z', '900002:gone'], ['900001:Z', '900003:gone'], ['900001:Z', '900004:gone']]), 'cleanup failed');
  assert.equal(await look([['900001:Z', '900002:gone'], ['900001:Z']]), 'exit', 'something else on the computer ended');
  assert.equal(await look([[]]), 'cleanup failed', 'the system says it is there and the list shows nothing');
});

test('6 a required area with no check is not checked, exit 2', onLinux, () => {
  const done = run(shop(), policyOf({ checks: [check({ areas: COVERED.filter((area) => area !== 'database') })] }));
  assert.equal(done.status, 2, done.all);
  assert.match(done.out, /database +not checked\. No check covers it\./);
});

test('6 an area that does not apply is shown with its reason and does not block', onLinux, () => {
  const done = run(shop(), policyOf({ checks: [check({ areas: COVERED.filter((area) => area !== 'database') })], notApplicable: [{ area: 'database', reason: 'It keeps none.' }] }));
  assert.equal(done.status, 0, done.all);
  assert.match(done.out, /database +not applicable\. It keeps none\./);
});

test('7 an acceptance counts through its own day in UTC and not after', onLinux, () => {
  const day = (ms: number): string => new Date(Date.now() + ms).toISOString().slice(0, 10);
  for (const [until, status] of [[day(0), 0], [day(86_400_000), 0], [day(-86_400_000), 2]] as const) {
    const done = run(shop(), policyOf({ accepted: [{ ...REVIEW_LATER, until }] }));
    assert.equal(done.status, status, `${until} ${done.all}`);
    assert.equal(areaOf(done, 'release-gate').status, 'not checked');
  }
});

test('8 an acceptance never excuses a failure', onLinux, () => {
  const done = run(shop({ 'value.txt': 'bad\n' }), policyOf({ accepted: [REVIEW_LATER, ...COVERED.map((area) => ({ area, reason: 'x', until: '2999-01-01' }))] }));
  assert.equal(done.status, 1, done.all);
});

test('9 a policy with a mistake in it is refused, and nothing runs', onLinux, () => {
  const MARK = mark();
  const touch = ['node', '-e', `require('fs').writeFileSync(${JSON.stringify(MARK)}, 'ran')`];
  const bad: [Raw, RegExp][] = [
    [policyOf({ surprise: 1 }), /unknown key surprise/],
    [policyOf({ version: 2 }), /version must be 1/],
    [policyOf({ checks: [check({ extra: true })] }), /unknown key extra/],
    [policyOf({ checks: [check({ areas: ['everything'] })] }), /unknown area everything/],
    [policyOf({ checks: [check({ areas: [] })] }), /at least one area/],
    [policyOf({ checks: [check(), check()] }), /value is listed twice/],
    [policyOf({ checks: [check({ areas: ['runtime', 'runtime'] })] }), /runtime is listed twice/],
    [policyOf({ checks: [check({ areas: ['release-gate'] })] }), /the gate decides itself/],
    [policyOf({ checks: [check({ areas: ['evidence'] })] }), /the gate decides itself/],
    [policyOf({ notApplicable: [{ area: 'evidence', reason: 'x' }] }), /the gate decides itself/],
    [policyOf({ notApplicable: [{ area: 'database', reason: 'x' }] }), /not applicable and is also checked/],
    [policyOf({ accepted: [REVIEW_LATER, REVIEW_LATER] }), /release-gate is listed twice/],
    [policyOf({ accepted: [{ ...REVIEW_LATER, until: '2026-02-30' }] }), /real date/],
    [policyOf({ accepted: [{ ...REVIEW_LATER, until: 'soon' }] }), /real date/],
    [policyOf({ accepted: [{ ...REVIEW_LATER, reason: ' ' }] }), /not empty/],
    [policyOf({ env: { HOME: '/x' } }), /sets HOME/],
    [policyOf({ env: { path: '/x' } }), /sets path/],
    [policyOf({ env: { GIT_DIR: '/x' } }), /sets GIT_DIR/],
    [policyOf({ env: { N: 1 } }), /must be text/],
    [policyOf({ checks: [check({ run: 'node check.js' })] }), /must be a list/],
    [policyOf({ checks: [check({ run: [] })] }), /must name a program/],
    [policyOf({ checks: [check({ run: ['./check.js'] })] }), /bare name or an absolute path/],
    [policyOf({ checks: [check({ timeoutSeconds: 0 })] }), /number of seconds/],
    [policyOf({ checks: [check({ mustMatch: '(' })] }), /not a valid pattern/],
    [policyOf({ checks: [check({ method: 'runtime' })] }), /needs mustMatch and tests/],
    [policyOf({ checks: [check({ method: 'guess' })] }), /static or runtime/],
    [policyOf({ checks: [check({ canary: { patch: 'none.patch', expect: 'x' } })] }), /none\.patch was not found/],
    ['not json', /not valid JSON/],
  ];
  for (const [policy, why] of bad) {
    const spelled = typeof policy === 'string' ? policy : { ...policy, prepare: [{ run: touch, timeoutSeconds: 5 }] };
    refused(run(shop(), spelled), why);
  }
  assert.equal(fs.existsSync(MARK), false, 'no preparation ran');
});

test('9 a policy, patch or program from the repository is refused', onLinux, () => {
  const inside = shop({ 'policy.json': JSON.stringify(policyOf()), 'value.patch': PATCH });
  refused(run(inside, null, { at: path.join(inside, 'policy.json') }), /inside the\s+repository/);
  const link = path.join(tempDir('links'), 'in');
  linkFolder(inside, link);
  refused(run(inside, null, { at: path.join(link, 'policy.json') }), /inside the\s+repository/);
  refused(run(inside, policyOf({ checks: [check({ canary: { patch: path.join(inside, 'value.patch'), expect: 'x' } })] })), /inside the\s+repository/);
  refused(run(inside, policyOf({ checks: [check({ run: [path.join(inside, 'check.js')] })] })), /inside the\s+repository/);
  refused(run(inside, policyOf({ checks: [check({ toolVersion: [path.join(inside, 'check.js')] })] })), /inside the\s+repository/);
  const open = ownerFolder(policyOf());
  fs.chmodSync(open, 0o666);
  refused(run(shop(), null, { at: open }), /Every user may write/);
});

test('9 the repository that owns a linked worktree counts as the repository', onLinux, () => {
  const main = shop({ 'policy.json': JSON.stringify(policyOf()) });
  const tree = path.join(tempDir('tree'), 'wt');
  execFileSync('git', ['worktree', 'add', '-q', '--detach', tree], { cwd: main });
  refused(run(tree, null, { at: path.join(main, 'policy.json') }), /inside the\s+repository/);
  assert.equal(run(tree, policyOf()).status, 0, 'and a worktree can be checked');
});

test('9 a wrong call is refused with how to call it', onLinux, () => {
  for (const args of [[], ['.'], ['--policy', 'x'], ['.', '--policy'], ['.', '--wat'], ['a', 'b', '--policy', 'x']]) {
    const r = spawnSync(process.execPath, [STANCH, 'gate', ...args], { encoding: 'utf8' });
    assert.equal(r.status, 3, args.join(' '));
    assert.match(r.stderr.replace(/\s+/g, ' '), /stanch gate <dir> --policy FILE/); // unwrapped first: a long temp path makes the message wrap
  }
});

test('10 anything uncommitted, or a folder that is not the top of a repository, is refused', onLinux, () => {
  const untracked = shop(); fs.writeFileSync(path.join(untracked, 'new.txt'), 'x');
  const unstaged = shop(); fs.writeFileSync(path.join(unstaged, 'value.txt'), 'changed\n');
  const staged = shop(); fs.writeFileSync(path.join(staged, 'value.txt'), 'changed\n'); execFileSync('git', ['add', '.'], { cwd: staged });
  for (const dir of [untracked, unstaged, staged]) refused(run(dir, policyOf()), /not committed/);
  refused(run(repo(FILES), policyOf()), /not the top folder of\s+a\s+git\s+repository/);
  const sub = shop({ 'deep/a.txt': 'x' });
  refused(run(path.join(sub, 'deep'), policyOf()), /not the top folder of\s+a\s+git\s+repository/);
});

test('10 an ignored file may exist and no check sees it', onLinux, () => {
  const dir = shop({ '.gitignore': 'local.txt\n' }); fs.writeFileSync(path.join(dir, 'local.txt'), 'x');
  const done = run(dir, policyOf({ checks: [script("if (require('fs').existsSync('local.txt')) { console.log('SAW IT'); process.exit(9); }")] }));
  assert.equal(done.status, 0, done.all);
});

test('10 a repository whose git settings start programs is refused, and they are not started', onLinux, () => {
  const MARK = mark();
  const touch = `touch ${MARK}; cat`;
  for (const [key, why] of [['filter.x.clean', /starts programs/], ['filter.x.smudge', /starts programs/], ['filter.x.process', /starts programs/], ['include.path', null]] as const) {
    const dir = shop({ '.gitattributes': 'value.txt filter=x\n' });
    if (why === null) { const other = path.join(tempDir('inc'), 'more'); fs.writeFileSync(other, `[filter "x"]\n\tclean = ${touch.replace(';', ' &&')}\n`); execFileSync('git', ['config', key, other], { cwd: dir }); } else execFileSync('git', ['config', key, touch], { cwd: dir });
    fs.utimesSync(path.join(dir, 'value.txt'), 1, 1); // so git has to read the file again
    refused(run(dir, policyOf()), /starts programs/);
  }
  const late = shop({ '.gitattributes': 'value.txt filter=x\n' });
  refused(run(late, policyOf({ prepare: [{ run: ['git', 'config', 'filter.x.clean', touch], timeoutSeconds: 10 }] })), /starts programs/);
  const hooks = shop(); const planted = path.join(tempDir('hooks'), 'h'); fs.mkdirSync(planted);
  for (const name of ['post-index-change', 'post-checkout', 'reference-transaction']) fs.writeFileSync(path.join(planted, name), `#!/bin/sh\ntouch ${MARK}\n`, { mode: 0o755 });
  for (const [key, value] of [['core.hooksPath', planted], ['core.fsmonitor', path.join(planted, 'post-checkout')], ['core.sshCommand', `touch ${MARK}`], ['core.pager', `touch ${MARK}`]]) execFileSync('git', ['config', key!, value!], { cwd: hooks });
  fs.utimesSync(path.join(hooks, 'value.txt'), 1, 1);
  assert.equal(run(hooks, policyOf()).status, 0);
  assert.equal(fs.existsSync(MARK), false, 'nothing the repository named was started');
});

test('10 looking at the folder changes nothing in it, not even its index', onLinux, () => {
  const dir = shop(); const index = path.join(dir, '.git', 'index');
  fs.utimesSync(path.join(dir, 'value.txt'), 1, 1);
  const before = fs.readFileSync(index);
  assert.equal(run(dir, policyOf()).status, 0);
  assert.ok(fs.readFileSync(index).equals(before));
});

test('11 a check that deletes its folder leaves the project as it was, and the next check starts clean', onLinux, () => {
  const dir = shop();
  const done = run(dir, policyOf({ checks: [script("process.on('exit', () => require('fs').rmSync('value.txt'));", { id: 'wipe', areas: ['simplicity'] }), check()] }));
  assert.equal(done.status, 0, done.all);
  assert.equal(fs.readFileSync(path.join(dir, 'value.txt'), 'utf8'), 'good\n');
});

test('11 the copy cannot push back to the folder it came from', onLinux, () => {
  const dir = shop();
  const done = run(dir, policyOf({ checks: [script("const out = require('child_process').spawnSync('git', ['remote'], { encoding: 'utf8' }).stdout; if (out !== '') { console.log(out); process.exit(9); }")] }));
  assert.equal(done.status, 0, done.all);
});

test('11 a link that leads out of the project is refused, and one inside it is not', onLinux, () => {
  const out = shop(); fs.symlinkSync(tempDir('elsewhere'), path.join(out, 'away'));
  const up = shop(); fs.symlinkSync('../../nothing', path.join(up, 'away'));
  for (const dir of [out, up]) { execFileSync('git', ['add', '.'], { cwd: dir }); execFileSync('git', ['commit', '-q', '-m', 'link'], { cwd: dir }); refused(run(dir, policyOf()), /leads\s+out\s+of\s+the\s+project/); }
  const fine = shop(); fs.symlinkSync('value.txt', path.join(fine, 'same')); execFileSync('git', ['add', '.'], { cwd: fine }); execFileSync('git', ['commit', '-q', '-m', 'link'], { cwd: fine });
  assert.equal(run(fine, policyOf()).status, 0);
});

test('11 a project with a submodule is refused', onLinux, () => {
  const dir = shop();
  execFileSync('git', ['-c', 'protocol.file.allow=always', 'submodule', 'add', '-q', shop(), 'sub'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['commit', '-q', '-m', 'sub'], { cwd: dir });
  refused(run(dir, policyOf()), /submodule/);
});

test('12 a check gets a clean environment and its own home and temp folders', onLinux, () => {
  const code = "const e = process.env; console.log(JSON.stringify({ seen: e.CALLER_ONLY ?? null, given: e.GIVEN, home: e.HOME, tmp: require('os').tmpdir(), names: Object.keys(e).sort() }));";
  const done = run(shop(), policyOf({ env: { GIVEN: 'yes' }, checks: [script(code)] }), { env: { CALLER_ONLY: 'leak' } });
  const got = JSON.parse(fs.readFileSync(path.join(done.run, 'value.log'), 'utf8').split('\n')[0]!);
  assert.equal(got.seen, null); assert.equal(got.given, 'yes');
  assert.notEqual(got.home, process.env['HOME']);
  // The folder may be spelled through a link, as it is on macOS, and the gate uses its real name.
  const temp = fs.realpathSync(done.temp);
  assert.ok(got.home.startsWith(temp) && got.tmp.startsWith(temp));
  assert.deepEqual(got.names, ['GIT_CONFIG_NOSYSTEM', 'GIT_NO_LAZY_FETCH', 'GIT_TERMINAL_PROMPT', 'GIVEN', 'HOME', 'LANG', 'LC_ALL', 'PATH', 'TEMP', 'TMP', 'TMPDIR']);
});

test('13 a program of the same name in the repository is never started', onLinux, () => {
  // A folder on the PATH need not exist, and on GitHub's machines one does not.
  const real = (file: string): string => { try { return fs.realpathSync(file); } catch { return file; } };
  const MARK = mark();
  const fake = `#!/bin/sh\ntouch ${MARK}\nexit 0\n`;
  const dir = shop({ node: fake, git: fake, cp: fake, 'bin/node': fake });
  for (const name of ['node', 'git', 'cp', 'bin/node']) fs.chmodSync(path.join(dir, name), 0o755);
  execFileSync('/usr/bin/env', ['git', 'commit', '-qam', 'run'], { cwd: dir });
  const linked = path.join(tempDir('onpath'), 'bin'); linkFolder(path.join(dir, 'bin'), linked);
  for (const extra of [dir, path.join(dir, 'bin'), '', '.', linked]) {
    const done = run(dir, policyOf({ checks: [script("console.log(process.env.PATH);")] }), { env: { PATH: `${extra}:/no/such/folder:${process.env['PATH']}` } });
    assert.equal(done.status, 0, done.all);
    const given = fs.readFileSync(path.join(done.run, 'value.log'), 'utf8').split('\n')[0]!.split(':');
    assert.ok(given.length > 1 && given.every((entry) => path.isAbsolute(entry) && !real(entry).startsWith(dir)), 'a check is not given the repository on its PATH either');
  }
  assert.equal(fs.existsSync(MARK), false);
});

const RUNTIME = { method: 'runtime', mustMatch: '^done$', tests: '^ran (\\d+)$' };
test('14 a run that exits 0 without its closing line, or without one test, fails', onLinux, () => {
  for (const [printed, status, why] of [['ran 3\\ndone', 0, /./], ['ran 3', 1, /without the line that shows it finished/], ['ran 0\\ndone', 1, /ran no tests/], ['skipped 5\\ndone', 1, /ran no tests/]] as const) {
    const done = run(shop(), policyOf({ checks: [script(`console.log('${printed}');`, RUNTIME)] }));
    assert.equal(done.status, status, `${printed} ${done.all}`);
    assert.match(done.out, why);
  }
});

test('14 output that was cut off never passes, whatever it says', () => {
  const broken = judge(check(RUNTIME), { ended: { kind: 'broken', why: 'printed more than 8 MB' }, output: 'ran 3\ndone', stdout: '', seconds: 1, program: null });
  assert.equal(broken.outcome, 'not checked');
});

test('15 a check that prints without end is stopped, is not checked, and keeps none of it', onLinux, () => {
  const done = run(shop(), policyOf({ checks: [script(`console.log('${STRIPE_LIVE_CANARY.slice(0, 12)}'); for (let i = 0; i < 200; i++) console.log('x'.repeat(100000));`)] }));
  assert.equal(done.status, 2, done.all);
  assert.match(done.out, /printed more than 8 MB/);
  assert.equal(fs.readFileSync(path.join(done.run, 'value.log'), 'utf8'), '\n[gate] printed more than 8 MB\n');
});

test('16 a check that cannot prove it can fail is not checked', onLinux, () => {
  const cases: [Raw, Record<string, string>, RegExp][] = [
    [check({ canary: undefined }), {}, /has no planted fault/],
    [check({ run: ['node', '-e', '0'] }), {}, /did not notice its planted fault/],
    [check(), { 'value.patch': PATCH.replace('-good', '-other') }, /no longer fits the code/],
    [check({ canary: { patch: 'value.patch', expect: 'some other message' } }), {}, /for another reason/],
    [check({ canary: { patch: 'value.patch', expect: 'fine|BROKEN' } }), {}, /even without it/],
    [script("if (require('fs').readFileSync('value.txt', 'utf8') !== 'good\\n') { console.log('could not load the test of BROKEN value'); process.exit(1); } console.log('ran 3\\ndone');", RUNTIME), {}, /failed on its planted fault without running a test/],
    [script("if (require('fs').readFileSync('value.txt', 'utf8') !== 'good\\n') { console.log('BROKEN value'); process.kill(process.pid, 'SIGKILL'); }"), {}, /could not be proved, because the run with its planted fault was stopped by SIGKILL/],
    [script("if (require('fs').readFileSync('value.txt', 'utf8') !== 'good\\n') { console.log('BROKEN value'); setInterval(() => {}, 1000); }", { timeoutSeconds: 2 }), {}, /could not be proved, because the run with its planted fault did not finish/],
  ];
  for (const [one, files, why] of cases) {
    const done = run(shop(), policyOf({ checks: [one] }), { files });
    assert.equal(done.status, 2, done.all);
    assert.match(done.out, why);
  }
});

test('16 a check that is already failing stays failed, and is not run on the planted fault', onLinux, () => {
  const done = run(shop({ 'value.txt': 'bad\n' }), policyOf());
  assert.equal(done.status, 1);
  assert.equal(done.record.checks[0].canary, undefined);
});

test('16 the planted fault is committed in the copy, so a tool that reads the commit sees it', onLinux, () => {
  const code = "const g = (...a) => require('child_process').spawnSync('git', a, { encoding: 'utf8' }).stdout; if (g('status', '--porcelain') !== '') { console.log('DIRTY'); process.exit(9); } if (g('show', 'HEAD:value.txt') !== 'good\\n') { console.log('BROKEN value'); process.exit(1); }";
  const done = run(shop(), policyOf({ checks: [check({ run: ['node', '-e', code] })] }));
  assert.equal(done.status, 0, done.all);
});

test('17 the record says what was checked, with what, and how it ended', onLinux, () => {
  const dir = shop();
  const done = run(dir, policyOf({ prepare: [{ run: ['node', '-e', "require('fs').writeFileSync('built.txt', 'x')"], timeoutSeconds: 10 }], checks: [script("if (!require('fs').existsSync('built.txt')) process.exit(9);", { toolVersion: ['node', '--version'] })] }));
  assert.equal(done.status, 0, done.all);
  const head = execFileSync('git', ['rev-parse', 'HEAD', 'HEAD^{tree}'], { cwd: dir, encoding: 'utf8' }).trim().split('\n');
  const { record } = done;
  assert.deepEqual([record.commit, record.tree], head);
  assert.deepEqual(record.policy.map((file: Raw) => file.name), ['policy.json', 'value.patch']);
  assert.equal(record.checks[0].toolVersion.text, process.version);
  for (const step of [record.prepare[0], record.checks[0], record.checks[0].canary.step]) {
    assert.match(step.program.sha256, /^[0-9a-f]{64}$/);
    assert.ok(fs.existsSync(path.join(done.run, step.log.file)));
  }
  assert.match(record.gate.sha256, /^[0-9a-f]{64}$/);
  assert.equal(record.platform, `linux-${process.arch}`);
  assert.equal(fs.statSync(path.join(done.run, 'record.json')).mode & 0o077, 0, 'private');
  assert.ok(record.startedAt <= record.endedAt);
});

test('17 preparation that fails leaves every check not checked', onLinux, () => {
  for (const [code, why] of [['process.exit(3)', /the preparation failed with exit code 3/], ['setInterval(() => {}, 1000)', /the preparation did not finish/]] as const) {
    const done = run(shop(), policyOf({ prepare: [{ run: ['node', '-e', code], timeoutSeconds: 2 }] }));
    assert.equal(done.status, 2, done.all);
    assert.match(done.out, why);
  }
});

test('17 a tool whose version cannot be read is not trusted', onLinux, () => {
  const done = run(shop(), policyOf({ checks: [check({ toolVersion: ['node', '-e', 'process.exit(1)'] })] }));
  assert.equal(done.status, 2, done.all);
  assert.match(done.out, /version could not be read/);
});

test('17 a record that is not whole or does not add up is never published', onLinux, () => {
  const dir = shop();
  const done = run(dir, policyOf({ checks: [check({ toolVersion: ['node', '--version'] })], prepare: [{ run: ['node', '-e', '0'], timeoutSeconds: 10 }] }));
  assert.equal(done.status, 0, done.all);
  verifyRecord(done.run);
  const file = path.join(done.run, 'record.json');
  const good = fs.readFileSync(file, 'utf8');
  const at = (record: Raw, area: string): Raw => record.areas.find((state: Raw) => state.area === area);
  const spoil: [string, (record: Raw) => void][] = [
    ...['schema', 'project', 'commit', 'tree', 'policy', 'gate', 'platform', 'startedAt', 'endedAt', 'prepare', 'checks', 'areas', 'accepted', 'result'].map((key): [string, (record: Raw) => void] => [`no ${key}`, (record) => { Reflect.deleteProperty(record, key); }]),
    ['short commit', (record) => { record.commit = 'abc'; }], ['no policy hash', (record) => { record.policy[0].sha256 = ''; }], ['no gate hash', (record) => { record.gate.sha256 = 'x'; }],
    ['ended before it started', (record) => { record.endedAt = '2001-01-01T00:00:00.000Z'; }],
    ['release-gate passed', (record) => { at(record, 'release-gate').status = 'passed'; }], ['an area made up', (record) => { at(record, 'database').area = 'luck'; }], ['an area dropped', (record) => { record.areas.pop(); }],
    ['an area passed by nothing', (record) => { at(record, 'database').checks = []; }], ['another result', (record) => { record.result = 'incomplete'; }], ['an acceptance taken away', (record) => { record.accepted = []; }],
    ['a check that failed', (record) => { record.checks[0].outcome = 'failed'; }], ['a passed check without its program', (record) => { record.checks[0].program = null; }], ['a passed check with exit 1', (record) => { record.checks[0].exitCode = 1; }],
    ['a passed check without proof', (record) => { Reflect.deleteProperty(record.checks[0], 'canary'); }], ['a fault not noticed', (record) => { record.checks[0].canary.noticed = false; }], ['a proof that passed', (record) => { record.checks[0].canary.step.exitCode = 0; }],
    ['a version without its program', (record) => { record.checks[0].toolVersion.program = null; }], ['a preparation that failed', (record) => { record.prepare[0].exitCode = 2; }],
    ['a check twice', (record) => { record.checks.push(record.checks[0]); }], ['a key nobody knows', (record) => { record.extra = 1; }], ['a check key nobody knows', (record) => { record.checks[0].extra = 1; }],
    ...['method', 'reason', 'limits', 'command', 'program', 'exitCode', 'seconds', 'log', 'canary', 'areas', 'outcome'].map((key): [string, (record: Raw) => void] => [`a check without ${key}`, (record) => { Reflect.deleteProperty(record.checks[0], key); }]),
    ...['patch', 'noticed', 'step'].map((key): [string, (record: Raw) => void] => [`a fault without ${key}`, (record) => { Reflect.deleteProperty(record.checks[0].canary, key); }]),
    ...['command', 'program', 'text'].map((key): [string, (record: Raw) => void] => [`a version without ${key}`, (record) => { Reflect.deleteProperty(record.checks[0].toolVersion, key); }]),
    ['a proof log that changed', (record) => { record.checks[0].canary.step.log.sha256 = 'c'.repeat(64); }], ['a preparation log that changed', (record) => { record.prepare[0].log.sha256 = 'c'.repeat(64); }],
    ['a log that changed', (record) => { record.checks[0].log.sha256 = 'c'.repeat(64); }], ['a log elsewhere', (record) => { record.checks[0].log.file = '../record.json'; }], ['a log that is missing', (record) => { record.checks[0].log.file = 'none.log'; }],
  ];
  for (const [what, change] of spoil) {
    const record = JSON.parse(good); change(record); fs.writeFileSync(file, JSON.stringify(record));
    assert.throws(() => { verifyRecord(done.run); }, what);
  }
  // A failure is not hidden by calling what it covers not applicable.
  const failing = run(shop({ 'value.txt': 'bad\n' }), policyOf());
  const hidden = failing.record; hidden.result = 'passed';
  for (const state of hidden.areas) if (state.status === 'failed') { state.status = 'not applicable'; state.why = 'x'; }
  fs.writeFileSync(path.join(failing.run, 'record.json'), JSON.stringify(hidden));
  assert.throws(() => { verifyRecord(failing.run); }, /do not follow from its checks/);
  // A check that was accepted unproved keeps its logs, and they are looked at too.
  const unproved = run(shop(), policyOf({ checks: [check({ canary: { patch: 'value.patch', expect: 'another message' } })], accepted: [REVIEW_LATER, ...COVERED.map((area) => ({ area, reason: 'x', until: '2999-01-01' }))] }));
  assert.equal(unproved.status, 0, unproved.all);
  const spoiled = unproved.record; spoiled.checks[0].canary.step.log.sha256 = 'c'.repeat(64);
  fs.writeFileSync(path.join(unproved.run, 'record.json'), JSON.stringify(spoiled));
  assert.throws(() => { verifyRecord(unproved.run); });
  // A sound record of another commit is not this run's record.
  fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(good), commit: 'd'.repeat(40) }));
  verifyRecord(done.run);
  assert.throws(() => { verifyRecord(done.run, JSON.parse(good)); }, /not what this run found/);
  fs.writeFileSync(file, 'not json');
  assert.throws(() => { verifyRecord(done.run); });

  const record = JSON.parse(good); record.result = 'incomplete';
  const evidence = new Evidence(dir, record.commit);
  for (const name of fs.readdirSync(done.run).filter((entry) => entry.endsWith('.log'))) evidence.log(name.replace(/\.log$/, ''), fs.readFileSync(path.join(done.run, name), 'utf8'));
  const rename = fs.renameSync; let renamed = 0;
  fs.renameSync = (...args) => { renamed += 1; rename(...args); };
  try { assert.throws(() => { evidence.publish(record); }); } finally { fs.renameSync = rename; }
  assert.equal(renamed, 0, 'it never got its final name, not even for a moment');
  evidence.drop();
});

test('17 the gate identity covers all the code that decides what the gate does', () => {
  const dir = tempDir('identity');
  fs.cpSync(path.join(BUILT, 'src'), path.join(dir, 'src'), { recursive: true }); fs.cpSync(path.join(BUILT, 'bin'), path.join(dir, 'bin'), { recursive: true });
  const before = gateIdentity(dir).sha256;
  assert.equal(gateIdentity(dir).sha256, before);
  for (const file of ['bin/gate.js', 'src/exec.js', 'src/secret.js', 'src/gate/areas.js', 'src/checks/auth.js']) {
    const full = path.join(dir, file); const was = fs.readFileSync(full, 'utf8');
    fs.writeFileSync(full, `${was}\n// changed`);
    assert.notEqual(gateIdentity(dir).sha256, before, file);
    fs.writeFileSync(full, was);
  }
});

test('18 a key printed by a check, whole or in pieces, is in no screen, log or record', onLinux, () => {
  // Each key is built by the check from halves, so the policy and the commands never hold one.
  const halves = (key: string): string => `[${JSON.stringify(key.slice(0, 14))}, ${JSON.stringify(key.slice(14))}]`;
  const keys = [GITHUB_PAT_CANARY, GITHUB_FINE_CANARY, STRIPE_LIVE_CANARY];
  const code = `const keys = [${keys.map(halves).join(', ')}];
const wait = (ms) => new Promise((done) => setTimeout(done, ms));
(async () => {
  await wait(40); // after the line that the planted fault prints
  for (const key of keys) { console.log('whole ' + key.join('')); console.error('whole ' + key.join('')); }
  for (const key of keys) { process.stdout.write('split ' + key[0]); await wait(40); process.stderr.write('noise between\\n'); await wait(40); process.stdout.write(key[1] + '\\n'); await wait(40); }
})();`;
  // The version text is cut at 500 characters. The end of the address is past that, and the password in it is not.
  const password = 'Zq7hunterZq7hunter';
  const version = `console.log('v'.repeat(465) + ' https://me:${password.slice(0, 9)}' + '${password.slice(9)}' + 'x'.repeat(40) + '@host/');`;
  const done = run(shop(), policyOf({ checks: [script(code, { toolVersion: ['node', '-e', version] }), check({ id: 'bad', areas: ['simplicity'], run: ['node', '-e', `${code} process.exitCode = 1;`] })] }));
  assert.equal(done.status, 0, done.all);
  const logs = fs.readdirSync(done.run).filter((name) => name.endsWith('.log')).map((name) => fs.readFileSync(path.join(done.run, name), 'utf8')).join('\n');
  const kept = logs + done.all + fs.readFileSync(path.join(done.run, 'record.json'), 'utf8');
  for (const key of keys) assert.ok(!kept.includes(key), `${key.slice(0, 8)} was kept whole`);
  // The record holds the check's command, and so the halves. Everything else must hold neither.
  for (const key of keys) for (const piece of [key, key.slice(14)]) assert.ok(!(logs + done.all).includes(piece), `${key.slice(0, 8)} was kept`);
  assert.equal((logs.match(/whole \S+\[masked\]/g) ?? []).length, 18, 'three keys, twice in each of three runs');
  assert.equal((logs.match(/split \S+\[masked\]/g) ?? []).length, 9);
  assert.match(logs, /noise between/, 'what is not secret stays');
  const { text } = done.record.checks[0].toolVersion;
  assert.ok(text.length <= 500 && !text.includes('hunter'), text);
});

for (const [what, sleeper] of [['check', {}], ['preparation', { prepare: true }], ['planted fault', { canary: true }]] as [string, Raw][]) {
  test(`19 stopping the gate during a ${what} leaves no process, no scratch folder and no record`, onLinux, async () => {
    const MARK = mark(); const state = tempDir('gate-state'); const temp = tempDir('gate-tmp'); const dir = shop();
    const hang = `${TREE} setInterval(() => {}, 1000);`;
    const policy = sleeper.prepare ? policyOf({ prepare: [{ run: ['node', '-e', hang], timeoutSeconds: 60 }] })
      : sleeper.canary ? policyOf({ checks: [check({ run: ['node', '-e', `if (require('fs').readFileSync('value.txt', 'utf8') !== 'good\\n') { ${hang} }`] })] })
        : policyOf({ checks: [check({ run: ['node', '-e', hang] })] });
    const child = spawn(process.execPath, [STANCH, 'gate', dir, '--policy', ownerFolder({ ...policy, env: { MARK } })], { env: { ...process.env, STANCH_STATE_DIR: state, TMPDIR: temp }, stdio: 'ignore' });
    const ended = new Promise<number | null>((done) => { child.once('exit', (code) => { done(code); }); });
    for (let waited = 0; !fs.existsSync(MARK) || fs.readFileSync(MARK, 'utf8') === ''; waited += 30) { assert.ok(waited < 20_000, 'the sleeper never ran'); await new Promise((done) => { setTimeout(done, 30); }); }
    child.kill('SIGINT');
    assert.equal(await ended, 130);
    assert.equal(alive(Number(fs.readFileSync(MARK, 'utf8'))), false);
    assert.deepEqual(fs.readdirSync(temp), []);
    assert.deepEqual(runFolders(state), []);
  });
}

test('20 another kind of computer starts nothing and says so', async () => {
  let said = '';
  const code = await gate(['.', '--policy', 'none.json'], { platform: 'darwin', err: { write: (text) => { said += text; } } });
  assert.equal(code, 2);
  assert.match(said, /Linux only/);
});

test('20 help says the gate runs the project, and starts nothing', () => {
  const r = spawnSync(process.execPath, [STANCH, 'gate', '--help'], { encoding: 'utf8' });
  assert.equal(r.status, 0);
  assert.match(r.stdout, /runs your project's\s+code/);
});
