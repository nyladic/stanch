// `stanch gate`, run as the real command on small made-up repositories. The contract is the plan agreed on 11 December 2026.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { gate } from '../bin/gate.js';
import { AREAS, OTHER_AREAS, REQUIRED_AREAS } from '../src/gate/areas.js';
import { judge } from '../src/gate/gate.js';
import { Evidence } from '../src/gate/record.js';
import { GITHUB_PAT_CANARY, STRIPE_LIVE_CANARY } from './fake-secrets.js';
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
const refused = (done: Done, why: RegExp): void => { assert.equal(done.status, 3, done.all); assert.match(done.err, why); assert.deepEqual(runFolders(done.state), [], 'nothing was recorded'); };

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
  refused(run(inside, null, { at: path.join(inside, 'policy.json') }), /inside the repository/);
  const link = path.join(tempDir('links'), 'in');
  linkFolder(inside, link);
  refused(run(inside, null, { at: path.join(link, 'policy.json') }), /inside the repository/);
  refused(run(inside, policyOf({ checks: [check({ canary: { patch: path.join(inside, 'value.patch'), expect: 'x' } })] })), /inside the repository/);
  refused(run(inside, policyOf({ checks: [check({ run: [path.join(inside, 'check.js')] })] })), /inside the repository/);
  refused(run(inside, policyOf({ checks: [check({ toolVersion: [path.join(inside, 'check.js')] })] })), /inside the repository/);
  const open = ownerFolder(policyOf());
  fs.chmodSync(open, 0o666);
  refused(run(shop(), null, { at: open }), /Every user may write/);
});

test('9 the repository that owns a linked worktree counts as the repository', onLinux, () => {
  const main = shop({ 'policy.json': JSON.stringify(policyOf()) });
  const tree = path.join(tempDir('tree'), 'wt');
  execFileSync('git', ['worktree', 'add', '-q', '--detach', tree], { cwd: main });
  refused(run(tree, null, { at: path.join(main, 'policy.json') }), /inside the repository/);
  assert.equal(run(tree, policyOf()).status, 0, 'and a worktree can be checked');
});

test('9 a wrong call is refused with how to call it', onLinux, () => {
  for (const args of [[], ['.'], ['--policy', 'x'], ['.', '--policy'], ['.', '--wat'], ['a', 'b', '--policy', 'x']]) {
    const r = spawnSync(process.execPath, [STANCH, 'gate', ...args], { encoding: 'utf8' });
    assert.equal(r.status, 3, args.join(' '));
    assert.match(r.stderr, /stanch gate <dir> --policy FILE/);
  }
});

test('10 anything uncommitted, or a folder that is not the top of a repository, is refused', onLinux, () => {
  const untracked = shop(); fs.writeFileSync(path.join(untracked, 'new.txt'), 'x');
  const unstaged = shop(); fs.writeFileSync(path.join(unstaged, 'value.txt'), 'changed\n');
  const staged = shop(); fs.writeFileSync(path.join(staged, 'value.txt'), 'changed\n'); execFileSync('git', ['add', '.'], { cwd: staged });
  for (const dir of [untracked, unstaged, staged]) refused(run(dir, policyOf()), /not committed/);
  refused(run(repo(FILES), policyOf()), /not the top folder of a git repository/);
  const sub = shop({ 'deep/a.txt': 'x' });
  refused(run(path.join(sub, 'deep'), policyOf()), /not the top folder of a git repository/);
});

test('10 an ignored file may exist and no check sees it', onLinux, () => {
  const dir = shop({ '.gitignore': 'local.txt\n' }); fs.writeFileSync(path.join(dir, 'local.txt'), 'x');
  const done = run(dir, policyOf({ checks: [script("if (require('fs').existsSync('local.txt')) { console.log('SAW IT'); process.exit(9); }")] }));
  assert.equal(done.status, 0, done.all);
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
  for (const dir of [out, up]) { execFileSync('git', ['add', '.'], { cwd: dir }); execFileSync('git', ['commit', '-q', '-m', 'link'], { cwd: dir }); refused(run(dir, policyOf()), /leads out of the project/); }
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
  assert.ok(got.home.startsWith(done.temp) && got.tmp.startsWith(done.temp));
  assert.deepEqual(got.names, ['GIT_CONFIG_NOSYSTEM', 'GIT_TERMINAL_PROMPT', 'GIVEN', 'HOME', 'LANG', 'LC_ALL', 'PATH', 'TEMP', 'TMP', 'TMPDIR']);
});

test('13 a program of the same name in the repository is never started', onLinux, () => {
  const MARK = mark();
  const fake = `#!/bin/sh\ntouch ${MARK}\nexit 0\n`;
  const dir = shop({ node: fake, git: fake, cp: fake, 'bin/node': fake });
  for (const name of ['node', 'git', 'cp', 'bin/node']) fs.chmodSync(path.join(dir, name), 0o755);
  execFileSync('/usr/bin/env', ['git', 'commit', '-qam', 'run'], { cwd: dir });
  const linked = path.join(tempDir('onpath'), 'bin'); linkFolder(path.join(dir, 'bin'), linked);
  for (const extra of [dir, path.join(dir, 'bin'), '', '.', linked]) {
    const done = run(dir, policyOf({ checks: [script("console.log(process.env.PATH);")] }), { env: { PATH: `${extra}:${process.env['PATH']}` } });
    assert.equal(done.status, 0, done.all);
    const given = fs.readFileSync(path.join(done.run, 'value.log'), 'utf8').split('\n')[0]!.split(':');
    assert.ok(given.length > 1 && given.every((entry) => path.isAbsolute(entry) && !fs.realpathSync(entry).startsWith(dir)), 'a check is not given the repository on its PATH either');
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

test('17 a record is checked before it gets its name, and a bad one is not published', onLinux, () => {
  const dir = shop(); const commit = 'a'.repeat(40);
  const evidence = new Evidence(dir, commit);
  const log = evidence.log('value', 'hello');
  const record: Raw = { schema: 1, commit, tree: 'b'.repeat(40), result: 'passed', areas: AREAS.map((area) => ({ area, status: 'passed' })), checks: [{ id: 'value', outcome: 'passed', log: { ...log, sha256: 'c'.repeat(64) } }] };
  const rename = fs.renameSync; let renamed = 0;
  fs.renameSync = (...args) => { renamed += 1; rename(...args); };
  try { assert.throws(() => { evidence.publish(record); }, /a log that changed/); } finally { fs.renameSync = rename; }
  assert.equal(renamed, 0, 'it never got its final name, not even for a moment');
  evidence.drop();
  const whole = new Evidence(dir, commit);
  whole.publish({ ...record, checks: [{ ...record.checks[0], log: whole.log('value', 'hello') }] });
  assert.ok(fs.existsSync(path.join(whole.folder, 'record.json')));
});

test('18 a key printed by a check is in no screen, log or record', onLinux, () => {
  // The keys are built by the check from halves, so the policy and the command never hold one.
  const halves = (key: string): string => `'${key.slice(0, 9)}', '${key.slice(9)}'`;
  const code = `const github = [${halves(GITHUB_PAT_CANARY)}], stripe = [${halves(STRIPE_LIVE_CANARY)}];
process.stdout.write('a ' + github[0]); process.stderr.write('b ' + stripe.join('') + '\\n'); setTimeout(() => process.stdout.write(github[1] + '\\n'), 50);`;
  const version = `console.log(${JSON.stringify(STRIPE_LIVE_CANARY.slice(0, 9))} + ${JSON.stringify(STRIPE_LIVE_CANARY.slice(9))})`;
  const done = run(shop(), policyOf({ checks: [script(code, { toolVersion: ['node', '-e', version] }), check({ id: 'bad', areas: ['simplicity'], run: ['node', '-e', `${code} process.exitCode = 1;`] })] }));
  assert.equal(done.status, 0, done.all);
  const kept = fs.readdirSync(done.run).map((name) => fs.readFileSync(path.join(done.run, name), 'utf8')).join('\n') + done.all;
  for (const key of [GITHUB_PAT_CANARY, STRIPE_LIVE_CANARY]) assert.ok(!kept.includes(key), `${key.slice(0, 4)} was kept`);
  assert.match(kept, /\[masked\]|secret, \d+ chars/);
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
