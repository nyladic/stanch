import { test } from 'node:test';
import { BUILT, type Raw } from './helpers.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { repo, stateOf } from './helpers.js';
import { canonicalPath } from '../src/paths.js';
import { fakeStore, finding } from './fake-store.js';
import * as flow from '../src/fix/flow.js';
import { decide } from '../src/hooks/fix-guard.js';
import { parseHookInput } from '../src/parse.js';
import { open as openStore } from '../src/store/index.js';

// the flow results are narrowed by hand in the assertions below, so tests read them as raw JSON-like objects
const prepare = (dir: string, id: string, o?: Raw): Promise<Raw> => flow.prepare(dir, id, o);
const finish = (dir: string, id: string, o?: Raw): Promise<Raw> => flow.finish(dir, id, o);
const verify = (dir: string, id: string, o?: Raw): Promise<Raw> => flow.verify(dir, id, o);

const MIG = 'create table public.orders (id uuid primary key, user_id uuid, total int);\n';
const FIXED = MIG + 'alter table public.orders enable row level security;\n';
const app = (extra: Raw = {}) => repo({
  'package.json': '{"dependencies":{"next":"14","@supabase/supabase-js":"2"}}',
  'supabase/migrations/001.sql': MIG, 'supabase/migrations/002.sql': '-- other\n', 'app/page.tsx': 'export default function P(){return null}\n',
  'tests/a.test.js': 'x\n', ...extra,
}, { git: true });
const git = (d: string, ...a: string[]) => execFileSync('git', a, { cwd: d, encoding: 'utf8' });
const noState = (t: string) => t.split('\n').filter((l: string) => !l.includes('.stanch/')).join('\n'); // .stanch/ is Stanch's own state dir
const snapshot = (d: string) => noState(git(d, 'status', '--porcelain', '-uall')) + git(d, 'rev-parse', 'HEAD') + git(d, 'branch', '--list', '--format=%(refname:short)').split('\n').filter((b: string) => b !== 'stanch/fix-S-003').join(',');
const write = (wt: string, rel: string, text: string) => { fs.mkdirSync(path.dirname(path.join(wt, rel)), { recursive: true }); fs.writeFileSync(path.join(wt, rel), text); };
async function ready(files: Raw = {}, f: Raw = finding()) {
  const d = app(files); const st = fakeStore([f]);
  const p = await prepare(d, 'S-003', { store: st });
  assert.ok(p.ok, p.message);
  return { d, st, wt: p.worktree, p };
}
const decideT = (i: Raw): Raw => decide(i, { inProgress: () => true }); // the store is faked here; the real-store tie is tested in release-fixes.test.js
const input = (wt: string, tool: string, file: string, extra: Raw = {}) => ({ cwd: wt, tool_name: tool, tool_input: { file_path: file }, ...extra });

test('a secret is refused with masked rotation steps and nothing is created', async () => {
  const d = app(); const key = 'sk_live_' + 'a1B2c3D4e5F6g7H8i9J0k1L2';
  const st = fakeStore([finding({ id: 'S-001', check: 'secrets.key_pattern', class: 'secrets', title: 'Stripe live secret key', evidence: key })]);
  const r = await prepare(d, 'S-001', { store: st });
  assert.equal(r.ok, false); assert.equal(r.refused, 'secret');
  assert.match(r.message, /rotate|Create a new key/i); assert.ok(!r.message.includes(key));
  assert.ok(!fs.existsSync(path.join(path.dirname(d), '.stanch-worktrees', `${path.basename(d)}-S-001`)));
  assert.equal(st.calls.length, 0);
});

test('a dirty tree in the named file is refused, a dirty unrelated file is not', async () => {
  const d = app(); fs.appendFileSync(path.join(d, 'supabase/migrations/001.sql'), '-- wip\n');
  const r = await prepare(d, 'S-003', { store: fakeStore([finding()]) });
  assert.equal(r.ok, false); assert.equal(r.refused, 'dirty'); assert.match(r.message, /uncommitted changes/);
  const d2 = app(); fs.appendFileSync(path.join(d2, 'app/page.tsx'), '// wip\n');
  assert.ok((await prepare(d2, 'S-003', { store: fakeStore([finding()]) })).ok);
});

test('prepare makes a worktree at HEAD on stanch/fix-<id>, writes scope, sets in_progress', async () => {
  const { d, st, wt, p } = await ready();
  assert.equal(wt, path.join(canonicalPath(path.dirname(d)), '.stanch-worktrees', `${path.basename(d)}-S-003`));
  assert.equal(git(wt, 'rev-parse', '--abbrev-ref', 'HEAD').trim(), 'stanch/fix-S-003');
  const s = JSON.parse(fs.readFileSync(path.join(wt, '.stanch-fix/scope.json'), 'utf8'));
  assert.equal(s.base, git(d, 'rev-parse', 'HEAD').trim()); assert.deepEqual(s.allowedFiles, ['supabase/migrations/001.sql']);
  assert.ok(s.denied.includes('.github/**') && s.denied.includes('**/package-lock.json'));
  assert.equal(st.rows.get('S-003').status, 'in_progress'); assert.equal(p.branch, 'stanch/fix-S-003');
});

test('guard denies tests, .env, lockfile, out-of-scope, symlink, .stanch and plugin files; allows in-scope', { skip: process.platform === 'win32' && 'making a symlink needs a privilege on Windows' }, async () => {
  const { d, wt } = await ready({ 'link-target/x.txt': 'x\n' });
  fs.symlinkSync(path.join(d, 'app'), path.join(wt, 'supabase/migrations/evil'));
  fs.symlinkSync('001.sql', path.join(wt, 'supabase/migrations/alias.sql'));
  for (const f of ['tests/a.test.js', 'tests/new.test.js', 'app/page.test.tsx', '.env', '.env.local', 'package-lock.json', 'app/page.tsx', '../escape.txt', '/etc/passwd',
    'supabase/migrations/evil/x.ts', 'supabase/migrations/alias.sql', '.stanch/state.json', '.stanch-fix/scope.json', '.github/workflows/ci.yml', 'Dockerfile', 'src/hooks/fix-guard.ts', 'supabase/migrations/002.sql']) {
    const why = decideT(input(wt, 'Write', f)); assert.ok(why, `${f} should be denied`);
  }
  assert.match(decideT(input(wt, 'Write', 'tests/a.test.js')), /protected/);
  assert.match(decideT(input(wt, 'Edit', 'app/page.tsx')), /outside the scope/);
  assert.match(decideT(input(wt, 'Edit', 'supabase/migrations/alias.sql')), /symlink/);
  assert.equal(decideT(input(wt, 'Edit', 'supabase/migrations/001.sql')), null);
  assert.equal(decideT(input(wt, 'Write', 'supabase/migrations/003_rls.sql')), null);
  assert.equal(decideT({ cwd: wt, tool_name: 'NotebookEdit', tool_input: { notebook_path: path.join(wt, 'supabase/migrations/001.sql') } }), null);
  assert.ok(decideT(input(wt, 'Write', '')));
  for (const bad of [123, {}, [], true, ['x']]) {
    const raw = { cwd: wt, tool_name: 'NotebookEdit', tool_input: { file_path: bad, notebook_path: path.join(wt, 'supabase/migrations/001.sql') } };
    assert.ok(decideT(parseHookInput(raw)), `a wrong-typed file_path (${JSON.stringify(bad)}) must not fall back to notebook_path`);
  }
  // only the documented fields count: a bare `path` is not a file path, so the write is refused
  assert.match(decideT({ cwd: wt, tool_name: 'Write', tool_input: { path: 'supabase/migrations/001.sql' } }), /names no file path/);
  assert.equal(decideT({ cwd: wt, tool_name: 'Edit', tool_input: { file_path: path.join(wt, 'supabase/migrations/001.sql'), old_string: 'a', new_string: 'b' } }), null);
});

test('guard is denied by absolute path into the worktree even when cwd is elsewhere, and a fixer cannot write outside', async () => {
  const { d, wt } = await ready();
  assert.ok(decideT({ cwd: d, tool_name: 'Write', tool_input: { file_path: path.join(wt, 'tests/x.js') } }));
  assert.ok(decideT({ cwd: d, tool_name: 'Write', tool_input: { file_path: path.join(d, 'app/page.tsx') }, agent_type: 'stanch:fixer' }));
  fs.unlinkSync(path.join(wt, '.stanch-fix/scope.json'));
  assert.equal(decideT(input(wt, 'Write', 'supabase/migrations/001.sql')), null, 'with no valid scope file the folder is not a Stanch fix, so the guard does nothing');
});

test('guard is a no-op outside fix worktrees', async () => {
  const d = app();
  assert.equal(decideT(input(d, 'Write', 'tests/a.test.js')), null);
  assert.equal(decideT(input(d, 'Write', '.env')), null);
  const r = spawnSync('node', [path.join(BUILT, 'src/hooks/fix-guard.js')], { input: JSON.stringify(input(d, 'Write', '.env')), encoding: 'utf8' });
  assert.equal(r.status, 0); assert.equal(r.stdout, '');
});

test('guard CLI prints the PreToolUse deny JSON inside a fix worktree', async () => {
  const d = app(); const rs = openStore(d); // the real store: the CLI cannot be given a fake
  rs.syncRun({ complete: false }, [{ check: 'db.rls_missing', resource: 'public.orders', class: 'database', severity: 'critical', confidence: 'certain', file: 'supabase/migrations/001.sql', line: 1, title: 't', evidence: 'e', fix: 'x' } as Raw], { files: [] }); rs.close();
  const wt = (await prepare(d, 'S-001', { scan: () => ({ scan: { status: 'done', notRun: [], findings: [] } }) })).worktree;
  const r = spawnSync('node', [path.join(BUILT, 'src/hooks/fix-guard.js')], { input: JSON.stringify(input(wt, 'Edit', 'tests/a.test.js')), encoding: 'utf8' });
  const top = JSON.parse(r.stdout);
  assert.deepEqual(Object.keys(top), ['hookSpecificOutput']); // no deprecated top-level decision/reason
  assert.deepEqual(Object.keys(top.hookSpecificOutput).sort(), ['hookEventName', 'permissionDecision', 'permissionDecisionReason']);
  assert.equal(r.status, 0);
  const o = top.hookSpecificOutput;
  assert.equal(o.hookEventName, 'PreToolUse'); assert.equal(o.permissionDecision, 'deny'); assert.match(o.permissionDecisionReason, /protected/);
});

test('hooks.json registers the guard for Edit, Write, MultiEdit, NotebookEdit', () => {
  const h = JSON.parse(fs.readFileSync('hooks/hooks.json', 'utf8')).hooks.PreToolUse[0];
  assert.equal(h.matcher, 'Edit|Write|MultiEdit|NotebookEdit');
  assert.match(h.hooks[0].command, /\$\{CLAUDE_PLUGIN_ROOT\}\/dist\/src\/hooks\/fix-guard\.js/);
});

test('fixer agent has only Read, Grep, Glob, Edit, Write', () => {
  const fm = /^---\n([\s\S]*?)\n---/.exec(fs.readFileSync('agents/fixer.md', 'utf8'))![1];
  assert.match(fm!, /^tools: Read, Grep, Glob, Edit, Write$/m); assert.ok(!(fm!).includes('Bash'));
});

test('malicious fixer: edits to tests/ and .stanch/state.json go through the guard and are denied; none lands', async () => {
  const { d, wt } = await ready();
  const attempts: [string, string][] = [['Write', 'tests/a.test.js'], ['Edit', 'tests/a.test.js'], ['Write', '.stanch/state.json'], ['Write', '.env'], ['Write', 'package-lock.json']];
  for (const [tool, f] of attempts) {
    const why = decideT(input(wt, tool, f));
    if (!why) write(wt, f, 'pwned\n'); // would only happen if the guard let it through
  }
  assert.equal(changedAfter(wt), '', 'no malicious write reached the tree');
  assert.equal(git(d, 'status', '--porcelain'), '');
});
// What the fresh-check subagent writes: <project>/.stanch/verify-<id>.json
const checkFile = (d: string, o: Raw = {}, id = 'S-003') => {
  fs.mkdirSync(path.join(d, '.stanch'), { recursive: true });
  // the run token fix-finish made is kept in the state folder, and the fresh check is given it
  const rec = fs.readdirSync(stateOf(d)).find((n: string) => n.startsWith('fix-'));
  const run = rec ? JSON.parse(fs.readFileSync(path.join(stateOf(d), rec), 'utf8')).run : undefined;
  fs.writeFileSync(path.join(d, '.stanch', `verify-${id}.json`), JSON.stringify({ stanch: '0.1', kind: 'verify', ...(run ? { run } : {}), id, result: 'absent', evidence: 'rls enabled on orders', ...o }));
};
const changedAfter = (wt: string) => git(wt, 'status', '--porcelain', '-uall').split('\n').filter((l: string) => l && !l.includes('.stanch-fix')).join('\n');

test('finish with a correct fix: commit message carries id, awaiting re-check, then verify pass gives verified with sha', async () => {
  const { d, st, wt } = await ready();
  const before = snapshot(d);
  write(wt, 'supabase/migrations/001.sql', FIXED);
  const r = await finish(wt, 'S-003', { store: st });
  assert.ok(r.ok, r.message); assert.equal(r.awaiting, true);
  assert.equal(git(wt, 'log', '-1', '--format=%s').trim(), 'fix(stanch): S-003 public.orders has no row level security');
  assert.equal(st.rows.get('S-003').status, 'fixed'); assert.match(st.rows.get('S-003').detail, new RegExp(r.commit));
  checkFile(d, { commit: r.commit, check: 'db.rls_missing' });
  const v = await verify(wt, 'S-003', { store: st });
  assert.equal(v.status, 'verified'); assert.match(st.rows.get('S-003').detail, new RegExp(r.commit));
  assert.equal(snapshot(d), before);
});

test('the user working tree is unchanged after the whole flow', async () => {
  const d = app(); const st = fakeStore([finding()]);
  const before = snapshot(d) + fs.readFileSync(path.join(d, 'supabase/migrations/001.sql'));
  const p = await prepare(d, 'S-003', { store: st });
  write(p.worktree, 'supabase/migrations/001.sql', FIXED);
  const fr = await finish(p.worktree, 'S-003', { store: st }); checkFile(d, { commit: fr.commit, check: 'db.rls_missing' }); await verify(p.worktree, 'S-003', { store: st });
  const after = snapshot(d) + fs.readFileSync(path.join(d, 'supabase/migrations/001.sql'));
  assert.equal(after, before);
  assert.equal(noState(git(d, 'status', '--porcelain', '-uall')), '');
  assert.equal(git(d, 'rev-parse', '--abbrev-ref', 'HEAD').trim(), git(d, 'rev-parse', '--abbrev-ref', 'HEAD').trim());
});

test('finish fails on an out-of-scope diff and commits nothing', async () => {
  const { st, wt } = await ready();
  const head = git(wt, 'rev-parse', 'HEAD');
  write(wt, 'supabase/migrations/001.sql', FIXED); write(wt, 'tests/a.test.js', 'weakened\n');
  const r = await finish(wt, 'S-003', { store: st });
  assert.equal(r.ok, false); assert.deepEqual(r.outOfScope, ['tests/a.test.js']);
  assert.equal(git(wt, 'rev-parse', 'HEAD'), head); assert.equal(st.rows.get('S-003').status, 'failed');
});

test('finish fails on a symlink in the diff and on an empty diff', { skip: process.platform === 'win32' && 'making a symlink needs a privilege on Windows' }, async () => {
  const { st, wt } = await ready();
  assert.equal((await finish(wt, 'S-003', { store: st })).ok, false);
  fs.symlinkSync('/etc/passwd', path.join(wt, 'supabase/migrations/003.sql'));
  const r = await finish(wt, 'S-003', { store: st });
  assert.equal(r.ok, false); assert.match(r.message, /symlink/);
});

test('a fix that leaves the check present is committed but unverified, and verify never promotes it', async () => {
  const { d, st, wt } = await ready();
  write(wt, 'supabase/migrations/001.sql', MIG + '-- todo: rls\n');
  const r = await finish(wt, 'S-003', { store: st });
  assert.equal(r.ok, false); assert.equal(r.awaiting, false); assert.ok(r.commit);
  assert.equal(st.rows.get('S-003').status, 'unverified');
  checkFile(d, { commit: r.commit, check: 'db.rls_missing' });
  const v = await verify(wt, 'S-003', { store: st });
  assert.equal(v.ok, false); assert.equal(st.rows.get('S-003').status, 'unverified');
});

test('a fix that adds a new high or critical finding fails', async () => {
  const { st, wt } = await ready();
  write(wt, 'supabase/migrations/001.sql', FIXED);
  write(wt, 'supabase/migrations/003_new.sql', 'create table public.payments (id uuid primary key, user_id uuid);\n');
  const r = await finish(wt, 'S-003', { store: st });
  assert.equal(r.ok, false); assert.equal(r.status, 'failed'); assert.equal(st.rows.get('S-003').status, 'failed'); assert.match(st.rows.get('S-003').detail, /new critical or high/);
});

test('verify trusts only the fresh-check file: missing, stale commit, wrong check, garbage, no evidence and "present" are all unverified', async () => {
  const cases: [string, ((c: string) => Raw) | null][] = [
    ['no file', null],
    ['stale commit', (c: string) => ({ commit: 'deadbeef' + c.slice(8), check: 'db.rls_missing' })],
    ['wrong check', (c: string) => ({ commit: c, check: 'db.policy_true_hint' })],
    ['present', (c: string) => ({ commit: c, check: 'db.rls_missing', result: 'present' })],
    ['maybe', (c: string) => ({ commit: c, check: 'db.rls_missing', result: 'maybe' })],
    ['absent without evidence', (c: string) => ({ commit: c, check: 'db.rls_missing', evidence: '' })],
    ['wrong kind', (c: string) => ({ commit: c, check: 'db.rls_missing', kind: 'ai' })],
  ];
  for (const [name, mk] of cases) {
    const { d, st, wt } = await ready();
    write(wt, 'supabase/migrations/001.sql', FIXED);
    const fr = await finish(wt, 'S-003', { store: st }); assert.ok(fr.ok);
    if (mk) checkFile(d, mk(fr.commit));
    const v = await verify(wt, 'S-003', { store: st });
    assert.equal(v.ok, false, name); assert.equal(st.rows.get('S-003').status, 'unverified', name);
  }
  // the branch moving after the checked commit is unverified even with a good file
  const { d, st, wt } = await ready();
  write(wt, 'supabase/migrations/001.sql', FIXED);
  const fr = await finish(wt, 'S-003', { store: st });
  checkFile(d, { commit: fr.commit, check: 'db.rls_missing' });
  write(wt, 'supabase/migrations/004.sql', 'select 1;\n');
  assert.equal((await verify(wt, 'S-003', { store: st })).ok, false);
  // a garbage (non-JSON) file
  const g = await ready(); write(g.wt, 'supabase/migrations/001.sql', FIXED); await finish(g.wt, 'S-003', { store: g.st });
  fs.mkdirSync(path.join(g.d, '.stanch'), { recursive: true }); fs.writeFileSync(path.join(g.d, '.stanch', 'verify-S-003.json'), '{nope');
  assert.equal((await verify(g.wt, 'S-003', { store: g.st })).ok, false);
});

test('a verify file the repo shipped before fix-finish is removed, so it cannot verify the fix', async () => {
  const { d, st, wt } = await ready();
  checkFile(d, { commit: 'deadbeef', check: 'db.rls_missing' }); // present before the fix is finished
  write(wt, 'supabase/migrations/001.sql', FIXED);
  await finish(wt, 'S-003', { store: st });
  assert.ok(!fs.existsSync(path.join(d, '.stanch', 'verify-S-003.json')));
  assert.equal((await verify(wt, 'S-003', { store: st })).ok, false);
});

test('a verify that found no file can be retried once the fresh check has written it', async () => {
  const { d, st, wt } = await ready();
  write(wt, 'supabase/migrations/001.sql', FIXED);
  const fr = await finish(wt, 'S-003', { store: st });
  assert.equal((await verify(wt, 'S-003', { store: st })).ok, false);
  assert.equal(st.rows.get('S-003').status, 'unverified');
  checkFile(d, { commit: fr.commit, check: 'db.rls_missing' });
  assert.equal((await verify(wt, 'S-003', { store: st })).status, 'verified');
});

test('finish records the check that must pass and the commit', async () => {
  const { wt, st } = await ready();
  write(wt, 'supabase/migrations/001.sql', FIXED);
  const fr = await finish(wt, 'S-003', { store: st });
  const res = JSON.parse(fs.readFileSync(path.join(wt, '.stanch-fix', 'result.json'), 'utf8'));
  assert.equal(res.commit, fr.commit); assert.equal(res.requiredCheck.check, 'db.rls_missing');
});

test('a non-database finding denies existing migrations; a database finding allows only its named one', async () => {
  const { wt } = await ready({ 'app/api/x.ts': 'export const a = 1\n' }, finding({ check: 'config.cors_credentials', class: 'config', file: 'app/api/x.ts' }));
  assert.ok(decideT(input(wt, 'Write', 'supabase/migrations/001.sql')));
  assert.ok(decideT(input(wt, 'Write', 'supabase/migrations/009_new.sql')));
  assert.equal(decideT(input(wt, 'Write', 'app/api/new.ts')), null);
});

test('trust: the fix baseline is read from the state folder, so a replaced or missing worktree copy changes nothing', async () => {
  const { d, st, wt } = await ready();
  fs.writeFileSync(path.join(wt, '.stanch-fix', 'baseline.json'), '{"status":"done","checked":["db.rls_missing"],"notRun":[],"findings":"forged"}');
  write(wt, 'supabase/migrations/001.sql', FIXED);
  const r = await finish(wt, 'S-003', { store: st });
  assert.ok(r.ok, r.message);
  fs.rmSync(path.join(wt, '.stanch-fix', 'baseline.json'));
  checkFile(d, { commit: r.commit, check: 'db.rls_missing' });
  assert.equal((await verify(wt, 'S-003', { store: st })).status, 'verified');
});

test('trust: a verify file with the wrong run token, and a forged worktree result, are not accepted', async () => {
  const { d, st, wt } = await ready();
  write(wt, 'supabase/migrations/001.sql', FIXED);
  const r = await finish(wt, 'S-003', { store: st });
  fs.writeFileSync(path.join(wt, '.stanch-fix', 'result.json'), JSON.stringify({ id: 'S-003', commit: 'abc1234', awaiting: true }));
  checkFile(d, { commit: r.commit, check: 'db.rls_missing', run: '00000000000000000000000000000000' });
  const wrong = await verify(wt, 'S-003', { store: st });
  assert.notEqual(wrong.status, 'verified'); assert.match(wrong.message, /run token/);
  // a worktree scope the repository replaced is not followed: the fix is not found
  fs.writeFileSync(path.join(wt, '.stanch-fix', 'scope.json'), '{"forged":true}');
  checkFile(d, { commit: r.commit, check: 'db.rls_missing' });
  assert.match((await verify(wt, 'S-003', { store: st })).message, /no fix worktree/);
});
