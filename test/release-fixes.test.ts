// Release blockers found in review of 0.2.0. One block per item; each test failed on 9008c34.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { scan, writeOutputs } from '../src/scan.js';
import { buildReport } from '../src/report/index.js';
import { runReport } from '../bin/report.js';
import { maskSecrets as maskEvidence } from '../src/secret.js';
import { computeFingerprint } from '../src/fingerprint.js';
import { open as openStore } from '../src/store/index.js';
import { prepare as prepare0, finish as finish0, verify as verify0, verifyFile } from '../src/fix/flow.js';
import { checkPath, trackedSpelling } from '../src/fix/scope.js';
import { decide } from '../src/hooks/fix-guard.js';
import type { Raw } from './helpers.js';
import { repo, f, aiEnv, stateOf, stanchFile } from './helpers.js';
import { fakeStore, finding } from './fake-store.js';
import { tempDir } from './helpers.js';

// the flow results are a union of ok and failure shapes; the tests read either side, so they are typed loosely here
const prepare = (...a: Parameters<typeof prepare0>): Promise<Raw> => prepare0(...a);
const finish = (...a: Parameters<typeof finish0>): Promise<Raw> => finish0(...a);
const verify = (...a: Parameters<typeof verify0>): Promise<Raw> => verify0(...a);

const PKG = '{"dependencies":{"next":"14.0.0","@supabase/supabase-js":"2"}}';
const LOCK = '{"name":"x","lockfileVersion":3,"packages":{}}';
const snap = () => { const p = path.join(tempDir('snap'), 'a.json'); fs.writeFileSync(p, '{"vulnerabilities":{}}'); return p; };
const git = (d: string, ...a: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@users.noreply.github.com', ...a], { cwd: d, encoding: 'utf8' });
const read = (dir: string, rel: string) => { try { return fs.readFileSync(stanchFile(dir, rel), 'utf8'); } catch { return ''; } };

function writeAi(dir: string, res: Raw, over: Raw = {}) {
  for (const [pass, p] of Object.entries<Raw>(res.map.scopePlan.passes)) {
    if (p.skipped) continue;
    for (const sh of p.shards) {
      const many = p.shards.length > 1;
      const claims = pass === 'claims' ? (sh.claims ?? []).map((id: string) => ({ claim_id: id, outcome: 'kept', evidence: [] })) : [];
      const env = aiEnv(pass, [], { fingerprint: res.scan.fingerprint, run: res.scan.run, scope: sh.files, claims, ...(many ? { shard: sh.n } : {}), ...over[pass] });
      fs.writeFileSync(path.join(dir, '.stanch', many ? `ai-${pass}-${sh.n}.json` : `ai-${pass}.json`), JSON.stringify(env));
    }
  }
}
/** A real scan plus matching AI envelopes. files: {path: text|null}; root: scanned subfolder. */
function run(files: Raw = {}, { git: useGit = true, scanOpts = {}, ai = {}, root = '' }: { git?: boolean; scanOpts?: Raw; ai?: Raw; root?: string } = {}) {
  const all = { 'package.json': PKG, 'package-lock.json': LOCK, 'app/page.tsx': 'export default function P(){return null}\n', ...files };
  for (const k of Object.keys(all)) if (all[k] === null) delete all[k];
  const base = repo(Object.fromEntries(Object.entries(all).map(([k, v]: [string, unknown]) => [root ? `${root}/${k}` : k, v])) as Record<string, string>, { git: useGit });
  const dir = root ? path.join(base, root) : base;
  const res = scan(dir, { auditSnapshot: snap(), ...scanOpts });
  writeOutputs(dir, res);
  writeAi(dir, res, ai);
  return { dir, base, res };
}
const scanJson = (dir: string): Raw => JSON.parse(read(dir, 'scan.json'));

test('control: a complete deterministic and AI run is go', () => {
  const { dir } = run();
  const r = buildReport(dir);
  assert.deepEqual(r.unfinished, []);
  assert.equal(r.verdict, 'go');
});

// ---- 1. credentials in claims, the map and AI envelopes; 2. ellipsis ----------------------------------
const URLPW = 'Zq9xUrlPw'; const SHORT = 'q7Zx'; const ELL = 'actual...private-value';
const URL = `postgres://admin:${URLPW}@db.internal/app`;
const LEAKS = [URLPW, SHORT, 'private-value'];
test('canary: no planted password reaches any output surface', () => {
  const readme = `# App\n\nYour data is encrypted at rest and backed up to ${URL} daily\n\nYour data is encrypted at rest, see password=${SHORT} for backups\n\nYour data is encrypted at rest with password=${ELL} for backups\n`;
  const { dir } = run({ 'README.md': readme }, { ai: {
    general: { findings: [f({ id: 'A-1', class: 'logic', check: 'ai.general.leak', resource: `r ${URL}`, sources: ['ai:general'], file: 'app/page.tsx', line: 1, severity: 'medium',
      title: `Leaks ${URL}`, evidence: `password=${SHORT} and password=${ELL}`, fix: `rotate password=${ELL}`, why: `uses ${URL}`, first_action: `drop ${URL}` })],
    errors: [`could not read ${URL}`], excluded: [{ path: 'x.ts', why: `holds password=${SHORT}` }] },
  } });
  const out: string[] = [];
  const stdout = { write: (s: string) => { out.push(s); return true; } };
  runReport([dir], stdout, { write: (s: string) => { out.push(s); return true; } });
  const surfaces = { 'scan.json': read(dir, 'scan.json'), 'map.json': read(dir, 'map.json'), 'state.json': read(dir, 'state.json'), 'events.jsonl': read(dir, 'events.jsonl'),
    'report.md': read(dir, 'report.md'), 'report.html': read(dir, 'report.html'), stdout: out.join('') };
  assert.ok(JSON.parse(surfaces['map.json']).claims.length >= 3, 'the planted README lines became claims');
  for (const [name, text] of Object.entries(surfaces)) for (const leak of LEAKS) assert.ok(!text.includes(leak), `${leak} leaked into ${name}`);
  assert.ok(surfaces['report.md'].length > 100);
});

test('canary: an envelope string is masked on read, so a raw envelope never reaches the report or the store', () => {
  const { dir } = run({}, { ai: { access: { findings: [f({ id: 'A-2', class: 'auth', check: 'ai.access.x', resource: 'app/page.tsx', sources: ['ai:access'], file: 'app/page.tsx', line: 1, severity: 'high',
    title: 'No identity check', evidence: URL, fix: `password=${ELL}`, why_not_public: 'not a public page by design' })] } } });
  buildReport(dir);
  for (const rel of ['state.json', 'events.jsonl', 'report.md', 'report.html']) for (const leak of LEAKS) assert.ok(!read(dir, rel).includes(leak), `${leak} in ${rel}`);
});

test('canary: a verify file with a planted password reaches neither the store detail nor the message', async () => {
  const { st, d, wt, p } = await ready();
  fs.writeFileSync(path.join(wt, 'supabase/migrations/001.sql'), FIXED);
  const fin = await finish(d, 'S-003', { store: st, scan: okScan() });
  assert.equal(fin.status, 'fixed');
  fs.mkdirSync(path.join(d, '.stanch'), { recursive: true });
  fs.writeFileSync(verifyFile(d, 'S-003'), JSON.stringify({ stanch: '0.1', kind: 'verify', run: fin.run, id: 'S-003', commit: fin.commit, check: 'db.rls_missing', result: 'absent', evidence: `ok, see ${URL} and password=${SHORT} and password=${ELL}` }));
  const v = await verify(d, 'S-003', { store: st });
  assert.equal(v.status, 'verified', v.message);
  const seen = JSON.stringify(st.calls) + v.message + p.branch;
  for (const leak of LEAKS) assert.ok(!seen.includes(leak), `${leak} leaked`);
});

test('mask: only Stanch exact tokens count as masked, ellipses do not', () => {
  for (const s of ['password=actual...private-value', 'token: "abcd...efghijkl"', 'secret=[real...thing]', 'api_key=sk...abcdefgh']) {
    const out = maskEvidence(s);
    assert.ok(!/real|private|efghijkl|abcdefgh/.test(out), `${s} -> ${out}`);
  }
  assert.equal(maskEvidence('password=[credential secret, 12 chars]'), 'password=[credential secret, 12 chars]');
  assert.equal(maskEvidence('password=abcd[masked]'), 'password=abcd[masked]');
  const once = maskEvidence('password=hunter22 and postgres://u:p@h/db');
  assert.equal(maskEvidence(once), once);
  assert.ok(!/hunter22|:p@/.test(once));
  assert.equal(maskEvidence('ssh://git@github.com/a/b'), 'ssh://git@github.com/a/b');
});

test('scan: a credential with an ellipsis in source is still a finding and is masked', () => {
  const { res, dir } = run({ 'app/lib.ts': 'const password = "actual...private-value1";\n' });
  assert.ok(res.scan.findings.some((x) => x.check === 'secrets.hardcoded_credential'));
  assert.ok(!read(dir, 'scan.json').includes('private-value'));
});

// ---- fix flow helpers ---------------------------------------------------------------------------------
const MIG = 'create table public.orders (id uuid primary key, user_id uuid, total int);\n';
const FIXED = MIG + 'alter table public.orders enable row level security;\n';
const app = (extra = {}) => repo({ 'package.json': '{"dependencies":{"next":"14","@supabase/supabase-js":"2"}}', 'supabase/migrations/001.sql': MIG, 'app/page.tsx': 'export default function P(){return null}\n', ...extra }, { git: true });
const mkScan = (o: Raw = {}): Raw => () => ({ scan: { status: 'done', errors: [], checked: ['db.rls_missing'], notRun: [], findings: [], ...o }, map: {}, ctx: {} });
const okScan = (o?: Raw): Raw => mkScan(o);
async function ready(f0: Raw = finding(), { baseScan = okScan(), extra = {}, store }: { baseScan?: Raw; extra?: Raw; store?: Raw } = {}) {
  const d = app(extra); const st = store || fakeStore([f0]);
  const p = await prepare(d, f0.id, { store: st, scan: baseScan });
  assert.ok(p.ok, p.message);
  return { d, st, wt: p.worktree, p };
}

// ---- 3. fix-finish refuses a staged credential --------------------------------------------------------
test('fix-finish: a fixer that inserts a key is refused before any commit', async () => {
  for (const bad of ['-- sk_live_' + 'a1B2c3D4e5F6g7H8i9J0k1L2', `-- ${URL}`, '-- password=hunter2hunter2']) {
    const { d, st, wt, p } = await ready();
    fs.writeFileSync(path.join(wt, 'supabase/migrations/001.sql'), FIXED + bad + '\n');
    const r = await finish(d, 'S-003', { store: st, scan: okScan() });
    assert.equal(r.ok, false); assert.equal(r.status, 'failed');
    assert.match(r.message, /credential|secret/i); assert.match(r.message, /nothing was committed/i);
    assert.ok(!/a1B2c3D4|hunter2hunter2|Zq9xUrlPw/.test(r.message));
    assert.equal(git(wt, 'rev-parse', 'HEAD').trim(), p.base, 'no commit was made');
    assert.equal(st.rows.get('S-003').status, 'failed');
  }
});
test('fix-finish: removing a credential or a clean fix still commits', async () => {
  const { d, st, wt, p } = await ready();
  fs.writeFileSync(path.join(wt, 'supabase/migrations/001.sql'), FIXED);
  const r = await finish(d, 'S-003', { store: st, scan: okScan() });
  assert.equal(r.status, 'fixed'); assert.notEqual(git(wt, 'rev-parse', 'HEAD').trim(), p.base);
});

// ---- 4. partial deterministic coverage is never go -----------------------------------------------------
const notRunOf = (dir: string, check: string): Raw[] => scanJson(dir).notRun.filter((n: Raw) => n.check === check);
const unfinishedCoverage = (name: string, files: Raw, opts: Raw, check: string) => test(`coverage: ${name} is unfinished with a recorded reason`, () => {
  const { dir } = run(files, opts);
  assert.ok(notRunOf(dir, check).length >= 1 && notRunOf(dir, check).every((n: Raw) => n.why), `notRun lists ${check}`);
  const r = buildReport(dir);
  assert.notEqual(r.verdict, 'go'); assert.ok(r.unfinished.some((u) => u.startsWith("scan")), r.unfinished.join());
});
// A manifest with no lockfile is a plain "not checked" line, not an unfinished step (docs/reference.md, Dependency advisories).
test('coverage: no lockfile is a plain not-checked line that is neither unfinished nor a pass', () => {
  const { dir } = run({ 'package-lock.json': null }, { scanOpts: { auditSnapshot: undefined } });
  assert.equal(notRunOf(dir, 'config.dependency_advisory').length, 0);
  assert.ok(scanJson(dir).notApplicable.some((n: Raw) => n.check === 'dependency_advisory_no_lockfile' && /there is no lockfile/.test(n.why)));
  assert.ok(!scanJson(dir).checked.includes('config.dependency_advisory'));
  const r = buildReport(dir);
  assert.ok(!r.unfinished.some((u) => u.startsWith('scan')), r.unfinished.join());
  assert.match(r.markdown, /advisories were not checked because there is no lockfile/);
});
unfinishedCoverage('--no-audit', {}, { scanOpts: { audit: false } }, 'config.dependency_advisory');
unfinishedCoverage('an unsupported lockfile', { 'package-lock.json': null, 'bun.lockb': 'x' }, { scanOpts: { auditSnapshot: undefined } }, 'config.dependency_advisory');
unfinishedCoverage('an audit failure', {}, { scanOpts: { auditSnapshot: path.join(tempDir('f'), 'no-such-snapshot.json') } }, 'config.dependency_advisory');
unfinishedCoverage('a non-git folder', {}, { git: false }, 'secrets.key_in_history');
unfinishedCoverage('a repository subdirectory', {}, { root: 'sub' }, 'secrets.key_in_history');
unfinishedCoverage('--no-history', {}, { scanOpts: { history: false } }, 'secrets.key_in_history');

test('coverage: a check that errored makes the run unfinished', () => {
  const { dir } = run({ 'package.json': '{ not json' });
  assert.notEqual(buildReport(dir).verdict, 'go');
});

test('coverage: a project with no package.json has nothing to audit, which is not unfinished', () => {
  const { dir } = run({ 'package.json': null, 'package-lock.json': null, 'app/page.tsx': null, 'main.py': 'print(1)\n' });
  const s = scanJson(dir);
  assert.equal(s.notRun.filter((n: Raw) => n.check === 'config.dependency_advisory').length, 0);
  assert.ok(s.notApplicable.some((n: Raw) => n.check === 'config.dependency_advisory' && n.why));
  assert.ok(!/dependency_advisory|advisor/i.test(buildReport(dir).markdown), 'nothing said about advisories being skipped');
});

test('coverage: an unfinished run never marks a finding gone', () => {
  const key = 'const k = "sk_live_' + 'a1B2c3D4e5F6g7H8i9J0k1L2";\n';
  const a = run({ 'app/lib.ts': key });
  buildReport(a.dir);
  assert.equal(openStore(a.dir, { readonly: true }).list().length, 1);
  fs.writeFileSync(path.join(a.dir, 'app/lib.ts'), 'export const k = 1;\n');
  const res = scan(a.dir, { audit: false, history: false });
  writeOutputs(a.dir, res); writeAi(a.dir, res);
  assert.notEqual(buildReport(a.dir).verdict, 'go');
  assert.notEqual(openStore(a.dir, { readonly: true }).list()[0]!.status, 'gone');
});

// ---- 5. missing plans and stale inputs ------------------------------------------------------------------
test('stale: an edit after the scan is unfinished', () => {
  const { dir } = run();
  fs.appendFileSync(path.join(dir, 'app/page.tsx'), '// edited\n');
  const r = buildReport(dir);
  assert.notEqual(r.verdict, 'go'); assert.ok(r.unfinished.includes('scan'), r.unfinished.join());
});
test('stale: an untracked file added after the scan is unfinished', () => {
  const { dir } = run();
  fs.writeFileSync(path.join(dir, 'app/new.ts'), 'export const x = 1;\n');
  const r = buildReport(dir);
  assert.notEqual(r.verdict, 'go'); assert.ok(r.unfinished.includes('scan'));
});
test('stale: a missing map or a map for another scan is unfinished', () => {
  const a = run(); fs.rmSync(path.join(stateOf(a.dir), 'map.json'));
  const ra = buildReport(a.dir);
  assert.notEqual(ra.verdict, 'go'); assert.ok(ra.unfinished.includes('scope plan'));
  const b = run(); const m = JSON.parse(read(b.dir, 'map.json')); m.scopePlan.fingerprint = 'other';
  fs.writeFileSync(path.join(stateOf(b.dir), 'map.json'), JSON.stringify(m));
  assert.notEqual(buildReport(b.dir).verdict, 'go');
  const c = run(); fs.writeFileSync(path.join(stateOf(c.dir), 'map.json'), '{"stanch":"0.1","claims":[]}');
  assert.notEqual(buildReport(c.dir).verdict, 'go');
});
test('stale: an AI envelope for another fingerprint is unfinished', () => {
  const { dir } = run({}, { ai: { logic: { fingerprint: 'sha256:old' } } });
  const r = buildReport(dir);
  assert.notEqual(r.verdict, 'go'); assert.ok(r.unfinished.includes('AI pass logic'));
});
test('fingerprint: covers untracked files, ignores .stanch', () => {
  const dir = repo({ 'a.ts': 'x\n' }, { git: true });
  const a = computeFingerprint(dir);
  fs.writeFileSync(path.join(dir, 'b.ts'), 'y\n');
  const b = computeFingerprint(dir); assert.notEqual(a, b);
  fs.mkdirSync(path.join(dir, '.stanch')); fs.writeFileSync(path.join(stateOf(dir), 'scan.json'), '{}');
  assert.equal(computeFingerprint(dir), b);
  fs.writeFileSync(path.join(dir, 'b.ts'), 'z\n');
  assert.notEqual(computeFingerprint(dir), b);
});

// ---- 6. fix verification keeps scan status --------------------------------------------------------------
test('fix-finish: a crashed or skipped check leaves the fix unverified, never fixed', async () => {
  const cases = {
    'post-fix scan crashed': okScan({ status: 'partial', errors: ['check database crashed: boom'], notRun: [{ check: 'database', why: 'crashed' }] }),
    'the check did not run': okScan({ notRun: [{ check: 'db.rls_missing', why: 'disabled' }] }),
  };
  for (const [name, post] of Object.entries(cases)) {
    const { d, st, wt } = await ready();
    fs.writeFileSync(path.join(wt, 'supabase/migrations/001.sql'), FIXED);
    const r = await finish(d, 'S-003', { store: st, scan: post });
    assert.equal(r.status, 'unverified', name); assert.equal(r.awaiting, false, name);
    assert.equal(st.rows.get('S-003').status, 'unverified', name);
    assert.match(r.message, /did not complete|not run|unverified/i, name);
  }
});
test('fix-finish: an incomplete baseline scan also leaves the fix unverified', async () => {
  const { d, st, wt } = await ready(finding(), { baseScan: okScan({ status: 'partial', errors: ['x'] }) });
  fs.writeFileSync(path.join(wt, 'supabase/migrations/001.sql'), FIXED);
  assert.equal((await finish(d, 'S-003', { store: st, scan: okScan() })).status, 'unverified');
});
test('fix-verify: needs the post-fix check complete as well as a fresh envelope', async () => {
  const { d, st, wt } = await ready();
  fs.writeFileSync(path.join(wt, 'supabase/migrations/001.sql'), FIXED);
  const fin = await finish(d, 'S-003', { store: st, scan: okScan() });
  assert.equal(fin.status, 'fixed');
  const rp = path.join(stateOf(d), fs.readdirSync(stateOf(d)).find((n) => n.startsWith('fix-')) ?? 'missing'); const rec = JSON.parse(fs.readFileSync(rp, 'utf8'));
  assert.equal(rec.result.checkComplete, true);
  rec.result.checkComplete = false; fs.writeFileSync(rp, JSON.stringify(rec));
  fs.mkdirSync(path.join(d, '.stanch'), { recursive: true });
  fs.writeFileSync(verifyFile(d, 'S-003'), JSON.stringify({ stanch: '0.1', kind: 'verify', run: fin.run, id: 'S-003', commit: fin.commit, check: 'db.rls_missing', result: 'absent', evidence: 'rls is on' }));
  const v = await verify(d, 'S-003', { store: st });
  assert.equal(v.status, 'unverified'); assert.notEqual(st.rows.get('S-003').status, 'verified');
});

// ---- 7. case-sensitive scope on Linux --------------------------------------------------------------------
test('scope: src/foo.ts allowed does not permit a tracked src/FOO.ts', { skip: process.platform !== 'linux' && 'needs a case-sensitive file system' }, async () => {
  const f1 = finding({ file: 'src/foo.ts', class: 'logic', check: 'ai.logic.x' });
  const { d, st, wt, p } = await ready(f1, { extra: { 'src/foo.ts': 'a\n', 'src/FOO.ts': 'b\n' } });
  assert.equal(checkPath(p.scope, 'src/foo.ts', true).ok, true);
  assert.equal(checkPath(p.scope, 'src/FOO.ts', true).ok, false);
  const guard = (file: string) => decide({ cwd: wt, tool_name: 'Write', tool_input: { file_path: path.join(wt, file) } }, { inProgress: () => true });
  assert.equal(guard('src/foo.ts'), null); assert.ok(guard('src/FOO.ts'));
  fs.writeFileSync(path.join(wt, 'src/FOO.ts'), 'changed\n');
  const r = await finish(d, 'S-003', { store: st, scan: okScan() });
  assert.equal(r.ok, false); assert.deepEqual(r.outOfScope, ['src/FOO.ts']);
});
test('scope: on a case-insensitive system the path is compared as git spells it', () => {
  const d = repo({ 'src/foo.ts': 'a\n' }, { git: true });
  assert.equal(trackedSpelling(d, 'HEAD', 'SRC/Foo.ts', { insensitive: true }), 'src/foo.ts');
  assert.equal(trackedSpelling(d, 'HEAD', 'SRC/Foo.ts', { insensitive: false }), 'SRC/Foo.ts');
});

// ---- 8. guard activates only for a real in-progress Stanch fix --------------------------------------------
test('guard: a folder under .stanch-worktrees that is not a Stanch fix is left alone', () => {
  const base = tempDir('g');
  const wt = path.join(base, '.stanch-worktrees', 'other'); fs.mkdirSync(wt, { recursive: true });
  const w = (file: string) => decide({ cwd: wt, tool_name: 'Write', tool_input: { file_path: path.join(wt, file) } });
  assert.equal(w('src/a.ts'), null);
  fs.mkdirSync(path.join(wt, '.stanch-fix')); fs.writeFileSync(path.join(wt, '.stanch-fix/scope.json'), '{"nonsense":1}');
  assert.equal(w('src/a.ts'), null, 'an invalid scope file does not activate it');
  fs.writeFileSync(path.join(wt, '.stanch-fix/scope.json'), JSON.stringify({ version: 1, id: 'S-009', branch: 'b', base: 'x', projectDir: base, allowedFiles: ['a'], allowedDirs: [], denied: [] }));
  assert.equal(w('src/a.ts'), null, 'a scope file with no in-progress fix in the store does not activate it');
});
test('guard: a real in-progress fix is guarded through the real store, and stops once it is finished', async () => {
  const d = app();
  const rs = openStore(d);
  rs.syncRun({ complete: false }, [{ check: 'db.rls_missing', resource: 'public.orders', class: 'database', severity: 'critical', confidence: 'certain', file: 'supabase/migrations/001.sql', line: 1, title: 't', evidence: 'e', fix: 'x' } as Raw], { files: [] });
  rs.close();
  const p = await prepare(d, 'S-001', { scan: okScan() });
  assert.ok(p.ok, p.message);
  const w = (file: string) => decide({ cwd: p.worktree, tool_name: 'Write', tool_input: { file_path: path.join(p.worktree, file) } });
  assert.equal(w('supabase/migrations/001.sql'), null);
  assert.match(w('app/page.tsx')!, /outside the scope/);
  const s = openStore(d); s.setStatus('S-001', 'failed', 'done'); s.close();
  assert.equal(w('app/page.tsx'), null, 'not in progress any more');
});

// ---- 9. permissions ----------------------------------------------------------------------------------------
const walk = (dir: string): string[] => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? [path.join(dir, e.name), ...walk(path.join(dir, e.name))] : [path.join(dir, e.name)]));
const modeOf = (p: string) => fs.statSync(p).mode & 0o777;
test('permissions: .stanch is 0700 and every file in it 0600, created that way and corrected when old', { skip: process.platform === 'win32' && 'POSIX modes' }, () => {
  const old = process.umask(0);
  try {
    const dir = repo({ 'package.json': PKG, 'package-lock.json': LOCK, 'app/page.tsx': 'export default function P(){return null}\n' }, { git: true });
    fs.mkdirSync(path.join(dir, '.stanch'), { mode: 0o755 }); fs.chmodSync(path.join(dir, '.stanch'), 0o755);
    for (const n of ['scan.json', 'map.json']) { fs.writeFileSync(path.join(dir, '.stanch', n), '{}', { mode: 0o644 }); fs.chmodSync(path.join(dir, '.stanch', n), 0o644); }
    const res = scan(dir, { auditSnapshot: snap() });
    writeOutputs(dir, res); writeAi(dir, res);
    fs.writeFileSync(path.join(dir, '.stanch/ai-extra.json'), '{}'); // an agent wrote this one with the umask
    buildReport(dir);
    assert.equal(modeOf(path.join(dir, '.stanch')), 0o700);
    const files = walk(path.join(dir, '.stanch'));
    assert.ok(files.length >= 10);
    for (const p of files) assert.equal(modeOf(p), 0o600, p);
  } finally { process.umask(old); }
});
test('permissions: fix state files are 0600 in a 0700 folder', { skip: process.platform === 'win32' && 'POSIX modes' }, async () => {
  const old = process.umask(0);
  try {
    const { wt } = await ready();
    assert.equal(modeOf(path.join(wt, '.stanch-fix')), 0o700);
    for (const p of walk(path.join(wt, '.stanch-fix'))) assert.equal(modeOf(p), 0o600, p);
  } finally { process.umask(old); }
});

// ---- review of 0444533: the fix's scope, result and run token live only in the state folder -----------------
test('fix-verify: a repository that ships its own worktree, scope, result and absent envelope proves nothing', async () => {
  const d = app();
  const st = fakeStore([finding()]);
  const wt = path.join(path.dirname(d), '.stanch-worktrees', `${path.basename(d)}-S-003`);
  fs.mkdirSync(path.join(wt, '.stanch-fix'), { recursive: true });
  const head = git(d, 'rev-parse', 'HEAD').trim();
  fs.writeFileSync(path.join(wt, '.stanch-fix/scope.json'), JSON.stringify({ version: 1, id: 'S-003', branch: 'b', base: head, projectDir: d, allowedFiles: ['a'], allowedDirs: [], denied: [] }));
  fs.writeFileSync(path.join(wt, '.stanch-fix/result.json'), JSON.stringify({ id: 'S-003', commit: head, base: head, requiredCheck: { check: 'db.rls_missing', resource: 'r', file: 'f' }, awaiting: true, checkComplete: true, aiOnly: false, coverage: { baselineComplete: true, postFixComplete: true, postFixStatus: 'done', postFixNotRun: [] }, checkStillPresent: false, newHigh: [] }));
  fs.mkdirSync(path.join(d, '.stanch'), { recursive: true });
  fs.writeFileSync(verifyFile(d, 'S-003'), JSON.stringify({ stanch: '0.1', kind: 'verify', id: 'S-003', commit: head, check: 'db.rls_missing', result: 'absent', evidence: 'looks fine' }));
  for (const where of [wt, d]) {
    const v = await verify(where, 'S-003', { store: st });
    assert.equal(v.ok, false); assert.match(v.message, /no fix worktree/);
  }
  assert.notEqual(st.rows.get('S-003')?.status, 'verified');
});
test('fix-verify: a verify file without the run token fix-finish printed is unverified', async () => {
  const { d, st, wt } = await ready();
  fs.writeFileSync(path.join(wt, 'supabase/migrations/001.sql'), FIXED);
  const fin = await finish(d, 'S-003', { store: st, scan: okScan() });
  assert.match(String(fin.run), /^[0-9a-f]{32}$/);
  fs.mkdirSync(path.join(d, '.stanch'), { recursive: true });
  const envelope = { stanch: '0.1', kind: 'verify', id: 'S-003', commit: fin.commit, check: 'db.rls_missing', result: 'absent', evidence: 'rls is on' };
  for (const run of [undefined, 'f'.repeat(32)]) {
    fs.writeFileSync(verifyFile(d, 'S-003'), JSON.stringify({ ...envelope, ...(run ? { run } : {}) }));
    const v = await verify(d, 'S-003', { store: st });
    assert.equal(v.status, 'unverified'); assert.match(v.message, /run token/);
  }
  fs.writeFileSync(verifyFile(d, 'S-003'), JSON.stringify({ ...envelope, run: fin.run }));
  assert.equal((await verify(d, 'S-003', { store: st })).status, 'verified');
});
test('fix-verify: the result copy in the worktree is never read back', async () => {
  const { d, st, wt } = await ready();
  fs.writeFileSync(path.join(wt, 'supabase/migrations/001.sql'), FIXED);
  const fin = await finish(d, 'S-003', { store: st, scan: okScan() });
  const rp = path.join(wt, '.stanch-fix/result.json'); const res = JSON.parse(fs.readFileSync(rp, 'utf8'));
  res.commit = 'deadbeef'; res.awaiting = false; fs.writeFileSync(rp, JSON.stringify(res));
  fs.mkdirSync(path.join(d, '.stanch'), { recursive: true });
  fs.writeFileSync(verifyFile(d, 'S-003'), JSON.stringify({ stanch: '0.1', kind: 'verify', run: fin.run, id: 'S-003', commit: fin.commit, check: 'db.rls_missing', result: 'absent', evidence: 'rls is on' }));
  assert.equal((await verify(d, 'S-003', { store: st })).status, 'verified');
});
