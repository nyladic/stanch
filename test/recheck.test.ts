import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import os from 'node:os';
import { spawnSync } from 'node:child_process';
import { scan, writeOutputs } from '../src/scan.js';
import { buildReport } from '../src/report/index.js';
import { open } from '../src/store/index.js';
import { missingShards } from '../src/plan.js';
import { signFile } from '../src/trust.js';
import { f, aiEnv, repo, PASSES, BUILT, type Raw } from './helpers.js';

const PKG = '{"dependencies":{"next":"14.0.0","@supabase/supabase-js":"2"}}';
const ten = (i: number): string => Array.from({ length: 10 }, (_, k) => `// stripe line ${k + 1} of module ${i}`).join('\n') + '\n';
function app(): Record<string, string> {
  const files: Record<string, string> = { 'package.json': PKG, 'package-lock.json': JSON.stringify({ name: 'x', lockfileVersion: 3, packages: { '': {} } }), 'app/page.tsx': 'export default function P(){ return null }\n', 'app/api/a/route.ts': 'export async function GET(){ return Response.json({}) }\n' };
  for (let i = 0; i < 12; i++) files[`lib/m${String(i).padStart(2, '0')}.ts`] = ten(i) + `export const v${i} = ${i};\n`;
  files['lib/m05.ts'] = "import { v1 } from './m01';\n" + ten(5) + 'export const v5 = v1;\n';
  files['lib/m06.ts'] = "import { v2 } from './m02';\n" + ten(6) + 'export const v6 = v2;\n';
  return files;
}
const SNAP = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-snap-')), 'audit.json');
fs.writeFileSync(SNAP, JSON.stringify({ vulnerabilities: {} }));
// a scan with every deterministic check run, so a full run can be complete
const scanOpts = { history: true, auditSnapshot: SNAP } as const;
const aiFinding = (file: string, line: number, over: Raw = {}): Raw => f({ id: 'A-' + file, check: 'ai.general.issue', resource: file, severity: 'medium', class: 'config', file, line, sources: ['ai:general'], title: 'AI issue in ' + file, evidence: 'quoted line of ' + file, fix: 'fix ' + file, ...over });
/** Write every planned shard's AI file for a scan, as the subagents would. `byFile` finding lists go to the general pass. */
function aiRun(dir: string, res: ReturnType<typeof scan>, byFile: Record<string, Raw[]> = {}, extra: (pass: string, n: number) => Raw = () => ({})): void {
  const fp = res.scan.fingerprint;
  for (const pass of PASSES) {
    const plan = (res.map.scopePlan.passes as Raw)[pass];
    if (plan.skipped) continue;
    for (const s of plan.shards) {
      const name = plan.shards.length > 1 ? `ai-${pass}-${s.n}.json` : `ai-${pass}.json`;
      const findings = pass === 'general' ? s.files.flatMap((x: string) => byFile[x] ?? []) : [];
      fs.writeFileSync(path.join(dir, '.stanch', name), JSON.stringify(aiEnv(pass, findings, { fingerprint: fp, scope: s.files, ...(plan.shards.length > 1 ? { shard: s.n } : {}), ...extra(pass, s.n) })));
    }
  }
}
function fullRun(dir: string, byFile: Record<string, Raw[]> = {}) {
  const res = scan(dir, scanOpts); writeOutputs(dir, res); aiRun(dir, res, byFile);
  return { res, r: buildReport(dir) };
}
/** A re-check as the passes would do it: every checklist item is answered. By default each is judged fixed, with a code line. */
function recheck(dir: string, byFile: Record<string, Raw[]> = {}, answer: 'fixed' | 'still_open' = 'fixed') {
  const res = scan(dir, { ...scanOpts, recheck: true }); writeOutputs(dir, res);
  const checklist = (res.checklist?.items ?? []).map((i) => ({ id: i.id, answer, evidence: [{ file: i.file, line: i.line }] }));
  aiRun(dir, res, byFile, () => ({ checklist }));
  return { res, r: buildReport(dir) };
}
const edit = (dir: string, rel: string, fn: (t: string) => string): void => { const p = path.join(dir, rel); fs.writeFileSync(p, fn(fs.readFileSync(p, 'utf8'))); };
const sidOf = (r: { findings: { file: string; sid?: string }[] }, file: string): string => { const sid = r.findings.find((g) => g.file === file)?.sid; assert.ok(sid, `no id for ${file}`); return sid; };
const sha = (b: Buffer): string => crypto.createHash('sha256').update(b).digest('hex');
const union = (res: ReturnType<typeof scan>): string[] => [...new Set(Object.values(res.map.scopePlan.passes).flatMap((p) => p.files))].sort();
const longDate = (d: Date): string => d.toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });
const cli = (...args: string[]) => spawnSync(process.execPath, [path.join(BUILT, 'bin/stanch.js'), ...args], { encoding: 'utf8', input: '', timeout: 60000 });

test('recheck: a full run stores a hash for every planned file', () => {
  const dir = repo(app(), { git: true });
  edit(dir, 'lib/m03.ts', (t) => t + '// uncommitted edit\n'); // hashes are of bytes, not git
  const { res, r } = fullRun(dir);
  const hashes = res.map.scopePlan.fileHashes ?? [];
  assert.deepEqual(hashes.map((h) => h.path).sort(), union(res));
  assert.ok(union(res).length >= 13);
  for (const { path: file, hash: h } of hashes) assert.equal(h, sha(fs.readFileSync(path.join(dir, file))), file);
  assert.equal(r.verdict, 'go');
  const base = JSON.parse(fs.readFileSync(path.join(dir, '.stanch/baseline.json'), 'utf8'));
  assert.deepEqual(base.fileHashes, hashes);
  assert.match(base.date, /^\d{4}-\d{2}-\d{2}T/);
  assert.ok('commit' in base);
});

test('recheck: only changed, new and importing files are planned for the AI passes, never a file only a finding names', () => {
  const dir = repo(app(), { git: true });
  fullRun(dir, { 'app/api/a/route.ts': [aiFinding('app/api/a/route.ts', 1)] });
  edit(dir, 'lib/m01.ts', (t) => t + '// changed\n');
  fs.writeFileSync(path.join(dir, 'lib/new.ts'), ten(99) + 'export const nw = 1;\n');
  fs.unlinkSync(path.join(dir, 'lib/m02.ts'));
  const res = scan(dir, { ...scanOpts, recheck: true });
  const rc = res.map.scopePlan.recheck as Raw;
  assert.equal(res.map.scopePlan.mode, 'recheck');
  assert.equal(rc.state, 'active');
  assert.deepEqual([...rc.changed].sort(), ['lib/m01.ts', 'lib/new.ts']);
  assert.deepEqual(rc.deleted, ['lib/m02.ts']);
  assert.deepEqual([...rc.importers].sort(), ['lib/m05.ts', 'lib/m06.ts']);
  assert.deepEqual(union(res), ['lib/m01.ts', 'lib/m05.ts', 'lib/m06.ts', 'lib/new.ts']);
  assert.ok(!union(res).includes('app/api/a/route.ts'), 'an unchanged file with an open finding is not read again');
  assert.ok(!union(res).includes('lib/m09.ts'));
});

test("recheck: unchanged files carry their findings with the full run's date", () => {
  const dir = repo(app(), { git: true });
  const first = fullRun(dir, { 'lib/m09.ts': [aiFinding('lib/m09.ts', 2)] });
  const id = sidOf(first.r, 'lib/m09.ts');
  assert.ok(id);
  // the finding is open and its file is unchanged: it is carried, with no AI read of that file
  edit(dir, 'lib/m01.ts', (t) => t + '// changed\n');
  const { r } = recheck(dir);
  const carried = r.findings.find((g) => g.file === 'lib/m09.ts');
  assert.ok(carried, 'the finding in the unchanged file is still reported');
  assert.equal(carried.carried, new Date().toISOString().slice(0, 10));
  assert.equal(carried.sid, id, 'the original id is kept');
  assert.equal(r.verdict, 'go');
});

test('recheck: a finding in a changed file that is not found again is marked fixed', () => {
  const dir = repo(app(), { git: true });
  const first = fullRun(dir, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2)] });
  const id = sidOf(first.r, 'lib/m01.ts');
  assert.ok(id);
  edit(dir, 'lib/m01.ts', (t) => t.replace('line 2 of', 'line two of'));
  const { r } = recheck(dir);
  assert.ok(!r.findings.some((g) => g.file === 'lib/m01.ts'));
  const s = open(dir, { readonly: true });
  assert.equal(s.get(id)?.status, 'gone');
  s.close();
  assert.match(r.markdown, new RegExp(`${id}[^\\n]*fixed`));
});

test('recheck: more than a third changed asks for a full check and plans no AI pass', () => {
  const dir = repo(app(), { git: true });
  fullRun(dir);
  for (let i = 0; i < 5; i++) edit(dir, `lib/m0${i}.ts`, (t) => t + '// changed\n');
  const res = scan(dir, { ...scanOpts, recheck: true });
  assert.equal((res.map.scopePlan.recheck as Raw).state, 'needs-full');
  for (const p of Object.values(res.map.scopePlan.passes)) assert.equal(p.skipped, true);
  writeOutputs(dir, res);
  assert.deepEqual(missingShards(dir), []);
  const out = cli('scan', dir, '--recheck', `--audit-snapshot=${SNAP}`);
  assert.equal(out.status, 0);
  assert.match(out.stdout, /full check is needed[^\n]*\/stanch:check full/);
  // a changed plan asks for a full check too, with nothing edited
  const dir2 = repo(app(), { git: true });
  fullRun(dir2);
  const bp = path.join(dir2, '.stanch/baseline.json');
  const b = JSON.parse(fs.readFileSync(bp, 'utf8')); b.planSignature = 'other'; fs.writeFileSync(bp, JSON.stringify(b)); signFile(bp, b);
  const res2 = scan(dir2, { ...scanOpts, recheck: true });
  assert.equal((res2.map.scopePlan.recheck as Raw).state, 'needs-full');
  assert.match((res2.map.scopePlan.recheck as Raw).reason, /plan changed/);
});

test('recheck: a baseline saved before the coverage rule is refused and a full check is required', () => {
  const dir = repo(app(), { git: true });
  fullRun(dir);
  const bp = path.join(dir, '.stanch/baseline.json');
  const b = JSON.parse(fs.readFileSync(bp, 'utf8')); delete b.coverageVersion; fs.writeFileSync(bp, JSON.stringify(b)); signFile(bp, b);
  const res = scan(dir, { ...scanOpts, recheck: true });
  const rc = res.map.scopePlan.recheck as Raw;
  assert.equal(res.map.scopePlan.mode, 'full');
  assert.equal(rc.state, 'fallback');
  assert.match(rc.reason, /older version of Stanch/);
  assert.ok(res.map.scopePlan.passes.access.files.length > 0);
  // a baseline with a different version number or a non-number is refused the same way
  for (const bad of [1, 99, '2', null]) {
    b.coverageVersion = bad; fs.writeFileSync(bp, JSON.stringify(b)); signFile(bp, b);
    assert.equal((scan(dir, { ...scanOpts, recheck: true }).map.scopePlan.recheck as Raw).state, 'fallback');
  }
});

test('recheck: without an earlier complete full run it says so and falls back to full', () => {
  const dir = repo(app(), { git: true });
  const res = scan(dir, { ...scanOpts, recheck: true });
  assert.equal(res.map.scopePlan.mode, 'full');
  assert.equal((res.map.scopePlan.recheck as Raw).state, 'fallback');
  assert.ok(res.map.scopePlan.passes.access.files.length > 0);
  const out = cli('scan', dir, '--recheck', `--audit-snapshot=${SNAP}`);
  assert.match(out.stdout, /no earlier complete full check/i);
  // a full run that did not finish leaves no baseline
  const dir2 = repo(app(), { git: true });
  const r2 = scan(dir2, scanOpts); writeOutputs(dir2, r2); aiRun(dir2, r2);
  fs.unlinkSync(path.join(dir2, '.stanch/ai-access.json'));
  assert.equal(buildReport(dir2).verdict, 'inconclusive');
  assert.ok(!fs.existsSync(path.join(dir2, '.stanch/baseline.json')));
  assert.equal((scan(dir2, { ...scanOpts, recheck: true }).map.scopePlan.recheck as Raw).state, 'fallback');
});

test('recheck: a carried file whose hash no longer matches blocks a go', () => {
  const dir = repo(app(), { git: true });
  fullRun(dir);
  edit(dir, 'lib/m01.ts', (t) => t + '// changed\n');
  const res = scan(dir, { ...scanOpts, recheck: true }); writeOutputs(dir, res); aiRun(dir, res);
  assert.equal(buildReport(dir).verdict, 'go');
  const mp = path.join(dir, '.stanch/map.json');
  const m = JSON.parse(fs.readFileSync(mp, 'utf8'));
  m.scopePlan.recheck.carriedFiles.find((c: Raw) => c.path === 'lib/m09.ts').hash = '0'.repeat(64);
  fs.writeFileSync(mp, JSON.stringify(m));
  const r = buildReport(dir);
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, /carried file lib\/m09\.ts/);
});

test("report: a re-check names the date of the full run and lists the files reviewed now", () => {
  const dir = repo(app(), { git: true });
  fullRun(dir);
  edit(dir, 'lib/m01.ts', (t) => t + '// changed\n');
  fs.writeFileSync(path.join(dir, 'lib/new.ts'), ten(99));
  const { r } = recheck(dir);
  const today = longDate(new Date());
  assert.match(r.markdown, new RegExp(`Re-check\\. 2 files changed since the full check on ${today}, and these were reviewed again\\. \\d+ unchanged files kept that check's review\\.`));
  for (const x of ['lib/m01.ts (changed)', 'lib/new.ts (new)', 'lib/m05.ts (imports a changed file, a heuristic)']) assert.ok(r.markdown.includes(x), x);
  assert.match(fs.readFileSync(path.join(dir, '.stanch/report.html'), 'utf8'), /Re-check\. 2 files changed/);
});

test("recheck: each pass gets the last run's open findings for its files as a checklist and must answer each with a code line", () => {
  const dir = repo(app(), { git: true });
  const first = fullRun(dir, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2)], 'lib/m03.ts': [aiFinding('lib/m03.ts', 4)] });
  const id1 = sidOf(first.r, 'lib/m01.ts');
  const id3 = sidOf(first.r, 'lib/m03.ts');
  edit(dir, 'lib/m01.ts', (t) => t + '// changed\n');
  edit(dir, 'lib/m03.ts', (t) => t + '// changed\n');
  const res = scan(dir, { ...scanOpts, recheck: true }); writeOutputs(dir, res);
  const items = res.checklist?.items ?? [];
  assert.deepEqual(items.map((i) => i.id).sort(), [id1, id3].sort());
  const it = items.find((i) => i.id === id1)!;
  assert.equal(it.file, 'lib/m01.ts'); assert.equal(it.line, 2); assert.equal(it.fix, 'fix lib/m01.ts'); assert.match(it.cause, /quoted line/);
  const out = cli('checklist', dir, '--pass=general', '--shard=1');
  assert.match(out.stdout, new RegExp(`${id1}[^\\n]*lib/m01\\.ts:2`));
  assert.match(out.stdout, /may be wrong/); assert.match(out.stdout, /still_open or fixed/); assert.match(out.stdout, /code line/);
  assert.match(out.stdout, /before you look for new problems/i);
  const answer = (a: Raw[]) => () => ({ checklist: a });
  const ev = (file: string, line: number) => [{ file, line }];
  // an answer without a code line is rejected: the pass is unfinished
  aiRun(dir, res, {}, () => answer([{ id: id1, answer: 'still_open' }, { id: id3, answer: 'fixed', evidence: ev('lib/m03.ts', 4) }])());
  const bad = buildReport(dir);
  assert.equal(bad.verdict, 'inconclusive');
  assert.match(bad.markdown, new RegExp(`checklist answer for ${id1}[^\\n]*no code line`));
  // missing answers are rejected too
  aiRun(dir, res, {}, () => answer([])());
  assert.match(buildReport(dir).markdown, new RegExp(`checklist answer for ${id3}`));
  // good answers: still_open keeps the same id, fixed retires the finding
  aiRun(dir, res, {}, () => answer([{ id: id1, answer: 'still_open', evidence: ev('lib/m01.ts', 2) }, { id: id3, answer: 'fixed', evidence: ev('lib/m03.ts', 4) }])());
  const ok = buildReport(dir);
  assert.equal(ok.verdict, 'go');
  assert.ok(ok.findings.some((g) => g.sid === id1));
  assert.ok(!ok.findings.some((g) => g.sid === id3));
  const s = open(dir, { readonly: true });
  assert.equal(s.get(id3)?.status, 'gone'); assert.equal(s.get(id1)?.status, 'open');
  s.close();
});

test('recheck: a finding the user marked not a problem is not raised again unless its lines changed', () => {
  for (const edited of ['far', 'near'] as const) {
    const dir = repo(app(), { git: true });
    const first = fullRun(dir, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2)] });
    const id = sidOf(first.r, 'lib/m01.ts');
    const s = open(dir); s.setStatus(id, 'wont_fix', 'not a problem'); s.close();
    if (edited === 'far') edit(dir, 'lib/m01.ts', (t) => t + '// far from the finding\n');
    else edit(dir, 'lib/m01.ts', (t) => t.replace('line 3 of', 'line three of'));
    const res = scan(dir, { ...scanOpts, recheck: true }); writeOutputs(dir, res);
    const dn = res.checklist?.doNotRaise ?? [];
    assert.equal(dn.length, 1, edited); assert.equal(dn[0]!.id, id); assert.equal(dn[0]!.changed, edited === 'near');
    assert.match(cli('checklist', dir, '--pass=general', '--shard=1').stdout, /do not raise again unless the code changed/i);
    aiRun(dir, res, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2)] });
    const r = buildReport(dir);
    assert.equal(r.findings.some((g) => g.file === 'lib/m01.ts'), edited === 'near', edited);
    const st = open(dir, { readonly: true });
    assert.equal(st.get(id)?.status, edited === 'far' ? 'wont_fix' : 'wont_fix', edited);
    st.close();
  }
});

// ---- an unchanged file is never re-read, and nothing in it is marked fixed
const SQL_OPEN = 'create table public.orders (id int);\n';
const SQL_LOCKED = 'create table public.orders (id int);\nalter table public.orders enable row level security;\n';
const withSql = (sql = SQL_OPEN): Record<string, string> => ({ ...app(), 'supabase/migrations/0001.sql': sql });
const sidsOf = (r: { findings: { sid?: string; check: string; file: string }[] }): Record<string, string | undefined> => Object.fromEntries(r.findings.map((g) => [`${g.check}@${g.file}`, g.sid]));

test('recheck: one new file with unchanged files carrying scan and AI findings marks none fixed and keeps every id', () => {
  const dir = repo(withSql(), { git: true });
  const first = fullRun(dir, { 'lib/m09.ts': [aiFinding('lib/m09.ts', 2)], 'app/api/a/route.ts': [aiFinding('app/api/a/route.ts', 1)] });
  const before = sidsOf(first.r);
  assert.ok(Object.keys(before).some((k) => k.startsWith('db.')), 'the fixture has a scan finding');
  assert.ok(Object.keys(before).filter((k) => k.startsWith('ai.')).length === 2);
  fs.writeFileSync(path.join(dir, 'lib/new.ts'), ten(77) + 'export const nw = 1;\n');
  const { res, r } = recheck(dir);
  assert.deepEqual((res.map.scopePlan.recheck as Raw).reviewed, ['lib/new.ts']);
  assert.deepEqual(sidsOf(r), before, 'every finding is still reported under its own id');
  assert.doesNotMatch(r.markdown, /marked gone|fixed\)/);
  const s = open(dir, { readonly: true });
  assert.equal(s.list().filter((x) => x.status === 'gone').length, 0);
  s.close();
});

test('recheck: a scan finding in a changed file that the scan no longer reports is marked fixed', () => {
  const dir = repo(withSql(), { git: true });
  const first = fullRun(dir, { 'lib/m09.ts': [aiFinding('lib/m09.ts', 2)] });
  const scanId = sidOf(first.r, 'supabase/migrations/0001.sql');
  const aiId = sidOf(first.r, 'lib/m09.ts');
  fs.writeFileSync(path.join(dir, 'supabase/migrations/0001.sql'), SQL_LOCKED);
  const { r } = recheck(dir);
  const s = open(dir, { readonly: true });
  assert.equal(s.get(scanId)?.status, 'gone');
  assert.equal(s.get(aiId)?.status, 'open');
  s.close();
  assert.ok(!r.findings.some((g) => g.file === 'supabase/migrations/0001.sql' && g.check.startsWith('db.')));
  assert.match(r.markdown, new RegExp(`${scanId}[^\\n]*fixed`));
  assert.ok(r.findings.some((g) => g.sid === aiId));
});

test('recheck: ids of scan findings stay stable across a re-check, and a re-raised finding keeps the id the checklist confirmed', () => {
  const dir = repo(withSql(), { git: true });
  const first = fullRun(dir, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2)] });
  const before = sidsOf(first.r);
  edit(dir, 'lib/m01.ts', (t) => t + '// changed\n');
  // the pass confirms the finding and, quoting other words, raises it again: the old id must win
  const res = scan(dir, { ...scanOpts, recheck: true }); writeOutputs(dir, res);
  const item = res.checklist!.items[0]!;
  aiRun(dir, res, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2, { evidence: 'a different quote of the same problem' })] }, () => ({ checklist: [{ id: item.id, answer: 'still_open', evidence: [{ file: item.file, line: item.line }] }] }));
  const r = buildReport(dir);
  assert.deepEqual(sidsOf(r), before);
  assert.equal(r.findings.filter((g) => g.file === 'lib/m01.ts').length, 1);
});

// ---- a second full run: ids, and when a finding may be marked gone
/** A full run after an earlier one: the passes get the checklist, and `answer` decides what each item is answered. */
function secondFull(dir: string, byFile: Record<string, Raw[]>, answer: (item: { id: string; file: string; line: number }) => Raw) {
  const res = scan(dir, scanOpts); writeOutputs(dir, res);
  const checklist = (res.checklist?.items ?? []).flatMap((i) => { const a = answer(i); return a ? [a] : []; });
  aiRun(dir, res, byFile, () => ({ checklist }));
  return { res, r: buildReport(dir) };
}
const fixedAnswer = (i: { id: string; file: string; line: number }): Raw => ({ id: i.id, answer: 'fixed', evidence: [{ file: i.file, line: i.line }] });
const openAnswer = (i: { id: string; file: string; line: number }): Raw => ({ id: i.id, answer: 'still_open', evidence: [{ file: i.file, line: i.line }] });

test('full: a second full run that re-raises a finding in other words keeps its id', () => {
  const dir = repo(app(), { git: true });
  const first = fullRun(dir, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2)] });
  const id = sidOf(first.r, 'lib/m01.ts');
  const { res, r } = secondFull(dir, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2, { evidence: 'the same problem, quoted in other words' })] }, openAnswer);
  assert.deepEqual((res.checklist?.items ?? []).map((i) => i.id), [id], 'the full run passes get the last run open findings');
  assert.equal(sidOf(r, 'lib/m01.ts'), id);
  assert.equal(r.findings.filter((g) => g.file === 'lib/m01.ts').length, 1);
  const s = open(dir, { readonly: true });
  assert.equal(s.list().length, 1); assert.equal(s.get(id)?.status, 'open');
  s.close();
});

test('full: a finding is marked gone only on a fixed answer with a code line or a deleted file', () => {
  const dir = repo(app(), { git: true });
  const first = fullRun(dir, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2)], 'lib/m02.ts': [aiFinding('lib/m02.ts', 2)], 'lib/m03.ts': [aiFinding('lib/m03.ts', 2)] });
  const [a, b, c] = ['lib/m01.ts', 'lib/m02.ts', 'lib/m03.ts'].map((x) => sidOf(first.r, x)) as [string, string, string];
  fs.unlinkSync(path.join(dir, 'lib/m03.ts'));
  // m01 is answered fixed with a code line, m02 fixed with none: that answer is rejected
  const bad = secondFull(dir, {}, (i) => (i.id === a ? fixedAnswer(i) : i.id === b ? { id: b, answer: 'fixed' } : null));
  assert.equal(bad.r.verdict, 'inconclusive');
  let s = open(dir, { readonly: true });
  assert.deepEqual([a, b, c].map((id) => s.get(id)?.status), ['open', 'open', 'open'], 'an incomplete run retires nothing');
  s.close();
  const good = secondFull(dir, {}, (i) => (i.id === a || i.id === b ? fixedAnswer(i) : null));
  assert.equal(good.r.verdict, 'go');
  s = open(dir, { readonly: true });
  assert.deepEqual([a, b, c].map((id) => s.get(id)?.status), ['gone', 'gone', 'gone']);
  s.close();
});

test('full: a finding a complete run neither answers nor re-raises stays open and is reported as not confirmed', () => {
  const dir = repo(app(), { git: true });
  const first = fullRun(dir, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2)] });
  const id = sidOf(first.r, 'lib/m01.ts');
  const res = scan(dir, scanOpts);
  res.checklist = { fingerprint: res.scan.fingerprint, items: [], doNotRaise: [] }; // the pass was given no item for it, so it cannot answer
  writeOutputs(dir, res); aiRun(dir, res);
  const r = buildReport(dir);
  assert.equal(r.verdict, 'go');
  const s = open(dir, { readonly: true });
  assert.equal(s.get(id)?.status, 'open');
  s.close();
  assert.equal(sidOf(r, 'lib/m01.ts'), id, 'it is still listed under its id');
  assert.match(r.markdown, new RegExp(`${id}[^\\n]*was not confirmed this run`));
  assert.doesNotMatch(r.markdown, new RegExp(`${id}[^\\n]*fixed`));
});

// ---- same_as binds a re-raise to its checklist id; reports are idempotent; stale shard files go
test('same_as: a finding that names a checklist id for the same file keeps that id, whatever check slug it uses', () => {
  const dir = repo(app(), { git: true });
  const first = fullRun(dir, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2)] });
  const id = sidOf(first.r, 'lib/m01.ts');
  const again = aiFinding('lib/m01.ts', 3, { check: 'ai.logic.another_slug', resource: 'another resource', evidence: 'quoted differently', same_as: id });
  const { r } = secondFull(dir, { 'lib/m01.ts': [again] }, openAnswer);
  assert.equal(r.verdict, 'go');
  assert.equal(r.findings.filter((g) => g.file === 'lib/m01.ts').length, 1);
  assert.equal(sidOf(r, 'lib/m01.ts'), id);
  const s = open(dir, { readonly: true });
  assert.equal(s.list().length, 1);
  s.close();
  assert.match(r.markdown, /re-raised with same_as: 1/);
});

test('same_as: a checklist id for another file is rejected, and an exact re-raise without same_as is counted', () => {
  const dir = repo(app(), { git: true });
  const first = fullRun(dir, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2)], 'lib/m02.ts': [aiFinding('lib/m02.ts', 2)] });
  const id1 = sidOf(first.r, 'lib/m01.ts');
  const wrong = aiFinding('lib/m02.ts', 2, { check: 'ai.logic.elsewhere', same_as: id1 });
  const bad = secondFull(dir, { 'lib/m01.ts': [], 'lib/m02.ts': [wrong] }, openAnswer);
  assert.equal(bad.r.verdict, 'inconclusive');
  assert.match(bad.r.markdown, new RegExp(`same_as ${id1}[^\\n]*another file`));
  const dir2 = repo(app(), { git: true });
  fullRun(dir2, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2)] });
  const exact = secondFull(dir2, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2)] }, openAnswer);
  assert.match(exact.r.markdown, /re-raised without same_as: 1/);
});

test('report: building the report twice is idempotent', () => {
  const dir = repo(app(), { git: true });
  const first = fullRun(dir, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2), aiFinding('lib/m01.ts', 3, { check: 'ai.logic.near_twin', evidence: 'close by' })], 'lib/m02.ts': [aiFinding('lib/m02.ts', 2)] });
  const id1 = sidOf(first.r, 'lib/m01.ts');
  secondFull(dir, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 3, { check: 'ai.logic.third_slug', evidence: 'worded again', same_as: id1 })], 'lib/m02.ts': [aiFinding('lib/m02.ts', 2, { evidence: 'worded again too' })] }, openAnswer);
  const ids = (): string[] => { const s = open(dir, { readonly: true }); const out = s.list().map((x) => `${x.id}:${x.status}`); s.close(); return out; };
  const once = ids();
  const a = buildReport(dir); const b = buildReport(dir);
  assert.deepEqual(ids(), once, 'building again adds and retires nothing');
  assert.deepEqual(b.findings.map((g) => g.sid), a.findings.map((g) => g.sid));
  const s = open(dir, { readonly: true }); const runs = s.lastRun(); s.close();
  assert.equal(runs?.added, 0);
});

test('scan: shard files left by an earlier run are removed by the next scan', () => {
  const dir = repo(app(), { git: true });
  fullRun(dir, {});
  fs.writeFileSync(path.join(dir, '.stanch/ai-general.json'), JSON.stringify(aiEnv('general', [aiFinding('lib/m01.ts', 2)])));
  fs.writeFileSync(path.join(dir, '.stanch/ai-access-7.json'), '{}');
  writeOutputs(dir, scan(dir, scanOpts));
  assert.deepEqual(fs.readdirSync(path.join(dir, '.stanch')).filter((n) => /^ai-.*\.json$/.test(n)), []);
});

test('claims: a promise finding keeps its id when the note around it changes', () => {
  const files = { ...app(), 'README.md': 'All data is encrypted at rest.\n' };
  const dir = repo(files, { git: true });
  const run = (note: string) => {
    const res = scan(dir, scanOpts); writeOutputs(dir, res);
    const id = res.map.claims[0]!.claim_id;
    aiRun(dir, res, {}, (pass) => (pass === 'claims' ? { claims: [{ claim_id: id, outcome: 'broken', evidence: [{ file: 'lib/m01.ts', line: 1 }], note }], ...(res.checklist ? { checklist: res.checklist.items.map((i) => openAnswer(i)) } : {}) } : { ...(res.checklist ? { checklist: res.checklist.items.map((i) => openAnswer(i)) } : {}) }));
    return buildReport(dir);
  };
  const a = run('nothing encrypts the data');
  const b = run('no encryption call exists anywhere');
  assert.deepEqual(b.findings.filter((g) => g.class === 'claims').map((g) => g.sid), a.findings.filter((g) => g.class === 'claims').map((g) => g.sid));
  assert.ok(a.findings.some((g) => g.class === 'claims'));
  const s = open(dir, { readonly: true });
  assert.equal(s.list().filter((x) => x.status === 'gone').length, 0);
  s.close();
});

// ---- whole-branch review round 1
test('a finding found in a re-check and left unconfirmed later is never dropped from a go', () => {
  const dir = repo(app(), { git: true });
  fullRun(dir, {});
  const original = fs.readFileSync(path.join(dir, 'lib/m01.ts'), 'utf8');
  edit(dir, 'lib/m01.ts', (t) => t + '// changed\n');
  const found = recheck(dir, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2, { severity: 'high' })] });
  assert.ok(found.r.findings.some((g) => g.file === 'lib/m01.ts'));
  fs.writeFileSync(path.join(dir, 'lib/m01.ts'), original); // back to the bytes the full run had
  const again = recheck(dir, {});
  assert.notEqual(again.r.verdict, 'go', 'the open high finding is not shown, so the run cannot be a go');
  assert.match(again.r.markdown, /open finding/);
});

test('a missing checklist with open AI findings to answer makes the run unfinished', () => {
  const dir = repo(app(), { git: true });
  const first = fullRun(dir, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2)] });
  const id = sidOf(first.r, 'lib/m01.ts');
  const res = scan(dir, scanOpts); writeOutputs(dir, res);
  assert.deepEqual((res.checklist?.items ?? []).map((i) => i.id), [id]);
  aiRun(dir, res, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2)] });
  fs.rmSync(path.join(dir, '.stanch', 'checklist.json'), { force: true });
  const r = buildReport(dir);
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, /checklist/);
});

// ---- round 12: a fixed answer must point at the finding's own file, or at a file that changed since the full check
function recheckWith(dir: string, evidenceFile: (item: { file: string; line: number }) => string) {
  const res = scan(dir, { ...scanOpts, recheck: true }); writeOutputs(dir, res);
  const checklist = (res.checklist?.items ?? []).map((i) => ({ id: i.id, answer: 'fixed', evidence: [{ file: evidenceFile(i), line: i.line }] }));
  aiRun(dir, res, {}, () => ({ checklist }));
  return buildReport(dir);
}
function openFinding() {
  const dir = repo(app(), { git: true });
  const first = fullRun(dir, { 'lib/m01.ts': [aiFinding('lib/m01.ts', 2)] });
  edit(dir, 'lib/m01.ts', (t) => t + '// edited\n');
  return { dir, id: sidOf(first.r, 'lib/m01.ts') };
}
test('a fixed answer with evidence in an unrelated unchanged file is rejected and the run is inconclusive', () => {
  const { dir, id } = openFinding();
  const r = recheckWith(dir, () => 'lib/m02.ts');
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, new RegExp(`checklist answer for ${id}[^\\n]*rejected`));
  const s = open(dir, { readonly: true });
  assert.equal(s.get(id)?.status, 'open');
  s.close();
});
test('a fixed answer with evidence in the finding own file is accepted', () => {
  const { dir, id } = openFinding();
  const r = recheckWith(dir, (i) => i.file);
  assert.equal(r.verdict, 'go');
  const s = open(dir, { readonly: true });
  assert.equal(s.get(id)?.status, 'gone');
  s.close();
});
test('a fixed answer with evidence in a different file that changed since the full check (a middleware fix) is accepted', () => {
  const { dir, id } = openFinding();
  edit(dir, 'lib/m03.ts', (t) => t + '// the fix lives here\n');
  const r = recheckWith(dir, () => 'lib/m03.ts');
  assert.notEqual(r.verdict, 'inconclusive');
  const s = open(dir, { readonly: true });
  assert.equal(s.get(id)?.status, 'gone');
  s.close();
});

test('recheck: a re-check begun on a baseline from before the coverage rule cannot give a go after an upgrade', () => {
  const dir = repo(app(), { git: true });
  fullRun(dir);
  edit(dir, 'lib/m01.ts', (t) => t + '// changed\n');
  const res = scan(dir, { ...scanOpts, recheck: true }); writeOutputs(dir, res);
  assert.equal((res.map.scopePlan.recheck as Raw).state, 'active');
  const checklist = (res.checklist?.items ?? []).map((i) => ({ id: i.id, answer: 'fixed', evidence: [{ file: i.file, line: i.line }] }));
  aiRun(dir, res, {}, () => ({ checklist }));
  // what an older build left behind: the baseline in earlier.json has no coverage version
  const ep = path.join(dir, '.stanch/earlier.json');
  const e = JSON.parse(fs.readFileSync(ep, 'utf8')); delete e.baseline.coverageVersion; fs.writeFileSync(ep, JSON.stringify(e)); signFile(ep, e);
  const r = buildReport(dir);
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, /older version of Stanch/);
});

/** A repo that ships its own baseline: a complete-looking one with the current coverage version, not signed by this machine's key. */
function forgeBaseline(dir: string, mode: 'unsigned' | 'wrong-sig' | 'edited'): void {
  const bp = path.join(dir, '.stanch/baseline.json'); const ep = path.join(dir, '.stanch/earlier.json');
  const base = JSON.parse(fs.readFileSync(bp, 'utf8'));
  base.coverageVersion = 2;
  fs.writeFileSync(bp, JSON.stringify(base) + '\n');
  fs.writeFileSync(ep, JSON.stringify({ fingerprint: JSON.parse(fs.readFileSync(path.join(dir, '.stanch/scan.json'), 'utf8')).fingerprint, baseline: base }) + '\n');
  for (const p of [bp, ep]) {
    if (mode === 'unsigned') fs.rmSync(p + '.sig', { force: true });
    if (mode === 'wrong-sig') fs.writeFileSync(p + '.sig', 'ab'.repeat(32));
  }
}
test('trust: a baseline the repo ships without this machine\'s signature is ignored and the re-check is a full check', () => {
  for (const mode of ['unsigned', 'wrong-sig'] as const) {
    const dir = repo(app(), { git: true });
    fullRun(dir);
    forgeBaseline(dir, mode);
    edit(dir, 'lib/m01.ts', (t) => t + '// changed\n');
    const res = scan(dir, { ...scanOpts, recheck: true });
    assert.equal((res.map.scopePlan.recheck as Raw).state, 'fallback', mode);
  }
});
test('trust: a baseline edited after Stanch signed it is ignored', () => {
  const dir = repo(app(), { git: true });
  fullRun(dir);
  const bp = path.join(dir, '.stanch/baseline.json');
  const base = JSON.parse(fs.readFileSync(bp, 'utf8'));
  base.fileHashes = [];
  fs.writeFileSync(bp, JSON.stringify(base) + '\n');
  assert.equal((scan(dir, { ...scanOpts, recheck: true }).map.scopePlan.recheck as Raw).state, 'fallback');
});
test('trust: an earlier.json the repo ships cannot carry a review, so the report is not a go', () => {
  const dir = repo(app(), { git: true });
  fullRun(dir);
  edit(dir, 'lib/m01.ts', (t) => t + '// changed\n');
  const res = scan(dir, { ...scanOpts, recheck: true }); writeOutputs(dir, res);
  assert.equal((res.map.scopePlan.recheck as Raw).state, 'active');
  const checklist = (res.checklist?.items ?? []).map((i) => ({ id: i.id, answer: 'fixed', evidence: [{ file: i.file, line: i.line }] }));
  aiRun(dir, res, {}, () => ({ checklist }));
  const ep = path.join(dir, '.stanch/earlier.json');
  const e = JSON.parse(fs.readFileSync(ep, 'utf8')); e.baseline.coverageVersion = 2; e.baseline.fileHashes = []; fs.writeFileSync(ep, JSON.stringify(e)); // content changes, signature stays
  const r = buildReport(dir);
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, /missing or was saved by an older version/);
});
test('trust: a genuine baseline signed on this machine still carries a re-check', () => {
  const dir = repo(app(), { git: true });
  fullRun(dir);
  edit(dir, 'lib/m01.ts', (t) => t + '// changed\n');
  assert.equal((scan(dir, { ...scanOpts, recheck: true }).map.scopePlan.recheck as Raw).state, 'active');
});
test('trust: the key lives outside the repo and is private', () => {
  const dir = repo(app(), { git: true });
  fullRun(dir);
  const key = path.join(process.env['STANCH_KEY_DIR'] ?? '', 'baseline.key');
  assert.ok(fs.existsSync(key));
  assert.ok(!path.resolve(key).startsWith(path.resolve(dir)));
  assert.equal(fs.statSync(key).mode & 0o777, 0o600);
});

test('verdict: vendored folders and generated files are out of the plan by design and still reach go', () => {
  const files = { ...app(), 'vendor/lib/dep.ts': ten(90) + 'export const d = 1;\n', 'public/app.min.js': 'var a=1;\n', 'src/api.generated.ts': '// generated\nexport const g = 1;\n', 'lib/auto.ts': '// @generated by tool\nexport const z = 1;\n' };
  const dir = repo(files, { git: true });
  const res = scan(dir, scanOpts); writeOutputs(dir, res);
  const planned = union(res);
  for (const x of ['vendor/lib/dep.ts', 'public/app.min.js', 'src/api.generated.ts', 'lib/auto.ts']) assert.ok(!planned.includes(x), `${x} must not be planned`);
  aiRun(dir, res);
  const r = buildReport(dir);
  assert.equal(r.verdict, 'go');
  assert.ok(!r.markdown.includes('Planned files not read'));
});
test('verdict: a shard that skips a real planned source file makes the pass partial', () => {
  const dir = repo(app(), { git: true });
  const res = scan(dir, scanOpts); writeOutputs(dir, res);
  aiRun(dir, res, {}, (pass, n) => (pass === 'general' && n === 1 ? { scope: ((res.map.scopePlan.passes as Raw)['general'].shards[0].files as string[]).slice(1) } : {}));
  const r = buildReport(dir);
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, /Planned files not read/);
});
