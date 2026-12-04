import test from 'node:test';
import { STRIPE_LIVE_CANARY_STORE } from './fake-secrets.js';
import { BUILT, type Raw } from './helpers.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { open } from '../src/store/index.js';
import { buildReport } from '../src/report/index.js';
import { f, scanEnv, allAi, tmpProject, bindProject } from './helpers.js';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-store-'));
const fnd = (o: Raw = {}) => ({ ...f(), evidences: [o.evidence ?? 'create table orders (id int)'], ...o });
const run = (s: Raw, findings: Raw[], { complete = true, files, renames, exists }: Raw = {}) =>
  s.syncRun({ complete, renames, exists: exists ?? (() => true) }, findings, { files: files ?? findings.map((g: Raw) => g.file) });

test('two runs give stable ids', () => {
  const dir = tmp(); const s = open(dir);
  const a = run(s, [fnd(), fnd({ check: 'secrets.key', resource: 'KEY', file: 'a.js', evidence: 'k = abc' })]);
  const b = run(s, [fnd({ line: 30 }), fnd({ check: 'secrets.key', resource: 'KEY', file: 'a.js', evidence: 'k = abc' })]);
  assert.deepEqual(a.ids, ['S-001', 'S-002']);
  assert.deepEqual(b.ids, a.ids);
  assert.equal(b.added.length, 0);
  assert.equal(s.get('S-001')!.line, 30);
  s.close();
});

test('a fixed problem goes gone only on a complete run covering its file', () => {
  const s = open(tmp());
  run(s, [fnd()]);
  const r = run(s, [], { complete: true, files: ['m.sql'] });
  assert.deepEqual(r.gone, ['S-001']);
  assert.equal(s.get('S-001')!.status, 'gone');
  s.close();
});

test('a complete run that did not cover the file keeps the state', () => {
  const s = open(tmp());
  run(s, [fnd()]);
  const r = run(s, [], { complete: true, files: ['other.sql'] });
  assert.equal(r.gone.length, 0);
  assert.equal(s.get('S-001')!.status, 'open');
  s.close();
});

test('an incomplete run keeps the state and is recorded inconclusive', () => {
  const s = open(tmp());
  run(s, [fnd()]);
  const r = run(s, [], { complete: false, files: ['m.sql'] });
  assert.equal(r.inconclusive, true);
  assert.deepEqual(r.kept, ['S-001']);
  assert.equal(s.get('S-001')!.status, 'open');
  assert.equal(s.lastRun()!.complete, false);
  s.close();
});

test('a gone finding that comes back is reappeared with its old id', () => {
  const s = open(tmp());
  run(s, [fnd()]); run(s, [], { files: ['m.sql'] });
  const r = run(s, [fnd()]);
  assert.deepEqual(r.reappeared, ['S-001']);
  assert.equal(s.get('S-001')!.status, 'open');
  s.close();
});

test('a file move with git rename evidence keeps the id', () => {
  const s = open(tmp());
  run(s, [fnd()]);
  const r = run(s, [fnd({ file: 'db/m.sql' })], { renames: { 'm.sql': 'db/m.sql' }, exists: () => true });
  assert.deepEqual(r.ids, ['S-001']);
  assert.equal(s.get('S-001')!.file, 'db/m.sql');
  assert.deepEqual(r.moved, ['S-001']);
  s.close();
});

test('a move where the old file is gone keeps the id', () => {
  const s = open(tmp());
  run(s, [fnd()]);
  const r = run(s, [fnd({ file: 'db/m.sql' })], { exists: (p: string) => p !== 'm.sql' });
  assert.deepEqual(r.ids, ['S-001']);
  s.close();
});

test('an ambiguous move gets new ids and the old one is flagged moved?', () => {
  const s = open(tmp());
  run(s, [fnd()]);
  const r = run(s, [fnd({ file: 'x/m.sql' }), fnd({ file: 'y/m.sql' })], { exists: (p: string) => p !== 'm.sql' });
  assert.deepEqual(r.ids, ['S-002', 'S-003']);
  assert.deepEqual(s.get('S-001')!.flags, ['moved?']);
  s.close();
});

test('same anchor at a new path while the old file still exists is a new finding', () => {
  const s = open(tmp());
  run(s, [fnd()]);
  const r = run(s, [fnd({ file: 'copy/m.sql' })], { exists: () => true });
  assert.deepEqual(r.ids, ['S-002']);
  assert.deepEqual(s.get('S-001')!.flags, ['moved?']);
  s.close();
});

test('identical repeats in one file get their own stable ids', () => {
  const s = open(tmp());
  const two = [fnd({ line: 5 }), fnd({ line: 20 })];
  const a = run(s, two);
  assert.deepEqual(a.ids, ['S-001', 'S-002']);
  const b = run(s, [fnd({ line: 8 }), fnd({ line: 25 })]);
  assert.deepEqual(b.ids, a.ids);
  // one fixed: the second repeat is the one reported gone
  const c = run(s, [fnd({ line: 8 })]);
  assert.deepEqual(c.gone, ['S-002']);
  s.close();
});

test('delete and recreate: the problem is gone, then reappears under the same id', () => {
  const s = open(tmp());
  run(s, [fnd()]);
  run(s, [], { files: ['m.sql'] });
  assert.equal(s.get('S-001')!.status, 'gone');
  assert.deepEqual(run(s, [fnd()]).ids, ['S-001']);
  s.close();
});

test('a reworded AI title keeps the id', () => {
  const s = open(tmp());
  const ai = (title: string) => fnd({ check: 'ai.access.no_auth', sources: ['ai:access'], resource: 'POST /api/x', title, evidence: 'export async function POST(req) {' });
  const a = run(s, [ai('Anyone can call the export route')]);
  const b = run(s, [ai('The export endpoint has no login check')]);
  assert.deepEqual(b.ids, a.ids);
  assert.equal(s.get('S-001')!.title, 'The export endpoint has no login check');
  s.close();
});

test('a check version bump gives a new key and the old one goes gone', () => {
  const s = open(tmp());
  run(s, [fnd({ check_version: '1' })]);
  const r = run(s, [fnd({ check_version: '2' })]);
  assert.deepEqual(r.ids, ['S-002']);
  assert.deepEqual(r.gone, ['S-001']);
  s.close();
});

test('ids are never reused', () => {
  const s = open(tmp());
  run(s, [fnd()]); run(s, [], { files: ['m.sql'] });
  assert.deepEqual(run(s, [fnd({ resource: 'public.other' })]).ids, ['S-002']);
  s.close();
});

test('a second writer is refused with a clear message, a reader is not', () => {
  const dir = tmp(); const s = open(dir);
  assert.throws(() => open(dir), /another stanch process \(pid \d+\) is writing/);
  assert.doesNotThrow(() => open(dir, { readonly: true }));
  s.close();
  assert.doesNotThrow(() => { open(dir).close(); });
});

test('a stale lock from a dead process is taken over', () => {
  const dir = tmp(); fs.mkdirSync(path.join(dir, '.stanch'));
  fs.writeFileSync(path.join(dir, '.stanch', 'state.lock'), '2999999');
  open(dir).close();
});

test('modes: .stanch 0700, files 0600', { skip: process.platform === 'win32' && 'Windows has no Unix file modes' }, () => {
  const dir = tmp(); const s = open(dir); run(s, [fnd()]);
  const mode = (p: string) => fs.statSync(path.join(dir, '.stanch', p)).mode & 0o777;
  assert.equal(fs.statSync(path.join(dir, '.stanch')).mode & 0o777, 0o700);
  assert.equal(mode('state.json'), 0o600);
  assert.equal(mode('events.jsonl'), 0o600);
  s.close();
});

test('a crash between the temp write and the rename leaves the old state readable', { skip: process.platform === 'win32' && 'Windows has no SIGKILL signal result' }, () => {
  const dir = tmp();
  const s = open(dir); run(s, [fnd()]); s.close();
  const before = fs.readFileSync(path.join(dir, '.stanch', 'state.json'), 'utf8');
  const script = `import {open} from ${JSON.stringify(path.join(BUILT, 'src/store/index.js'))};
const s = open(${JSON.stringify(dir)}); s.syncRun({complete:true, exists:()=>true}, [{check:'x.y',resource:'r',file:'n.js',line:1,evidence:'zzz',title:'t',severity:'low',confidence:'certain',class:'config'}], {files:['n.js']});`;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], { env: { ...process.env, STANCH_TEST_CRASH: 'before-rename' } });
  assert.equal(r.signal, 'SIGKILL');
  assert.equal(fs.readFileSync(path.join(dir, '.stanch', 'state.json'), 'utf8'), before);
  const s2 = open(dir); // the dead process's lock and temp file are cleaned up
  assert.equal(s2.list().length, 1);
  assert.deepEqual(fs.readdirSync(path.join(dir, '.stanch')).filter((n) => n.endsWith('.tmp')), []);
  s2.close();
});

test('illegal transitions are rejected and legal ones append events', () => {
  const dir = tmp(); const s = open(dir); run(s, [fnd()]);
  assert.throws(() => s.setStatus('S-001', 'verified'), /illegal transition open -> verified/);
  assert.throws(() => s.setStatus('S-001', 'rotated_by_user'), /only for secrets/);
  s.setStatus('S-001', 'fixed', 'patched'); s.setStatus('S-001', 'verified');
  const ev = fs.readFileSync(path.join(dir, '.stanch', 'events.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.deepEqual(ev.filter((e) => e.type === 'status').map((e) => e.to), ['fixed', 'verified']);
  s.close();
});

test('rotated_by_user works for secrets and claim is a phase B stub', () => {
  const s = open(tmp()); run(s, [fnd({ check: 'secrets.stripe', resource: 'K', evidence: 'k=1' })]);
  assert.equal(s.setStatus('S-001', 'rotated_by_user').status, 'rotated_by_user');
  assert.throws(() => (s as Raw).claim('S-001', 'me'), /phase B/);
  s.close();
});

test('state survives reopen and a newer schema is refused', () => {
  const dir = tmp(); const s = open(dir); run(s, [fnd()]); s.close();
  const s2 = open(dir); assert.equal(s2.get('S-001')!.status, 'open'); s2.close();
  const p = path.join(dir, '.stanch', 'state.json');
  const st = JSON.parse(fs.readFileSync(p, 'utf8')); st.schema = 99; fs.writeFileSync(p, JSON.stringify(st));
  assert.throws(() => open(dir), /newer than this Stanch/);
});

test('redaction canaries never reach state.json or events.jsonl', () => {
  const dir = tmp(); const s = open(dir);
  const canary = STRIPE_LIVE_CANARY_STORE;
  const assign = 'api_secret = "hunter2hunter2canary"';
  run(s, [fnd({ check: 'secrets.stripe', resource: `key ${canary}`, evidence: `const k = '${canary}'; ${assign}`, title: `leaked ${canary}` })]);
  s.setStatus('S-001', 'in_progress', `working on ${canary}`);
  for (const n of ['state.json', 'events.jsonl']) {
    const t = fs.readFileSync(path.join(dir, '.stanch', n), 'utf8');
    assert.ok(!t.includes('CANARY1234567890abcdefXYZ'), n);
    assert.ok(!t.includes('hunter2hunter2canary'), n);
  }
  s.close();
});

test('report syncs ids into report.md and a second run keeps them; status prints counts', () => {
  const dir = tmpProject({ 'scan.json': scanEnv([f({ id: 'x' })]), ...allAi() });
  buildReport(dir);
  const md1 = fs.readFileSync(path.join(dir, '.stanch', 'report.md'), 'utf8');
  assert.match(md1, /S-001\]/);
  buildReport(dir);
  assert.match(fs.readFileSync(path.join(dir, '.stanch', 'report.md'), 'utf8'), /S-001\]/);
  const bin = path.join(BUILT, 'bin/stanch.js');
  const out = spawnSync(process.execPath, [bin, 'status', dir], { encoding: 'utf8' });
  assert.equal(out.status, 0);
  assert.match(out.stdout, /open: 1/);
  assert.match(out.stdout, /Next: S-001/);
});

test('an unfinished report run does not mark findings gone', () => {
  const dir = tmpProject({ 'scan.json': scanEnv([f({ id: 'x' })]), ...allAi() });
  buildReport(dir);
  fs.writeFileSync(path.join(dir, '.stanch', 'scan.json'), JSON.stringify(scanEnv([], { status: 'failed' })));
  buildReport(dir);
  const s = open(dir, { readonly: true });
  assert.equal(s.get('S-001')!.status, 'open');
  assert.equal(s.lastRun()!.complete, false);
});

test('a complete report run without the finding marks it gone', () => {
  const dir = tmpProject({ 'scan.json': scanEnv([f({ id: 'x' })], { scope: ['m.sql'] }), ...allAi() });
  buildReport(dir);
  fs.writeFileSync(path.join(dir, '.stanch', 'scan.json'), JSON.stringify(scanEnv([], { scope: ['m.sql'] })));
  bindProject(dir);
  buildReport(dir);
  assert.equal(open(dir, { readonly: true }).get('S-001')!.status, 'gone');
});

test('report picks up a real git rename and keeps the id', async () => {
  const { repo } = await import('./helpers.js');
  const { execFileSync } = await import('node:child_process');
  const dir = repo({ 'm.sql': 'create table orders (id int);\n' }, { git: true });
  const put = (file: string) => { fs.mkdirSync(path.join(dir, '.stanch'), { recursive: true }); fs.writeFileSync(path.join(dir, '.stanch', 'scan.json'), JSON.stringify(scanEnv([f({ file, id: 'x' })], { scope: [file] }))); for (const [n, c] of Object.entries(allAi())) fs.writeFileSync(path.join(dir, '.stanch', n), JSON.stringify(c)); bindProject(dir); };
  put('m.sql'); buildReport(dir);
  fs.mkdirSync(path.join(dir, 'db'));
  fs.renameSync(path.join(dir, 'm.sql'), path.join(dir, 'db/m.sql'));
  const g = (...a: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@users.noreply.github.com', ...a], { cwd: dir, stdio: 'ignore' });
  g('add', '-A'); g('commit', '-q', '-m', 'mv');
  put('db/m.sql'); buildReport(dir);
  const s = open(dir, { readonly: true });
  assert.equal(s.list().length, 1);
  assert.equal(s.get('S-001')!.file, 'db/m.sql');
});

test('ids do not depend on merge order: the anchor is the scan finding\'s own text, else the lead\'s own evidence (the smallest line when members are equal)', async () => {
  const { mergeFindings } = await import('../src/report/merge.js');
  const { canonicalBase } = await import('../src/store/index.js');
  const scanF = f({ id: 'a', check: 'db.rls_missing', resource: 'public.t', sources: ['scan:db.rls_missing'], evidence: 'create table public.t' });
  const ai1 = f({ id: 'b', check: 'db.rls_missing', resource: 'public.t', sources: ['ai:access'], evidence: 'zzz the AI quoted another line' });
  const ai2 = f({ id: 'c', check: 'db.rls_missing', resource: 'public.t', sources: ['ai:flows'], evidence: 'aaa yet another quote' });
  const keys = (list: Raw[]) => mergeFindings(list).map((g) => canonicalBase(g));
  const base = keys([scanF, ai1, ai2]);
  for (const perm of [[ai1, scanF, ai2], [ai2, ai1, scanF], [ai2, scanF, ai1]]) assert.deepEqual(keys(perm), base);
  assert.equal(mergeFindings([ai1, scanF])[0]!.anchor, 'create table public.t');
  // AI only: the smallest evidence line in sorted order, whatever the arrival order
  const x = f({ id: 'x', check: 'ai.access.y', resource: 'r', sources: ['ai:access'], evidence: 'second' });
  const y = f({ id: 'y', check: 'ai.access.y', resource: 'r', sources: ['ai:flows'], evidence: 'first' });
  assert.deepEqual(keys([x, y]), keys([y, x]));
  assert.equal(mergeFindings([x, y])[0]!.anchor, 'first');
});

test('two findings with empty anchors in one file stay two findings with two ids', () => {
  const s = open(tmp());
  const empty = (line: number) => ({ ...f(), line, evidences: [], evidence: '', anchor: '' });
  const r = run(s, [empty(10), empty(20)]);
  assert.deepEqual(r.ids, ['S-001', 'S-002']);
  assert.deepEqual(run(s, [empty(11), empty(21)]).ids, ['S-001', 'S-002']);
  s.close();
});
