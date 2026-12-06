// Third Codex release review: escaped quotes inside values, leftover raw envelopes, missing or malformed claims.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scan, writeOutputs } from '../src/scan.js';
import { buildReport } from '../src/report/index.js';
import { maskSecrets as maskEvidence, secretLabels as credentialHits } from '../src/secret.js';
import { prepare as prepare0, finish as finish0, verify as verify0 } from '../src/fix/flow.js';
import { runStatus } from '../bin/status.js';
import { missingShards } from '../src/plan.js';
import type { Raw } from './helpers.js';
import { repo, f, aiEnv, stanchFile } from './helpers.js';
import { fakeStore, finding } from './fake-store.js';

// the flow results are a union of ok and failure shapes; the tests read either side, so they are typed loosely here
const prepare = (...a: Parameters<typeof prepare0>): Promise<Raw> => prepare0(...a);
const finish = (...a: Parameters<typeof finish0>): Promise<Raw> => finish0(...a);
const verify = (...a: Parameters<typeof verify0>): Promise<Raw> => verify0(...a);

const PKG = '{"dependencies":{"next":"14.0.0","@supabase/supabase-js":"2"}}';
const LOCK = '{"name":"x","lockfileVersion":3,"packages":{}}';
const snap = () => { const p = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-snap-')), 'a.json'); fs.writeFileSync(p, '{"vulnerabilities":{}}'); return p; };
const sd = (dir: string, rel: string) => stanchFile(dir, rel);
const read = (dir: string, rel: string) => { try { return fs.readFileSync(sd(dir, rel), 'utf8'); } catch { return ''; } };
const mode = (p: string) => fs.statSync(p).mode & 0o777;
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
function run(files: Raw = {}, { ai = {} }: { ai?: Raw } = {}) {
  const all = { 'package.json': PKG, 'package-lock.json': LOCK, 'app/page.tsx': 'export default function P(){return null}\n', ...files };
  const dir = repo(all, { git: true });
  const res = scan(dir, { auditSnapshot: snap() });
  writeOutputs(dir, res);
  writeAi(dir, res, ai);
  return { dir, res };
}
const README = '# App\n\nYour data is encrypted at rest and backed up daily\n\nWe never store your card numbers\n';
const editMap = (dir: string, fn: (m: Raw) => void) => { const p = sd(dir, 'map.json'); const m = JSON.parse(fs.readFileSync(p, 'utf8')); fn(m); fs.writeFileSync(p, JSON.stringify(m)); };

// ---- 1. escaped quotes inside values ---------------------------------------------------------------------
const ESC: [string, string][] = [
  ['password="\\"superSecretEntireValue"', 'superSecretEntireValue'],
  ['{"token":"a\\"b\\"c"}', 'b\\"c'],
  ["secret='it\\'s-a-secret'", 'a-secret'],
  ['password="aa\\"bb\\"cc\\\\\\"dd\\"EndOfSecretXYZ"', 'EndOfSecretXYZ'],
  ['{"password":"lead\\"HiddenTailValue77"}', 'HiddenTailValue77'],
  ['token=`tick\\`sTailSecret99`', 'sTailSecret99'],
  ['{\\"password\\":\\"esc\\\\\\"quotedTail55\\"}', 'quotedTail55'],
  ['password="unterminatedLeakyValue99', 'unterminatedLeakyValue99'],
  ["api_key: 'q\\'uote\\'dTailValue1'", 'dTailValue1'],
];
test('mask: escaped quotes inside a quoted value never end it early', () => {
  for (const [text, leak] of ESC) {
    const out = maskEvidence(text);
    assert.ok(!out.includes(leak), `${text} -> ${out}`);
    assert.ok(credentialHits(text).length, `${text} not detected`);
    assert.equal(maskEvidence(out), out, `idempotent: ${out}`);
  }
});
test('mask: a quoted value with an escaped quote keeps what follows the real closing quote', () => {
  assert.equal(maskEvidence('{"a":"x","token":"a\\"b","b":"keep"}').includes('"b":"keep"'), true);
});
test('escaped quotes: masked in the report, the store and the raw envelope', () => {
  const evidence = ESC.map((e) => e[0]).join('\n');
  const { dir } = run({}, { ai: { access: { findings: [f({ id: 'A-1', class: 'auth', check: 'ai.access.x', resource: 'app/page.tsx', sources: ['ai:access'], file: 'app/page.tsx', line: 1, severity: 'medium', title: 'x', evidence, fix: 'rotate' })] } } });
  buildReport(dir);
  for (const rel of fs.readdirSync(path.join(dir, '.stanch'))) {
    if (fs.statSync(sd(dir, rel)).isDirectory()) continue;
    const t = read(dir, rel);
    for (const [, leak] of ESC) assert.ok(!t.includes(leak), `${leak} in ${rel}`);
    for (const leak of ['superSecretEntireValue']) assert.ok(!t.replace(/\\/g, '').includes(leak), `${leak} in ${rel}`);
  }
});
const MIG = 'create table public.orders (id uuid primary key, user_id uuid, total int);\n';
const FIXED = MIG + 'alter table public.orders enable row level security;\n';
const app = () => repo({ 'package.json': PKG, 'supabase/migrations/001.sql': MIG, 'app/page.tsx': 'export default function P(){return null}\n' }, { git: true });
const mkScan = (o: Raw = {}): Raw => () => ({ scan: { status: 'done', errors: [], checked: ['db.rls_missing'], notRun: [], findings: [], ...o }, map: {}, ctx: {} });
test('staged check: refuses escaped-quote credentials', async () => {
  for (const [bad] of ESC) {
    const d = app(); const st = fakeStore([finding()]);
    const p = await prepare(d, 'S-003', { store: st, scan: mkScan() });
    assert.ok(p.ok, p.message);
    fs.writeFileSync(path.join(p.worktree, 'supabase/migrations/001.sql'), FIXED + '-- ' + bad + '\n');
    const r = await finish(d, 'S-003', { store: st, scan: mkScan() });
    assert.equal(r.status, 'failed', bad); assert.match(r.message, /credential/i);
  }
});

// ---- 2. leftover raw envelopes ---------------------------------------------------------------------------
const RAW = 'password=exampleRealSecret789';
const leftover = (dir: string) => {
  fs.mkdirSync(sd(dir, ''), { recursive: true });
  fs.writeFileSync(sd(dir, 'ai-claims-7.json'), JSON.stringify({ stanch: '0.1', kind: 'ai', note: RAW }));          // shard not in the plan
  fs.writeFileSync(sd(dir, 'verify-S-042.json'), JSON.stringify({ stanch: '0.1', kind: 'verify', evidence: RAW }));  // a changed branch
  fs.writeFileSync(sd(dir, 'ai-access.json.tmp'), `{"partial": "${RAW}`);                                            // interrupted write
  fs.writeFileSync(sd(dir, 'notes.txt'), `scratch ${RAW}\n`);                                                         // unknown file
  for (const n of ['ai-claims-7.json', 'verify-S-042.json', 'ai-access.json.tmp', 'notes.txt']) fs.chmodSync(sd(dir, n), 0o644);
};
const clean = (dir: string) => {
  for (const n of ['ai-claims-7.json', 'verify-S-042.json', 'ai-access.json.tmp', 'notes.txt']) {
    assert.ok(!read(dir, n).includes('exampleRealSecret789'), `${n} still raw`);
    if (process.platform !== 'win32') assert.equal(mode(sd(dir, n)), 0o600, n);
  }
  assert.deepEqual(fs.readdirSync(path.join(dir, '.stanch')).filter((n) => n.endsWith('.part')), []);
};
test('sweep: report masks leftover shard, verify, tmp and unknown files', () => {
  const { dir } = run(); leftover(dir); buildReport(dir); clean(dir);
});
test('sweep: status masks them', () => {
  const { dir } = run(); buildReport(dir); leftover(dir);
  runStatus([dir], { write() { return true; } }, { write() { return true; } }); clean(dir);
});
test('sweep: shards masks them', () => {
  const { dir } = run(); leftover(dir); missingShards(dir); clean(dir);
});
test('sweep: scan masks them', () => {
  const { dir } = run(); leftover(dir); scan(dir, { auditSnapshot: snap() }); clean(dir);
});
test('sweep: fix-prepare, fix-finish and fix-verify sweep first, even on an early return', async () => {
  const d = app(); fs.mkdirSync(path.join(d, '.stanch'));
  leftover(d);
  await prepare(d, 'S-999', { store: fakeStore([finding()]), scan: mkScan() }); clean(d);
  leftover(d);
  await finish(d, 'S-999', { store: fakeStore([finding()]), scan: mkScan() }); clean(d);
  leftover(d);
  await verify(d, 'S-999', { store: fakeStore([finding()]) }); clean(d);
});
test('sweep: fix-verify after the branch changed still masks the verify file', async () => {
  const d = app(); const st = fakeStore([finding()]);
  const p = await prepare(d, 'S-003', { store: st, scan: mkScan() });
  assert.ok(p.ok, p.message);
  leftover(d);
  fs.writeFileSync(path.join(p.worktree, 'supabase/migrations/001.sql'), FIXED);
  await verify(d, 'S-003', { store: st }); clean(d);
});

// ---- 3. missing or malformed claims -----------------------------------------------------------------------
const notGo = (dir: string, what: string) => { const r = buildReport(dir); assert.notEqual(r.verdict, 'go', what); assert.ok(r.unfinished.length, what); return r; };
const claimsEnv = (claims: Raw) => ({ claims: { claims } });
test('claims: control, no claims anywhere and an empty claims pass is go', () => {
  const { dir } = run();
  assert.equal(buildReport(dir).verdict, 'go');
});
test('claims: a map with no claims list and an empty claims pass is unfinished', () => {
  const { dir } = run(); editMap(dir, (m: Raw) => { delete m.claims; });
  const r = notGo(dir, 'missing list'); assert.ok(r.unfinished.includes('claims coverage'));
});
test('claims: an empty map claims list while claim files exist is unfinished', () => {
  const { dir } = run({ 'README.md': README }); editMap(dir, (m: Raw) => { m.claims = []; });
  notGo(dir, 'empty list, claim files');
});
test('claims: a map claim without a string id is recorded as dropped and unfinished', () => {
  const { dir } = run({ 'README.md': README });
  editMap(dir, (m: Raw) => { m.claims.push({ text: 'no id', file: 'README.md', line: 1 }, { claim_id: 7, text: 'num id', file: 'README.md', line: 1 }); });
  const r = notGo(dir, 'map entry no id'); assert.match(r.markdown, /dropped/i);
});
test('claims: a claims pass that is missing its claims list is unfinished', () => {
  const { dir } = run({ 'README.md': README });
  const p = sd(dir, 'ai-claims.json'); const e = JSON.parse(fs.readFileSync(p, 'utf8')); delete e.claims; fs.writeFileSync(p, JSON.stringify(e));
  notGo(dir, 'pass without claims list');
});
test('claims: an empty claims pass while claims exist is unfinished', () => {
  const { dir } = run({ 'README.md': README }, { ai: claimsEnv([]) });
  notGo(dir, 'empty pass');
});
test('claims: a pass entry without a string id is recorded as dropped and unfinished', () => {
  for (const bad of [{ outcome: 'kept' }, { claim_id: 5, outcome: 'kept' }, { claim_id: '', outcome: 'kept' }, 'junk', null]) {
    const { dir, res } = run({ 'README.md': README });
    const ids = res.map.claims.map((c) => c.claim_id);
    const good = ids.map((id) => ({ claim_id: id, outcome: 'kept', evidence: [] }));
    fs.writeFileSync(sd(dir, 'ai-claims.json'), JSON.stringify(aiEnv('claims', [], { fingerprint: res.scan.fingerprint, run: res.scan.run, scope: res.map.scopePlan.passes.claims.files, claims: [...good, bad] })));
    const r = notGo(dir, JSON.stringify(bad)); assert.match(r.markdown, /dropped/i, JSON.stringify(bad));
  }
});
test('claims: a pass missing one claim id is unfinished', () => {
  const { dir, res } = run({ 'README.md': README });
  const ids = res.map.claims.map((c) => c.claim_id); assert.ok(ids.length >= 2);
  fs.writeFileSync(sd(dir, 'ai-claims.json'), JSON.stringify(aiEnv('claims', [], { fingerprint: res.scan.fingerprint, run: res.scan.run, scope: res.map.scopePlan.passes.claims.files, claims: [{ claim_id: ids[0], outcome: 'kept', evidence: [] }] })));
  notGo(dir, 'missing id');
});
