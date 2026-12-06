// Second Codex release review: the class fixes (raw envelopes, masking shapes, plan validity, scan race, unrun checks).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { scan, writeOutputs, CHECKS } from '../src/scan.js';
import { buildReport } from '../src/report/index.js';
import { maskSecrets as maskEvidence, secretLabels as credentialHits } from '../src/secret.js';
import { prepare as prepare0, finish as finish0, verify as verify0, verifyFile } from '../src/fix/flow.js';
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
const git = (d: string, ...a: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@users.noreply.github.com', ...a], { cwd: d, encoding: 'utf8' });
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

// ---- 1. raw envelopes -----------------------------------------------------------------------------------
const SECRETS = ['hunter2hunter2', 'exampleRealSecret789', 'Zq9xUrlPw'];
const dirty = () => f({ id: 'A-1', class: 'auth', check: 'ai.access.x', resource: 'app/page.tsx', sources: ['ai:access'], file: 'app/page.tsx', line: 1, severity: 'medium',
  title: 'x', evidence: `{"password":"hunter2hunter2"} password=exampleRealSecret789 postgres://a:Zq9xUrlPw@h/db`, fix: 'rotate' });
test('envelope: reading an AI envelope rewrites it masked, atomically, at 0600', () => {
  const { dir } = run({}, { ai: { access: { findings: [dirty()] } } });
  const p = sd(dir, 'ai-access.json');
  fs.chmodSync(p, 0o644);
  buildReport(dir);
  const raw = fs.readFileSync(p, 'utf8');
  for (const s of SECRETS) assert.ok(!raw.includes(s), `${s} still in the raw envelope`);
  assert.ok(JSON.parse(raw).findings.length === 1, 'still valid JSON');
  if (process.platform !== 'win32') assert.equal(mode(p), 0o600);
  assert.deepEqual(fs.readdirSync(path.join(dir, '.stanch')).filter((n) => /tmp/i.test(n)), [], 'no temp file left');
});
test('envelope: an unparseable envelope is masked as text on read', () => {
  const { dir } = run();
  fs.writeFileSync(sd(dir, 'ai-flows.json'), '{"oops": password=exampleRealSecret789 ');
  buildReport(dir);
  assert.ok(!read(dir, 'ai-flows.json').includes('exampleRealSecret789'));
});
test('envelope: .stanch ignores itself, so git add -A never stages state or envelopes', () => {
  const { dir } = run({}, { ai: { access: { findings: [dirty()] } } });
  buildReport(dir);
  assert.equal(read(dir, '.gitignore').trim(), '*');
  for (const n of ['state.json', 'ai-access.json', 'scan.json', 'report.md']) git(dir, 'check-ignore', '-q', `.stanch/${n}`);
  git(dir, 'add', '-A');
  assert.equal(git(dir, 'diff', '--cached', '--name-only').trim(), '', 'nothing under .stanch is stageable');
  assert.ok(!git(dir, 'status', '--porcelain').includes('.stanch'));
});
test('envelope: the canary also covers every raw envelope file after report', () => {
  const { dir } = run({}, { ai: { access: { findings: [dirty()] }, flows: { errors: ['password=exampleRealSecret789'] } } });
  buildReport(dir);
  for (const n of fs.readdirSync(path.join(dir, '.stanch'))) for (const s of SECRETS) assert.ok(!read(dir, n).includes(s), `${s} in ${n}`);
});

// ---- 2. masking shapes ------------------------------------------------------------------------------------
const SHAPES: [string, string][] = [
  ['{"password":"hunter2hunter2"}', 'hunter2hunter2'], ['pw: a', ': a'], ['password=exampleRealSecret789', 'exampleRealSecret789'],
  ['{"db":{"conn":{"secret":"nestedVal99"}}}', 'nestedVal99'], ["{'token': 'sq1'}", 'sq1'], ['API_KEY="kv9"', 'kv9'], ['client_secret: yamlSecret1', 'yamlSecret1'],
  ['DB_PASSWD=x', '=x'], ['apiKey: "ab"', '"ab"'], ['private_key=p', '=p'], ['access_key = zz9', 'zz9'], ['auth: tok123', 'tok123'], ['credential: "c1"', '"c1"'],
  ['{\\"password\\":\\"escapedPw1\\"}', 'escapedPw1'], ['postgres://admin:hunter2@db/x', 'hunter2'], ['https://tokenonly@host/x', 'tokenonly'],
];
test('mask: every common key and value shape is masked, any value length', () => {
  for (const [text, leak] of SHAPES) { const out = maskEvidence(text); assert.ok(!out.includes(leak), `${text} -> ${out}`); assert.equal(maskEvidence(out), out, 'idempotent'); }
});
test('mask: credential-like keys match whole word parts only', () => {
  for (const s of ['author: bob', 'passenger=seat12', 'tokenizer: bpe', 'monkey=banana', 'authority: acme']) assert.equal(maskEvidence(s), s);
});
test('mask: exact placeholders stay, a value that merely contains example is a secret', () => {
  for (const s of ['password=changeme', 'password: your-password-here', 'secret=xxxxxxxx', 'token="<token>"', 'api_key=${API_KEY}', 'password=example', 'password=""', 'password=']) {
    assert.equal(maskEvidence(s), s, s); assert.deepEqual(credentialHits(s), [], s);
  }
  for (const s of ['password=exampleRealSecret789', 'password=my-example', 'token=changeme2', 'secret=xxxA']) assert.ok(credentialHits(s).length, s);
});
test('mask: a nested secret in an envelope object is masked by key, whatever its value', () => {
  const { dir } = run({}, { ai: { access: { findings: [{ ...dirty(), evidence: 'see config', extra: { db: { password: 'hunter2hunter2', pw: 'a' } } }] } } });
  buildReport(dir);
  for (const rel of ['report.md', 'report.html', 'ai-access.json']) assert.ok(!read(dir, rel).includes('hunter2hunter2'), rel);
  for (const s of ['{"password":"hunter2hunter2"}', 'pw: a']) assert.ok(!maskEvidence(s).includes(s.slice(-8)));
});
const MIG = 'create table public.orders (id uuid primary key, user_id uuid, total int);\n';
const FIXED = MIG + 'alter table public.orders enable row level security;\n';
const app = () => repo({ 'package.json': PKG, 'supabase/migrations/001.sql': MIG, 'app/page.tsx': 'export default function P(){return null}\n' }, { git: true });
const mkScan = (o: Raw = {}): Raw => () => ({ scan: { status: 'done', errors: [], checked: ['db.rls_missing'], notRun: [], findings: [], ...o }, map: {}, ctx: {} });
async function ready(f0: Raw = finding(), { baseScan = mkScan() }: { baseScan?: Raw } = {}) {
  const d = app(); const st = fakeStore([f0]);
  const p = await prepare(d, f0.id, { store: st, scan: baseScan });
  assert.ok(p.ok, p.message);
  return { d, st, wt: p.worktree, p };
}
test('staged check: refuses every credential shape, allows exact placeholders', async () => {
  for (const bad of ['{"password":"hunter2hunter2"}', 'pw: a', 'password=exampleRealSecret789', '{"a":{"secret":"zz"}}']) {
    const { d, st, wt } = await ready();
    fs.writeFileSync(path.join(wt, 'supabase/migrations/001.sql'), FIXED + '-- ' + bad + '\n');
    const r = await finish(d, 'S-003', { store: st, scan: mkScan() });
    assert.equal(r.status, 'failed', bad); assert.match(r.message, /credential/i);
  }
  for (const ok of ['password=changeme', 'password: your-password-here', 'token=<token>', 'api_key=${API_KEY}', 'secret=example']) {
    const { d, st, wt } = await ready();
    fs.writeFileSync(path.join(wt, 'supabase/migrations/001.sql'), FIXED + '-- ' + ok + '\n');
    assert.equal((await finish(d, 'S-003', { store: st, scan: mkScan() })).status, 'fixed', ok);
  }
});

// ---- 3. malformed plans -----------------------------------------------------------------------------------
const goes = (dir: string) => { const r = buildReport(dir); assert.notEqual(r.verdict, 'go'); return r; };
test('plan: control, a valid plan with claims is go', () => {
  const { dir } = run({ 'README.md': README });
  assert.equal(buildReport(dir).verdict, 'go');
});
const bad = (name: string, fn: (m: Raw) => void, files = { 'README.md': README }) => test(`plan: ${name} is unfinished`, () => {
  const { dir } = run(files);
  editMap(dir, fn);
  const r = goes(dir);
  assert.ok(r.unfinished.length, name);
});
bad('an empty passes object', (m: Raw) => { m.scopePlan.passes = {}; });
bad('a plan missing one required pass', (m: Raw) => { delete m.scopePlan.passes.logic; });
bad('a plan with passes as a list', (m: Raw) => { m.scopePlan.passes = []; });
bad('shards without files', (m: Raw) => { for (const p of Object.values<Raw>(m.scopePlan.passes)) p.shards = p.shards.map((s: Raw) => ({ n: s.n })); });
bad('a pass whose shards are empty while the pass lists files', (m: Raw) => { m.scopePlan.passes.access.files = ['app/page.tsx']; m.scopePlan.passes.access.shards = [{ n: 1, files: [] }]; }, { 'README.md': README });
bad('a pass with no shards at all', (m: Raw) => { m.scopePlan.passes.flows.shards = []; });
bad('a claims pass with no claim files although claims exist', (m: Raw) => { m.scopePlan.passes.claims = { files: [], shards: [{ n: 1, files: [] }] }; });
bad('a missing claims list while claim files exist', (m: Raw) => { delete m.claims; });
bad('a claims list that is not a list', (m: Raw) => { m.claims = {}; });

// ---- 4. a change during the scan ------------------------------------------------------------------------
test('scan: a file written between reading and checking makes the scan partial and the run unfinished', () => {
  const dir = repo({ 'package.json': PKG, 'package-lock.json': LOCK, 'app/page.tsx': 'export default function P(){return null}\n' }, { git: true });
  const racer = { id: 'racer', run: () => { fs.writeFileSync(path.join(dir, 'app/page.tsx'), 'export default function P(){return 1}\n'); return []; } };
  CHECKS.push(racer);
  let res;
  try { res = scan(dir, { auditSnapshot: snap() }); } finally { CHECKS.pop(); }
  assert.equal(res.scan.status, 'partial');
  assert.ok(res.scan.errors.some((e) => e.includes('files changed during the scan')), res.scan.errors.join());
  writeOutputs(dir, res); writeAi(dir, res);
  const r = buildReport(dir);
  assert.notEqual(r.verdict, 'go'); assert.ok(r.unfinished.includes('scan'));
});
test('scan: the envelope fingerprint is the one taken before reading', () => {
  const dir = repo({ 'package.json': PKG, 'package-lock.json': LOCK, 'app/page.tsx': 'export default function P(){return null}\n' }, { git: true });
  const before = scan(dir, { auditSnapshot: snap() }).scan.fingerprint;
  const racer = { id: 'racer', run: () => { fs.writeFileSync(path.join(dir, 'app/new.ts'), 'x\n'); return []; } };
  CHECKS.push(racer);
  try { assert.equal(scan(dir, { auditSnapshot: snap() }).scan.fingerprint, before); } finally { CHECKS.pop(); }
});

// ---- 6. fix verification of an unrun check -----------------------------------------------------------------
test('fix-finish: a check absent from the post-fix checked list is unverified, never fixed', async () => {
  const { d, st, wt } = await ready();
  fs.writeFileSync(path.join(wt, 'supabase/migrations/001.sql'), FIXED);
  const r = await finish(d, 'S-003', { store: st, scan: mkScan({ checked: ['secrets.key_pattern'] }) });
  assert.equal(r.status, 'unverified'); assert.equal(r.awaiting, false);
  assert.equal(st.rows.get('S-003').status, 'unverified');
});
test('fix-finish: a check absent from the baseline checked list is unverified', async () => {
  const { d, st, wt } = await ready(finding(), { baseScan: mkScan({ checked: [] }) });
  fs.writeFileSync(path.join(wt, 'supabase/migrations/001.sql'), FIXED);
  assert.equal((await finish(d, 'S-003', { store: st, scan: mkScan() })).status, 'unverified');
});
test('fix-finish: an AI-only check is never gone by scan; only a valid verify envelope can verify it', async () => {
  const ai = finding({ id: 'S-003', check: 'ai.logic.refund_twice', class: 'logic', file: 'app/page.tsx' });
  const { d, st, wt } = await ready(ai);
  fs.writeFileSync(path.join(wt, 'app/page.tsx'), 'export default function P(){return 1}\n');
  const r = await finish(d, 'S-003', { store: st, scan: mkScan() });
  assert.equal(r.status, 'unverified'); assert.match(r.message, /AI|fresh/i);
  const noFile = await verify(d, 'S-003', { store: st });
  assert.equal(noFile.status, 'unverified'); assert.equal(st.rows.get('S-003').status, 'unverified');
  fs.mkdirSync(path.join(d, '.stanch'), { recursive: true });
  fs.writeFileSync(verifyFile(d, 'S-003'), '{not json');
  assert.equal((await verify(d, 'S-003', { store: st })).status, 'unverified');
  fs.writeFileSync(verifyFile(d, 'S-003'), JSON.stringify({ stanch: '0.1', kind: 'verify', run: r.run, id: 'S-003', commit: r.commit, check: 'ai.logic.refund_twice', result: 'absent', evidence: 'refund is guarded now, password=exampleRealSecret789' }));
  const v = await verify(d, 'S-003', { store: st });
  assert.equal(v.status, 'verified', v.message);
  assert.ok(!fs.readFileSync(verifyFile(d, 'S-003'), 'utf8').includes('exampleRealSecret789'), 'raw verify file masked');
  if (process.platform !== 'win32') assert.equal(mode(verifyFile(d, 'S-003')), 0o600);
});
test('fix-verify: a deterministic check that never completed cannot be verified by an envelope', async () => {
  const { d, st, wt } = await ready();
  fs.writeFileSync(path.join(wt, 'supabase/migrations/001.sql'), FIXED);
  const r = await finish(d, 'S-003', { store: st, scan: mkScan({ checked: [] }) });
  fs.mkdirSync(path.join(d, '.stanch'), { recursive: true });
  fs.writeFileSync(verifyFile(d, 'S-003'), JSON.stringify({ stanch: '0.1', kind: 'verify', run: r.run, id: 'S-003', commit: r.commit, check: 'db.rls_missing', result: 'absent', evidence: 'ok' }));
  assert.equal((await verify(d, 'S-003', { store: st })).status, 'unverified');
});
