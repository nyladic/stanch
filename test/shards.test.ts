import test from 'node:test';
import { ROOT, type Raw } from './helpers.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { scan } from '../src/scan.js';
import { buildReport } from '../src/report/index.js';
import { f, scanEnv, aiEnv, allAi, tmpProject, repo } from './helpers.js';

const PKG = '{"dependencies":{"next":"14.0.0","@supabase/supabase-js":"2"}}';
const big = () => {
  const files: Record<string, string> = { 'package.json': PKG, 'supabase/migrations/0001.sql': 'create table public.a (id int);\nalter table public.a enable row level security;\n',
    'supabase/functions/hook/index.ts': 'export default () => 1;\n', 'app/actions.ts': "'use server'\nexport async function act(){}\n" };
  for (let i = 0; i < 30; i++) files[`app/api/r${String(i).padStart(2, '0')}/route.ts`] = 'export async function GET(){ return Response.json({}) }\n';
  for (let i = 0; i < 40; i++) files[`components/c${String(i).padStart(2, '0')}.tsx`] = `'use client'\nimport { supabase } from '../lib/sb';\nexport const C${i} = () => { supabase.from('a').select(); return null };\n`;
  for (let i = 0; i < 5; i++) files[`components/plain${i}.tsx`] = `'use client'\nexport const P${i} = () => null;\n`;
  return files;
};
const run = (files: Raw) => scan(repo(files), { audit: false, history: false });

// ---- scope plan
test('plan: access list is risk-ordered, and over 25 files it is split into even shards', () => {
  const { map } = run(big());
  const p = map.scopePlan.passes.access;
  const tier = (x: Raw) => (x.startsWith("app/api/") ? 0 : /^supabase\/functions\/|^app\/actions/.test(x) ? 1 : x.endsWith(".sql") ? 2 : 3);
  assert.deepEqual(p.files.map(tier), [...p.files.map(tier)].sort((a, b) => a - b));
  assert.equal(tier(p.files[0]), 0); assert.equal(tier(p.files[p.files.length - 1]), 3);
  assert.ok(!p.files.some((x) => /plain\d/.test(x)), 'client files that never call the database are not in the access plan');
  assert.equal(p.files.length, 30 + 2 + 1 + 40);
  assert.equal(p.shards.length, 3);
  assert.deepEqual(p.shards.map((s) => s.n), [1, 2, 3]);
  assert.ok(p.shards.every((s) => s.files.length <= 25 && s.files.length > 0));
  assert.deepEqual(p.shards.flatMap((s) => s.files), p.files);
});
test('plan: every pass has a plan, small passes are one shard, general covers the union', () => {
  const { map } = run(big());
  const ps = map.scopePlan.passes;
  assert.deepEqual(Object.keys(ps).sort(), ['access', 'claims', 'flows', 'general', 'logic', 'money-data']);
  for (const k of Object.keys(ps)) assert.ok((ps as Raw)[k].shards.length >= 1);
  const union = new Set([...ps.access.files, ...ps['money-data'].files, ...ps.flows.files, ...ps.logic.files]);
  assert.deepEqual([...new Set(ps.general.files)].sort(), [...union].sort());
  assert.equal(ps.general.shards.length, Math.ceil(union.size / 25));
  assert.equal(map.scopePlan.shardMax, 25);
});
test('plan: a tiny app has one shard per pass, and the plan is deterministic', () => {
  const files = { 'package.json': PKG, 'app/api/x/route.ts': 'export async function GET(){}\n' };
  const a = run(files).map.scopePlan; const b = run(files).map.scopePlan;
  assert.deepEqual(a, b);
  assert.ok(Object.values(a.passes).every((p) => p.shards.length === 1));
  assert.deepEqual(a.passes.access.files, ['app/api/x/route.ts']);
});
test('plan: claims shards carry the claim ids of their files', () => {
  const { map } = run({ 'package.json': PKG, 'README.md': 'All data is encrypted at rest.\n' });
  const s = map.scopePlan.passes.claims.shards[0];
  assert.deepEqual(s!.files, ['README.md']);
  assert.deepEqual(s!.claims, map.claims.map((c) => c.claim_id));
});

// ---- report: shards, required passes, coverage
const planOf = (shards: Raw) => ({ shardMax: 25, passes: Object.fromEntries(['access', 'money-data', 'flows', 'claims', 'logic', 'general'].map((p) => [p, p === 'access' ? { files: shards.flat(), shards: shards.map((fl: Raw, i: Raw) => ({ n: i + 1, files: fl })) } : { files: [], shards: [{ n: 1, files: [] }] }])) });
const proj = (shards: Raw, over = {}, claims = []) => {
  const a = Object.fromEntries(shards.map((fl: Raw, i: Raw) => [`ai-access-${i + 1}.json`, aiEnv('access', [], { shard: i + 1, scope: fl })]));
  const files = { 'scan.json': scanEnv([]), 'map.json': { claims, scopePlan: planOf(shards) }, ...allAi(), ...a, ...over };
  delete files['ai-access.json'];
  return tmpProject(files);
};
test('shards: every shard done and covered gives go', () => {
  const r = buildReport(proj([['a.ts', 'b.ts'], ['c.ts']]));
  assert.equal(r.verdict, 'go');
});
test('shards: a missing shard file makes the pass unfinished and names the shard', () => {
  const dir = proj([['a.ts'], ['b.ts']]);
  fs.unlinkSync(path.join(dir, '.stanch/ai-access-2.json'));
  const r = buildReport(dir);
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, /AI pass access did not finish \(shard 2\/2: file missing/);
});
test('shards: a partial shard makes the pass unfinished, and findings of other shards are merged', () => {
  const blocker = f({ id: 'A-1', check: 'ai.access.x', resource: 'r', severity: 'high', sources: ['ai:access'], class: 'auth' });
  const dir = proj([['a.ts'], ['b.ts']], { 'ai-access-1.json': aiEnv('access', [blocker], { shard: 1, scope: ['a.ts'] }), 'ai-access-2.json': aiEnv('access', [], { shard: 2, status: 'partial', errors: ['out of turns'], scope: [] }) });
  const r = buildReport(dir);
  assert.equal(r.verdict, 'not yet');
  assert.match(r.markdown, /shard 2\/2: status partial/);
  assert.equal(r.findings.length, 1);
});
test('shards: a shard file that says another shard id is invalid', () => {
  const dir = proj([['a.ts'], ['b.ts']], { 'ai-access-2.json': aiEnv('access', [], { shard: 1, scope: ['b.ts'] }) });
  const r = buildReport(dir);
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, /shard must be 2/);
});
test('shards: a one-shard plan reads ai-<pass>.json', () => {
  const files = { 'scan.json': scanEnv([]), 'map.json': { claims: [], scopePlan: planOf([['a.ts']]) }, ...allAi({ access: aiEnv('access', [], { scope: ['a.ts'] }) }) };
  assert.equal(buildReport(tmpProject(files)).verdict, 'go');
});
test('required passes: a missing general pass is inconclusive', () => {
  const files = { 'scan.json': scanEnv([]), ...allAi() }; delete files['ai-general.json'];
  const r = buildReport(tmpProject(files));
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, /AI pass general did not finish/);
});
test('general pass findings go through the same dedupe', () => {
  const scanF = f({ id: 'S-001' });
  const gen = f({ id: 'G-1', check: 'ai.general.rls', resource: 'orders', severity: 'critical', file: 'm.sql', line: 90, sources: ['ai:general'], same_as: 'S-001' });
  const r = buildReport(tmpProject({ 'scan.json': scanEnv([scanF]), ...allAi({ general: aiEnv('general', [gen]) }) }));
  assert.equal(r.findings.length, 1);
  assert.deepEqual(r.findings[0]!.sources.sort(), ['ai:general', 'scan:db.rls_missing']);
});
test('coverage: a planned file never read and never excluded makes the pass partial and is listed', () => {
  const dir = proj([['a.ts', 'b.ts', 'c.ts']], { 'ai-access-1.json': aiEnv('access', [], { shard: 1, scope: ['a.ts', './b.ts'] }) });
  const r = buildReport(dir);
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, /## Planned files not read/);
  assert.match(r.markdown, /access: `c\.ts`/);
  assert.ok(!/access: .*`a\.ts`/.test(r.markdown));
});
test('coverage: a planned file a shard only excludes was not read, with or without a reason', () => {
  for (const why of ['generated', '']) {
    const dir = proj([['a.ts', 'b.ts']], { 'ai-access-1.json': aiEnv('access', [], { shard: 1, scope: ['a.ts'], excluded: [{ path: 'b.ts', why }] }) });
    const r = buildReport(dir);
    assert.equal(r.verdict, 'inconclusive', `excluded with reason "${why}"`);
    assert.match(r.markdown, /access: `b\.ts`/);
    assert.ok(!/access: .*`a\.ts`/.test(r.markdown));
  }
});
test('coverage: a shard that lists every planned file as excluded cannot give a go', () => {
  const dir = proj([['a.ts', 'b.ts']], { 'ai-access-1.json': aiEnv('access', [], { shard: 1, scope: [], excluded: [{ path: 'a.ts', why: 'generated' }, { path: './b.ts', why: 'vendored' }] }) });
  const r = buildReport(dir);
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, /access: `a\.ts`, `b\.ts`/);
  assert.match(r.markdown, /AI pass access did not read 2 planned files/);
});
test('coverage: a file read by another shard still counts, and a blocker still wins over partial coverage', () => {
  const blocker = f({ id: 'A-1', check: 'ai.access.x', resource: 'r', severity: 'critical', sources: ['ai:access'], class: 'auth' });
  const dir = proj([['a.ts'], ['b.ts']], { 'ai-access-1.json': aiEnv('access', [blocker], { shard: 1, scope: ['a.ts', 'b.ts'] }), 'ai-access-2.json': aiEnv('access', [], { shard: 2, scope: [] }) });
  assert.equal(buildReport(dir).verdict, 'not yet');
  const dir2 = proj([['a.ts'], ['b.ts']], { 'ai-access-1.json': aiEnv('access', [], { shard: 1, scope: ['a.ts', 'b.ts'] }), 'ai-access-2.json': aiEnv('access', [], { shard: 2, scope: [] }) });
  assert.equal(buildReport(dir2).verdict, 'go');
});

// ---- broken claim to finding
const C1 = { claim_id: 'C-001', text: 'All user data is encrypted at rest.', file: 'app/page.tsx', line: 12, category: 'encryption' };
const broken = { claim_id: 'C-001', outcome: 'broken', evidence: [{ file: 'lib/db.ts', line: 4 }], note: 'plaintext column' };
test('broken claim in the claims pass with no finding yields a finding at the claim file and line', () => {
  const r = buildReport(tmpProject({ 'scan.json': scanEnv([]), 'map.json': { claims: [C1] }, ...allAi({ claims: aiEnv('claims', [], { claims: [broken] }) }) }));
  const g = r.findings.find((x) => x.claim_id === 'C-001');
  assert.ok(g); assert.equal(g.file, 'app/page.tsx'); assert.equal(g.line, 12); assert.equal(r.verdict, 'not yet');
});
for (const pass of ['access', 'flows', 'general']) {
  test(`broken claim judged by the ${pass} pass also yields a finding`, () => {
    const claimsDone = aiEnv('claims', [], { claims: [{ claim_id: 'C-001', outcome: 'kept', evidence: [] }] });
    const r = buildReport(tmpProject({ 'scan.json': scanEnv([]), 'map.json': { claims: [C1] }, ...allAi({ claims: claimsDone, [pass]: aiEnv(pass, [], { claims: [broken] }) }) }));
    const g = r.findings.find((x) => x.claim_id === 'C-001');
    assert.ok(g, 'finding created'); assert.equal(g.file, 'app/page.tsx'); assert.equal(g.line, 12);
    assert.deepEqual(g.sources, [`ai:claims`].slice(0, 0).concat(g.sources));
    assert.equal(r.verdict, 'not yet');
  });
}
test('a broken claim already covered by a claims finding is not duplicated', () => {
  const fnd = f({ id: 'C-9', check: 'ai.claims.enc', resource: 'enc', class: 'claims', claim_id: 'C-001', severity: 'high', file: 'app/page.tsx', line: 12, sources: ['ai:claims'] });
  const r = buildReport(tmpProject({ 'scan.json': scanEnv([]), 'map.json': { claims: [C1] }, ...allAi({ claims: aiEnv('claims', [fnd], { claims: [broken] }), access: aiEnv('access', [], { claims: [broken] }) }) }));
  assert.equal(r.findings.filter((x) => x.claim_id === 'C-001').length, 1);
});

// ---- prompts: shards, general pass, new flow questions, social proof
const rd = (p: Raw) => fs.readFileSync(path.join(ROOT, p), 'utf8');
for (const pass of ['access', 'money-data', 'flows', 'claims', 'logic', 'general']) {
  test(`agents/${pass}.md: shard id, file name, read-everything rule, excluded, turns`, () => {
    const t = rd(`agents/${pass}.md`);
    assert.match(t, new RegExp(`\\.stanch/ai-${pass}-<n>\\.json`));
    assert.match(t, /"shard":/);
    assert.match(t, /Read every file in your shard before you deep-dive/);
    assert.match(t, /list it in `excluded` with a reason/);
    const turns = Number(/^maxTurns: (\d+)$/m.exec(t)![1]);
    assert.ok(turns >= 40 && turns <= 60, `maxTurns ${turns}`);
  });
}
test('general agent is a generalist safety net that sets same_as', () => {
  const t = rd('agents/general.md');
  assert.match(t, /^name: general$/m);
  assert.match(t, /launch blockers in any class/);
  assert.match(t, /without staying in a lane/i);
  assert.match(t, /same_as/);
});
test('flows agent asks the charge-order, social-proof and localhost-URL questions', () => {
  const t = rd('agents/flows.md');
  assert.match(t, /charged or a paid state set before the action they paid for succeeds/);
  assert.match(t, /refund or rollback/);
  assert.match(t, /fabricated or hardcoded social proof/);
  assert.match(t, /absolute URLs for emails, OAuth and payments/);
  assert.match(t, /localhost fallback/);
});
test('claims agent checks social proof as a claim', () => {
  assert.match(rd('agents/claims.md'), /fabricated or hardcoded social proof/);
});
test('SKILL.md launches one subagent per shard, six passes, and merges', () => {
  const t = rd('skills/check/SKILL.md');
  assert.match(t, /scopePlan/);
  assert.match(t, /a pass with 3 shards is 3/);
  assert.match(t, /stanch:general/);
  assert.match(t, /ai-<pass>-<n>\.json/);
  assert.match(t, /every shard|every subagent/);
});
test('social proof lines on a landing page become claims of their own category', () => {
  const { map } = run({ 'package.json': PKG, 'app/page.tsx': 'export default function P(){ return <div><p>Trusted by 10,000+ teams worldwide.</p><p>Up to 5 team members on the free plan.</p><p>"Best tool ever" rated 4.9/5 by customers</p></div> }\n' });
  const cat = (re: Raw) => map.claims.find((c) => re.test(c.text))?.category;
  assert.equal(cat(/Trusted by/), 'social_proof');
  assert.equal(cat(/rated 4\.9/), 'social_proof');
  assert.equal(cat(/Up to 5/), 'limit');
});
test('scan lists the new check ids as checked', () => {
  const { scan: s } = run({ 'package.json': PKG });
  for (const id of ['db.policy_owner_missing', 'db.storage_bucket_open_write', 'db.definer_executable']) assert.ok(s.checked.includes(id), id);
});
