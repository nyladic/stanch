import test from 'node:test';
import { ROOT, BUILT, type Raw, stateOf } from './helpers.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { scan } from '../src/scan.js';
import { missingShards } from '../src/plan.js';
import { buildReport } from '../src/report/index.js';
import { f, scanEnv, aiEnv, tmpProject, repo } from './helpers.js';

const root = ROOT;
const PKG = '{"dependencies":{"next":"14.0.0","@supabase/supabase-js":"2"}}';
const big = () => {
  const files: Record<string, string> = { 'package.json': PKG, 'supabase/migrations/0001.sql': 'create table public.a (id int);\nalter table public.a enable row level security;\n' };
  for (let i = 0; i < 30; i++) files[`app/api/r${String(i).padStart(2, '0')}/route.ts`] = 'export async function GET(){ return Response.json({}) }\n';
  for (let i = 0; i < 40; i++) files[`components/c${String(i).padStart(2, '0')}.tsx`] = `'use client'\nimport { supabase } from '../lib/sb';\nexport const C${i} = () => { supabase.from('a').select(); return null };\n`;
  files['lib/pay.ts'] = 'export const refund = () => stripe.refunds.create({});\n';
  return files;
};
const run = (files: Raw, light: Raw) => scan(repo(files), { audit: false, history: false, light });

test('light plan: at most 3 shards, one each for access, money-data and general, each under 26 files', () => {
  const { map } = run(big(), true);
  const sp = map.scopePlan;
  assert.equal(sp.mode, 'light');
  const live = Object.entries(sp.passes).filter(([, p]) => !p.skipped);
  assert.deepEqual(live.map(([k]) => k).sort(), ['access', 'general', 'money-data']);
  assert.ok(live.reduce((n, [, p]) => n + p.shards.length, 0) <= 3);
  for (const [, p] of live) { assert.equal(p.shards.length, 1); assert.ok(p.shards[0]!.files.length <= 25); assert.deepEqual(p.shards[0]!.files, p.files); }
  for (const k of ['flows', 'claims', 'logic']) { assert.equal((sp.passes as Raw)[k].skipped, true); assert.deepEqual((sp.passes as Raw)[k].shards, []); }
  assert.deepEqual(sp.passes.access.files[0]!.split('/')[1], 'api', 'access starts with the riskiest tier');
  assert.ok(sp.passes['money-data'].files.includes('lib/pay.ts'));
});

test('light plan: general puts files the scan flagged first, then routes, migrations and payment code', () => {
  const files = { 'package.json': PKG, 'app/api/a/route.ts': 'export async function GET(){}\n', 'lib/pay.ts': 'export const x = 1; // stripe\n',
    'utils/leak.ts': 'export const k = "sk_live_' + 'a1B2c3D4e5F6g7H8i9J0k1L2' + '";\n', 'utils/plain.ts': 'export const y = 2;\n' };
  const { map, scan: s } = run(files, true);
  const flagged = s.findings.find((g) => g.file === 'utils/leak.ts');
  assert.ok(flagged, 'fixture should produce a scan finding');
  const g = map.scopePlan.passes.general.files;
  assert.equal(g[0], 'utils/leak.ts');
  assert.ok(g.includes('app/api/a/route.ts') && g.includes('lib/pay.ts'));
  assert.ok(!g.includes('utils/plain.ts'));
  assert.deepEqual(g, run(files, true).map.scopePlan.passes.general.files, 'deterministic');
});

test('light plan: missingShards does not ask for skipped passes', () => {
  const dir = repo(big());
  const res = scan(dir, { audit: false, history: false, light: true });
  fs.mkdirSync(path.join(dir, '.stanch'), { recursive: true });
  fs.writeFileSync(path.join(stateOf(dir), 'map.json'), JSON.stringify(res.map));
  assert.deepEqual(missingShards(dir).map((m) => m.file).sort(), ['ai-access.json', 'ai-general.json', 'ai-money-data.json']);
});

test('cli: scan --light writes a light plan and a plain scan stays full', () => {
  const dir = repo(big());
  const bin = path.join(BUILT, 'bin/stanch.js');
  execFileSync('node', [bin, 'scan', dir, '--light', '--no-audit', '--no-history'], { stdio: 'pipe' });
  assert.equal(JSON.parse(fs.readFileSync(path.join(stateOf(dir), 'map.json'), 'utf8')).scopePlan.mode, 'light');
  execFileSync('node', [bin, 'scan', dir, '--no-audit', '--no-history'], { stdio: 'pipe' });
  assert.equal(JSON.parse(fs.readFileSync(path.join(stateOf(dir), 'map.json'), 'utf8')).scopePlan.mode, 'full');
});

test('full mode is unchanged: six passes, access split into shards, nothing skipped', () => {
  const { map } = run(big(), false);
  assert.equal(map.scopePlan.mode, 'full');
  assert.equal(Object.keys(map.scopePlan.passes).length, 6);
  assert.ok(Object.values(map.scopePlan.passes).every((p) => !p.skipped && p.shards.length >= 1));
  assert.equal(map.scopePlan.passes.access.shards.length, 3);
});

// ---- report
const lightPlan = () => ({ mode: 'light', shardMax: 25, passes: {
  access: { files: ['a.ts'], shards: [{ n: 1, files: ['a.ts'] }] }, 'money-data': { files: ['b.ts'], shards: [{ n: 1, files: ['b.ts'] }] }, general: { files: ['a.ts'], shards: [{ n: 1, files: ['a.ts'] }] },
  flows: { files: [], shards: [], skipped: true }, claims: { files: [], shards: [], skipped: true }, logic: { files: [], shards: [], skipped: true } } });
const proj = (over = {}, findings: Raw[] = []) => tmpProject({
  'scan.json': scanEnv(findings), 'map.json': { claims: [{ claim_id: 'C-001', text: 'x', file: 'README.md', line: 1 }], scopePlan: lightPlan() },
  'ai-access.json': aiEnv('access', [], { scope: ['a.ts'] }), 'ai-money-data.json': aiEnv('money-data', [], { scope: ['b.ts'] }), 'ai-general.json': aiEnv('general', [], { scope: ['a.ts'] }), ...over });
const BANNER = 'Light check. It looked at the riskiest files only. Run /stanch:check full for everything.';

test('light report: clean run is inconclusive, never go, and says so at the top', () => {
  const r = buildReport(proj());
  assert.equal(r.verdict, 'inconclusive');
  assert.deepEqual(r.unfinished, []);
  const top = r.markdown.split('\n').slice(0, 8).join('\n');
  assert.ok(top.includes(BANNER), top);
  assert.ok(r.html.includes('Light check'));
});

test('light report: skipped passes are listed as not checked, by choice, not as failures', () => {
  const r = buildReport(proj());
  const nc = r.markdown.split('## Not checked')[1]!.split('\n## ')[0];
  for (const a of ['customer journeys', 'promises on your site', 'business logic']) assert.match(nc!, new RegExp(a));
  assert.match(nc!, /by choice/);
  assert.doesNotMatch(r.markdown, /did not finish/);
  assert.doesNotMatch(r.markdown, /without an outcome/);
});

test('light report: a blocker still gives not yet', () => {
  const r = buildReport(proj({}, [f({ severity: 'high', check: 'secrets.key_pattern', class: 'secrets', sources: ['scan:secrets.key_pattern'] })]));
  assert.equal(r.verdict, 'not yet');
  assert.ok(r.markdown.includes(BANNER));
});

test('light report: a run pass that is missing is still unfinished and named', () => {
  const dir = proj(); fs.rmSync(path.join(dir, '.stanch/ai-money-data.json'));
  const r = buildReport(dir);
  assert.equal(r.verdict, 'inconclusive');
  assert.deepEqual(r.unfinished, ['AI pass money-data']);
});

test('light report: stale envelopes of skipped passes are ignored', () => {
  const r = buildReport(proj({ 'ai-logic.json': aiEnv('logic', [], { fingerprint: 'sha256:old' }) }));
  assert.deepEqual(r.unfinished, []);
});

test('full report: no light banner, and a clean full run is still go', () => {
  const full = { claims: [], scopePlan: { passes: Object.fromEntries(['access', 'money-data', 'flows', 'claims', 'logic', 'general'].map((p) => [p, { files: [], shards: [{ n: 1, files: [] }] }])) } };
  const files: Raw = { 'scan.json': scanEnv([]), 'map.json': full };
  for (const p of ['access', 'money-data', 'flows', 'claims', 'logic', 'general']) files[`ai-${p}.json`] = aiEnv(p);
  const r = buildReport(tmpProject(files));
  assert.equal(r.verdict, 'go');
  assert.doesNotMatch(r.markdown, /Light check/);
});

// ---- skill and docs
test('skill: light by default, full on argument with the plan-usage warning', () => {
  const s = fs.readFileSync(path.join(root, 'skills/check/SKILL.md'), 'utf8');
  assert.match(s, /scan \. --light/);
  assert.match(s, /\bfull\b/);
  assert.match(s, /much more of your (Claude )?plan/i);
  assert.match(s, /Pro plan/);
});
test('docs: README and reference explain both modes and the light flag', () => {
  for (const d of ['README.md', 'docs/reference.md']) { const t = fs.readFileSync(path.join(root, d), 'utf8'); assert.match(t, /\/stanch:check full/, d); assert.match(t, /Light/i, d); }
  assert.match(fs.readFileSync(path.join(root, 'docs/reference.md'), 'utf8'), /node dist\/bin\/stanch\.js scan \. --light/);
});
test('skill: full yes starts at once, so a headless run never stops at the plan warning', () => {
  const s = fs.readFileSync(path.join(root, 'skills/check/SKILL.md'), 'utf8');
  assert.match(s, /`\/stanch:check full yes`/);
  assert.match(s, /With the words `full` and `yes`[^\n]*do not wait/i);
  for (const d of ['README.md', 'docs/reference.md']) assert.match(fs.readFileSync(path.join(root, d), 'utf8'), /\/stanch:check full yes/, d);
});
