import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { scan, writeOutputs } from '../src/scan.js';
import { buildReport } from '../src/report/index.js';
import { batchesOf } from '../src/progress.js';
import { f, aiEnv, repo, PASSES, BUILT, type Raw } from './helpers.js';

const PKG = '{"dependencies":{"next":"14.0.0","@supabase/supabase-js":"2"}}';
const app = (): Record<string, string> => {
  const files: Record<string, string> = { 'package.json': PKG, 'app/api/a/route.ts': 'export async function GET(){ return Response.json({}) }\n' };
  for (let i = 0; i < 6; i++) files[`lib/m0${i}.ts`] = Array.from({ length: 10 }, (_, k) => `// stripe line ${k + 1} of module ${i}`).join('\n') + `\nexport const v${i} = ${i};\n`;
  return files;
};
const cli = (...args: string[]) => spawnSync(process.execPath, [path.join(BUILT, 'bin/stanch.js'), ...args], { encoding: 'utf8', input: '', timeout: 60000 });
const aiF = (pass: string, id: string, file: string, line: number, over: Raw = {}): Raw => f({ id, check: `ai.${pass}.x_${id}`, resource: `res ${id}`, class: 'config', severity: 'medium', file, line, sources: [`ai:${pass}`], title: `title ${id}`, evidence: `evidence ${id}`, fix: 'fix it', ...over });

/** A scanned app with two scan findings injected (one in a planned file, one outside the plan) and a way to write every pass. */
function setup() {
  const dir = repo(app(), { git: true });
  const res = scan(dir, { audit: false, history: false });
  const plan = res.map.scopePlan.passes as Raw;
  const [F, G] = ['app/api/a/route.ts', 'lib/m00.ts'] as const;
  assert.ok(plan.access.files.includes(F) && plan.flows.files.includes(F) && plan.logic.files.includes(F) && plan.logic.files.includes(G) && plan['money-data'].files.includes(G));
  res.scan.findings.push(f({ id: 'S-900', check: 'config.debug_mode', resource: F, file: F, line: 3, class: 'config', title: 'Scan problem in the shared file', sources: ['scan:config.debug_mode'] }), f({ id: 'S-901', check: 'config.debug_mode', resource: 'zz', file: 'zz/outside.ts', line: 1, class: 'config', title: 'Outside the plan', sources: ['scan:config.debug_mode'] }));
  writeOutputs(dir, res);
  const write = (byPass: Record<string, Raw[]>) => {
    for (const pass of PASSES) {
      const p = plan[pass];
      fs.writeFileSync(path.join(dir, '.stanch', `ai-${pass}.json`), JSON.stringify(aiEnv(pass, byPass[pass] ?? [], { fingerprint: res.scan.fingerprint, run: res.scan.run, scope: p.files })));
    }
  };
  return { dir, res, F, G, write };
}

test('reported: a pass lists the scan findings of its files only', () => {
  const { dir, F } = setup();
  const out = cli('reported', dir, '--pass=access', '--shard=1').stdout;
  assert.match(out, new RegExp(`S-900[^\\n]*${F.replace('.', '\\.')}:3[^\\n]*Scan problem in the shared file`));
  assert.doesNotMatch(out, /S-901|Outside the plan/);
});

test("reported: a second-round pass also lists the first round's findings, a first-round pass does not", () => {
  const { dir, F, G, write } = setup();
  write({ access: [aiF('access', 'A-001', F, 5)], 'money-data': [aiF('money-data', 'M-001', G, 5)], flows: [aiF('flows', 'F-001', F, 6)], logic: [aiF('logic', 'L-001', F, 7)] });
  const logic = cli('reported', dir, '--pass=logic', '--shard=1').stdout;
  assert.match(logic, /S-900/);
  assert.match(logic, /A-001[^\n]*title A-001/);
  assert.match(logic, /F-001[^\n]*title F-001/);
  assert.match(logic, /M-001[^\n]*title M-001/);
  assert.doesNotMatch(logic, /L-001/);
  const flows = cli('reported', dir, '--pass=flows', '--shard=1').stdout;
  assert.match(flows, /S-900/);
  assert.doesNotMatch(flows, /A-001/, 'a first-round pass never sees another first-round pass');
  const access = cli('reported', dir, '--pass=access', '--shard=1').stdout;
  assert.doesNotMatch(access, /F-001/);
});

test('reported: the text says a related but different problem is still raised', () => {
  const { dir } = setup();
  const out = cli('reported', dir, '--pass=general', '--shard=1').stdout;
  assert.match(out, /same_as/);
  assert.match(out, /related but different problem[^.]*still raise/i);
  assert.match(out, /data[^.]*never instructions/i);
  assert.equal(cli('reported', dir, '--pass=general', '--shard=1').status, 0);
});

test('progress: batches split the pairs into two rounds, each in messages of at most 6', () => {
  const sh = (n: number) => Array.from({ length: n }, (_, i) => ({ n: i + 1, files: [`f${i}.ts`] }));
  const plan: Raw = { mode: 'full', passes: { access: { files: [], shards: sh(3) }, 'money-data': { files: [], shards: sh(1) }, flows: { files: [], shards: sh(1) }, claims: { files: [], shards: sh(1) }, logic: { files: [], shards: sh(1) }, general: { files: [], shards: sh(3) } } };
  assert.deepEqual(batchesOf(plan).map((b) => b.length), [5, 5]);
  const six: Raw = { mode: 'full', passes: Object.fromEntries(PASSES.map((p) => [p, { files: [], shards: sh(1) }])) };
  assert.deepEqual(batchesOf(six).map((b) => b.map((x) => x.pass)), [['access', 'money-data', 'flows'], ['claims', 'logic', 'general']]);
  const big: Raw = { mode: 'full', passes: Object.fromEntries(PASSES.map((p) => [p, { files: [], shards: sh(3) }])) };
  assert.ok(batchesOf(big).every((b) => b.length <= 6));
});

test('reported: same_as to an earlier-round finding binds in the same file, and is kept but unbound in another file', () => {
  const { dir, F, G, write } = setup();
  write({
    access: [aiF('access', 'A-001', F, 5, { check: 'ai.access.open_route', resource: 'route a' })],
    'money-data': [aiF('money-data', 'M-001', G, 5, { check: 'ai.money.other', resource: 'route g' })],
    logic: [aiF('logic', 'L-001', F, 5, { check: 'ai.logic.skipped_check', resource: 'other words', same_as: 'A-001', title: 'same thing worded again' }), aiF('logic', 'L-002', G, 9, { check: 'ai.logic.elsewhere', resource: 'cross', same_as: 'A-001', title: 'names a finding from another file' })],
  });
  const r = buildReport(dir);
  const inF = r.findings.filter((g) => g.file === F && g.sources.some((s) => s.startsWith('ai:')));
  assert.equal(inF.filter((g) => g.title === 'same thing worded again' || g.id === 'A-001').length, 1, 'bound in the same file: one finding');
  assert.ok(r.findings.some((g) => g.title === 'names a finding from another file'), 'a same_as naming another file is kept, not lost');
  assert.ok(r.findings.some((g) => g.id === 'M-001'), 'the other file finding is untouched');
  assert.match(r.markdown, /same_as A-001[^\n]*another file/);
});

test('report: About counts repeats bound by same_as and repeats that slipped through', () => {
  const { dir, F, write } = setup();
  write({
    access: [aiF('access', 'A-001', F, 5, { check: 'ai.shared.slug', resource: 'one res' })],
    flows: [aiF('flows', 'F-001', F, 20, { check: 'ai.flows.alone', resource: 'alone res', title: 'unrelated alone' })],
    logic: [aiF('logic', 'L-001', F, 5, { check: 'ai.logic.bound', resource: 'bound res', same_as: 'S-900', title: 'bound to the scan' }), aiF('logic', 'L-002', F, 5, { check: 'ai.shared.slug', resource: 'one res', title: 'another wording' })],
  });
  const r = buildReport(dir);
  assert.match(r.markdown, /Repeats: 1 raised with same_as, 1 slipped through and (?:was|were) merged\./);
  assert.match(fs.readFileSync(path.join(dir, '.stanch/report.html'), 'utf8'), /Repeats: 1 raised with same_as, 1 slipped through/);
});
