import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { scan, writeOutputs } from '../src/scan.js';
import { buildReport } from '../src/report/index.js';
import { MEASURED_RUNS, estimateFor } from '../src/estimate.js';
import { batchesOf } from '../src/progress.js';
import { aiEnv, scanEnv, tmpProject, repo, PASSES, BUILT, ROOT, type Raw } from './helpers.js';

const PKG = '{"dependencies":{"next":"14.0.0","@supabase/supabase-js":"2"}}';
const files = (): Record<string, string> => { const o: Record<string, string> = { 'package.json': PKG }; for (let i = 0; i < 8; i++) o[`lib/m${i}.ts`] = `// stripe\nexport const v${i} = ${i};\n`; return o; };
const cli = (...args: string[]) => spawnSync(process.execPath, [path.join(BUILT, 'bin/stanch.js'), ...args], { encoding: 'utf8', input: '', timeout: 60000 });
const read = (rel: string): string => fs.readFileSync(path.join(ROOT, rel), 'utf8');

test('estimate: a full plan prints files, subagents, minutes and a cost range with its source', () => {
  const out = cli('scan', repo(files()), '--no-audit', '--no-history');
  assert.equal(out.status, 0);
  const line = out.stdout.split('\n').find((l) => l.startsWith('estimate:')) ?? '';
  assert.match(line, /^estimate: \d+ files to review, \d+ AI subagents, about \d+ to \d+ minutes, \$\d+\.\d\d to \$\d+\.\d\d at Opus 5\.5 API list prices \(based on \d+ measured runs, 1 and 3 December 2026\)/);
  assert.doesNotMatch(out.stdout, /%|percent/);
  assert.match(out.stdout, /uses much more of your plan than the light check/);
  assert.doesNotMatch(cli('scan', repo(files()), '--light', '--no-audit', '--no-history').stdout, /^estimate:/m);
});

test('estimate: the fitted table reproduces the measured bench runs within its stated range', () => {
  assert.equal(MEASURED_RUNS.filter((r) => r.name.startsWith('bench-')).length, 16);
  for (const run of MEASURED_RUNS) {
    const e = estimateFor({ files: run.files, subagents: run.subagents });
    assert.ok(run.costUsd >= e.costUsd[0] && run.costUsd <= e.costUsd[1], `${run.name} cost ${run.costUsd} in ${e.costUsd.join(" to ")}`);
    assert.ok(run.minutes === null || (run.minutes >= e.minutes[0] && run.minutes <= e.minutes[1]), `${run.name} minutes ${run.minutes} in ${e.minutes.join(" to ")}`);
    assert.ok(e.costUsd[1] / e.costUsd[0] <= 3.5 && e.costUsd[1] > e.costUsd[0]);
  }
});

test('estimate: full yes prints it as a note and does not wait', () => {
  const s = read('skills/check/SKILL.md');
  assert.match(s, /With the words `full` and `yes`[^\n]*estimate[^\n]*as a note[^\n]*do not wait/i);
  const t0 = Date.now();
  const out = cli('scan', repo(files()), '--no-audit', '--no-history');
  assert.equal(out.status, 0); assert.ok(Date.now() - t0 < 30000);
});

test('report: About shows the estimate beside what the run used', () => {
  const dir = repo(files());
  const res = scan(dir, { audit: false, history: false }); writeOutputs(dir, res);
  for (const pass of PASSES) { const p = (res.map.scopePlan.passes as Raw)[pass]; for (const s of p.shards) fs.writeFileSync(path.join(dir, '.stanch', p.shards.length > 1 ? `ai-${pass}-${s.n}.json` : `ai-${pass}.json`), JSON.stringify(aiEnv(pass, [], { fingerprint: res.scan.fingerprint, run: res.scan.run, scope: s.files, ...(p.shards.length > 1 ? { shard: s.n } : {}) }))); }
  const r = buildReport(dir);
  assert.match(r.markdown, /Estimated before the run: \d+ files, \d+ AI subagents, about \d+ to \d+ minutes, \$\d+\.\d\d to \$\d+\.\d\d/);
  assert.match(r.markdown, /Used: \d+ files, \d+ AI subagents, \d+ minutes?/);
  assert.match(fs.readFileSync(path.join(dir, '.stanch/report.html'), 'utf8'), /Estimated before the run/);
});

test('progress: batch lines count shard files and findings already written', () => {
  const sh = (n: number) => Array.from({ length: n }, (_, i) => ({ n: i + 1, files: [`f${i}.ts`] }));
  const plan: Raw = { mode: 'full', passes: { access: { files: [], shards: sh(3) }, 'money-data': { files: [], shards: sh(1) }, flows: { files: [], shards: sh(1) }, claims: { files: [], shards: sh(1) }, logic: { files: [], shards: sh(1) }, general: { files: [], shards: sh(3) } } };
  assert.deepEqual(batchesOf(plan).map((b) => b.length), [5, 5]);
  const w = (name: string, n: number, extra: Raw = {}) => [name, aiEnv('x', Array.from({ length: n }, (_, i) => ({ id: 'A' + i, check: 'ai.x', resource: 'r' + i, class: 'config', severity: 'low', confidence: 'likely', file: 'f.ts', line: 1, title: 't', evidence: 'e', fix: 'x', sources: ['ai:x'] })), extra)] as const;
  const dir = tmpProject({ 'scan.json': scanEnv(), 'map.json': { claims: [], scopePlan: plan }, ...Object.fromEntries([w('ai-access-1.json', 2, { shard: 1 }), w('ai-access-2.json', 1, { shard: 2 }), w('ai-money-data.json', 0)]) });
  const run = (...a: string[]) => cli('progress', dir, ...a);
  assert.equal(run('started', '1').stdout, 'Review batch 1 of 2 started: access, money and data, flows.\n');
  assert.equal(run('done', '1').stdout, 'Review batch 1 of 2 done, 3 findings so far.\n');
  const fp = JSON.parse(fs.readFileSync(path.join(dir, '.stanch/map.json'), 'utf8')).scopePlan.fingerprint;
  fs.writeFileSync(path.join(dir, '.stanch/ai-logic.json'), JSON.stringify({ ...w('x', 4)[1], fingerprint: fp }));
  assert.equal(run('done', '2').stdout, 'Review batch 2 of 2 done, 7 findings so far.\n');
  assert.equal(run('started', '2').stdout, 'Review batch 2 of 2 started: claims, logic, general.\n');
  assert.notEqual(run('started', '3').status, 0);
  assert.match(read('skills/check/SKILL.md'), /stanch\.js progress \. started/);
});

test('docs: README, reference, FAQ and CHANGELOG describe recheck, the estimate and progress', () => {
  for (const d of ['README.md', 'docs/reference.md', 'docs/faq.md']) { const t = read(d); assert.match(t, /\/stanch:check recheck/, d); assert.match(t, /estimate/i, d); }
  for (const d of ['README.md', 'docs/reference.md']) assert.match(read(d), /stanch progress/, d);
  const log = read('CHANGELOG.md');
  // The entries wait under [Unreleased] until the release step dates them, so read everything above the 0.2.1 heading.
  const section = log.split(/^## 0\.2\.1 /m)[0]!;
  for (const word of [/re-check/i, /estimate/i, /progress/i, /Why:/]) assert.match(section, word);
  assert.match(read('skills/check/SKILL.md'), /`\/stanch:check recheck`/);
});
