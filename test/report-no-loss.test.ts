import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { buildReport } from '../src/report/index.js';
import { f, scanEnv, aiEnv, allAi, tmpProject, type Raw } from './helpers.js';

const ai = (id: string, pass: string, o: Raw): Raw => f({ id, check: `ai.${pass}.${id.toLowerCase()}`, sources: [`ai:${pass}`], confidence: 'likely', ...o });

/** A mixed corpus: scan and AI findings of different problems packed into the same files and the same few lines. */
function corpus(): { scan: Raw[]; aiByPass: Record<string, Raw[]> } {
  return {
    scan: [
      f({ id: 'S-001', check: 'db.rls_missing', resource: 'public.orders', file: 'db/schema.sql', line: 10, severity: 'high', title: 'RLS missing on orders' }),
      f({ id: 'S-002', check: 'config.cors_credentials', class: 'config', resource: 'cors', file: 'api/server.ts', line: 5, severity: 'high', title: 'CORS allows credentials from any origin' }),
      f({ id: 'S-003', check: 'config.debug_mode', class: 'config', resource: 'DEBUG', file: 'config/prod.py', line: 3, severity: 'medium', title: 'Debug mode is on' }),
    ],
    aiByPass: {
      logic: [
        ai('L-1', 'logic', { class: 'database', resource: 'orders', file: 'db/schema.sql', line: 11, severity: 'medium', title: 'orders has no unique constraint on the payment reference' }),
        ai('L-2', 'logic', { class: 'database', resource: 'orders', file: 'db/schema.sql', line: 12, severity: 'medium', title: 'No foreign key from order items to orders' }),
      ],
      general: [
        ai('G-1', 'general', { class: 'config', resource: 'cors', file: 'api/server.ts', line: 6, severity: 'medium', title: 'CORS also reflects any request header' }),
        ai('G-2', 'general', { class: 'config', resource: 'profile', file: 'config/prod.py', line: 4, severity: 'medium', title: 'The production profile enables the debug toolbar' }),
        ai('G-3', 'general', { class: 'config', resource: 'file handle', file: 'api/server.ts', line: 7, severity: 'low', title: 'A file handle opened per request is never closed' }),
      ],
    },
  };
}

test('G2 guard: every finding a pass or the scan produced is in the report, as an entry or under the entry it was merged into', () => {
  const { scan, aiByPass } = corpus();
  const files: Raw = { 'scan.json': scanEnv(scan, { checked: ['config.cors_credentials', 'config.debug_mode', 'db.rls_missing'] }), ...allAi(Object.fromEntries(Object.entries(aiByPass).map(([pass, list]) => [pass, aiEnv(pass, list)]))) };
  const dir = tmpProject(files);
  const r = buildReport(dir);
  const md = fs.readFileSync(path.join(dir, '.stanch', 'report.md'), 'utf8');
  const html = fs.readFileSync(path.join(dir, '.stanch', 'report.html'), 'utf8');
  const all = [...scan, ...Object.values(aiByPass).flat()];
  assert.ok(r.findings.length >= 1);
  const placed = new Set(r.findings.flatMap((k: Raw) => [k.id, ...(k.merged_from ?? []).map((m: Raw) => m.id)]));
  for (const g of all) {
    assert.ok(placed.has(g.id), `${g.id} is neither an entry nor merged into one`);
    assert.ok(md.includes(g.title), `${g.id} (${g.title}) is not in report.md`);
    assert.ok(html.includes(g.file), `${g.file} missing from report.html`);
  }
});

test('G2 guard: a folded finding is listed with its own location and title under Found in N places', () => {
  const { scan, aiByPass } = corpus();
  const dir = tmpProject({ 'scan.json': scanEnv(scan), ...allAi({ general: aiEnv('general', aiByPass['general']) }) });
  buildReport(dir);
  const md = fs.readFileSync(path.join(dir, '.stanch', 'report.md'), 'utf8');
  for (const g of aiByPass['general']!) assert.ok(md.includes(g.title), `${g.id} has no place of its own`);
});

test('G2 guard: two different tables, a CORS finding and a constraint finding are never one entry', () => {
  const { scan, aiByPass } = corpus();
  const dir = tmpProject({ 'scan.json': scanEnv(scan), ...allAi({ logic: aiEnv('logic', aiByPass['logic']), general: aiEnv('general', aiByPass['general']) }) });
  const r = buildReport(dir);
  const titles = r.findings.map((g: Raw) => g.title).join('\n');
  for (const needle of ['unique constraint', 'foreign key', 'CORS also reflects', 'debug toolbar', 'never closed']) assert.match(titles, new RegExp(needle), `${needle} merged away`);
});

test('G2 merge: a merged copy is kept whole under merged_from', () => {
  const dir = tmpProject({ 'scan.json': scanEnv([f({ id: 'S-1', check: 'db.rls_missing', file: 'a.sql', line: 3 })]), ...allAi({ logic: aiEnv('logic', [ai('L-9', 'logic', { class: 'database', resource: 'public.orders', file: 'a.sql', line: 3, title: 'orders has no RLS' })]) }) });
  const r = buildReport(dir);
  assert.equal(r.findings.length, 1);
  assert.deepEqual(r.findings[0]!.merged_from?.map((m: Raw) => m.id), ['L-9']);
});
