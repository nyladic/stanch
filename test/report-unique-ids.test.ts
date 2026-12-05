import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { buildReport } from '../src/report/index.js';
import { f, scanEnv, aiEnv, allAi, tmpProject, type Raw } from './helpers.js';

const ai = (id: string, o: Raw): Raw => f({ id, check: `ai.logic.${id.toLowerCase()}`, sources: ['ai:logic'], confidence: 'likely', ...o });
const idsIn = (text: string): string[] => [...text.matchAll(/\[([A-Z]-\d+)\]/g)].map((m) => m[1] ?? '');

/** A copy folded into an entry keeps the id its own pass gave it. Passes number their findings from 1 too, so that id can equal a stored id of another problem. */
function project(): string {
  const scan = [
    f({ id: 'S-001', check: 'db.rls_missing', resource: 'public.orders', file: 'a.sql', line: 3, severity: 'high', title: 'RLS missing on orders' }),
    f({ id: 'S-002', check: 'config.debug_mode', class: 'config', resource: 'DEBUG', file: 'config/prod.py', line: 3, severity: 'medium', title: 'Debug mode is on' }),
  ];
  const copy = ai('S-002', { class: 'database', resource: 'public.orders', file: 'a.sql', line: 3, title: 'orders has no RLS' });
  return tmpProject({ 'scan.json': scanEnv(scan, { checked: ['db.rls_missing', 'config.debug_mode'] }), ...allAi({ logic: aiEnv('logic', [copy]) }) });
}

test('every id shown in report.md belongs to one problem only', () => {
  const dir = project();
  const r = buildReport(dir);
  const merged = r.findings.filter((g: Raw) => (g.merged_from ?? []).length > 0);
  assert.equal(merged.length, 1, 'the fixture must fold one copy into an entry');
  const md = fs.readFileSync(path.join(dir, '.stanch', 'report.md'), 'utf8');
  const owner = new Map<string, string>();
  for (const section of md.split(/\n### /).slice(1)) {
    const title = section.split('\n')[0] ?? '';
    for (const id of idsIn(section)) {
      assert.ok(!owner.has(id) || owner.get(id) === title, `${id} is shown for "${owner.get(id)}" and for "${title}"`);
      owner.set(id, title);
    }
  }
  const stored = new Set(r.findings.map((g: Raw) => g.sid));
  for (const id of owner.keys()) assert.ok(stored.has(id), `${id} is not a stored id`);
});

test('a folded copy shows its place and title but no id of its own', () => {
  const dir = project();
  buildReport(dir);
  const md = fs.readFileSync(path.join(dir, '.stanch', 'report.md'), 'utf8');
  const line = md.split('\n').find((l) => l.includes('orders has no RLS'));
  assert.ok(line, 'the copy is listed');
  assert.doesNotMatch(line, /\[[A-Z]-\d+\]/);
});
