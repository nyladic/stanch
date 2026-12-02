import test from 'node:test';
import assert from 'node:assert/strict';
import { buildReport } from '../src/report/index.js';
import { f, scanEnv, allAi, tmpProject, type Raw } from './helpers.js';

const env = (id: string, check: string, o: Raw = {}) => f({ id, check, class: 'secrets', severity: 'critical', file: '.env.production', resource: id, sources: [`scan:${check}`], ...o });
const findings = () => [
  env('S-1', 'secrets.env_committed', { line: 5, evidence: 'keys: A_KEY, B_KEY' }),
  f({ id: 'T-1', resource: 'public.orders', severity: 'critical', file: 'a.sql', line: 1 }),
  f({ id: 'T-2', resource: 'public.users', severity: 'medium', file: 'b.sql', line: 2 }),
  f({ id: 'T-3', resource: 'public.logs', severity: 'low', file: 'c.sql', line: 3 }),
  f({ id: 'T-4', resource: 'public.notes', severity: 'low', file: 'd.sql', line: 4 }),
];

/** Reads the numbers and ids out of the two rendered files, the way a person reading each would. */
function readMarkdown(md: string) {
  const sections = md.split(/^#{3,4} /m).slice(1).filter((s) => /^(?:\d+\. )?.* \((critical|high|medium|low)\)\n/.test(s));
  const severities = sections.map((s) => /\((critical|high|medium|low)\)\n/.exec(s)![1]!);
  const ids = sections.map((s) => /\[([A-Z]+-\d+)\]/.exec(s)![1]!).sort();
  const lead = /^\*\*[^*]+\.\*\* (\d+) problems? to fix before launch \((\d+) confirmed open right now\)/m.exec(md)!;
  return { severities, ids, total: Number(lead[1]), now: Number(lead[2]) };
}
function readHtml(html: string) {
  const items = [...html.matchAll(/<li class="item" id="([^"]+)">[\s\S]*?<p class="meta">(Critical|High|Medium|Low) /g)];
  const total = /(\d+) problems? in all\./.exec(html)!;
  const now = /(\d+) problems? leaves? customer data/.exec(html);
  return { total: Number(total[1]), now: now ? Number(now[1]) : 0, ids: items.map((x) => x[1]!).sort(), severities: items.map((x) => x[2]!.toLowerCase()) };
}

test('report.md and report.html show the same problem count, severity counts, open-now count and ids', () => {
  const dir = tmpProject({ 'scan.json': scanEnv(findings()), ...allAi() });
  const { markdown, html } = buildReport(dir);
  const md = readMarkdown(markdown);
  const h = readHtml(html);
  assert.equal(md.total, h.total, 'headline count');
  assert.equal(h.ids.length, h.total, 'one row per counted problem');
  assert.equal(md.total, 5, 'the env file and four tables are five problems');
  for (const sev of ['critical', 'high', 'medium', 'low']) assert.equal(md.severities.filter((s) => s === sev).length, h.severities.filter((s) => s === sev).length, `${sev} count`);
  assert.equal(md.now, h.now, 'open right now');
  assert.deepEqual(md.ids, h.ids, 'problem ids');
});
