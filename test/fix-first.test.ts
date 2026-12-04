import test from 'node:test';
import assert from 'node:assert/strict';
import { buildReport } from '../src/report/index.js';
import { f, scanEnv, allAi, tmpProject, type Raw } from './helpers.js';

const high = (i: number, over: Raw = {}): Raw => f({ id: `S-0${i}`, check: 'db.rls_missing', resource: `public.t${i}`, file: `db/m${i}.sql`, line: 3, severity: 'high', title: `Table t${i} is open`, sources: ['scan:db.rls_missing'], ...over });
const summary = (md: string): string[] => {
  const start = md.indexOf('## Fix these first');
  if (start < 0) return [];
  const body = md.slice(start).split('\n').slice(2);
  const end = body.findIndex((l) => l.startsWith('## '));
  return (end < 0 ? body : body.slice(0, end)).filter((l) => /^\d+\. /.test(l));
};

test('fix first: markdown lists at most five urgent problems, most urgent first, one line each', () => {
  const crit = f({ id: 'S-050', check: 'secrets.key_pattern', class: 'secrets', resource: 'stripe_live_secret', file: 'lib/pay.ts', line: 9, severity: 'critical', title: 'Stripe live key in source', sources: ['scan:secrets.key_pattern'] });
  const r = buildReport(tmpProject({ 'scan.json': scanEnv([high(1), high(2), high(3), high(4), high(5), high(6), high(7), crit]), ...allAi() }));
  const lines = summary(r.markdown);
  assert.ok(lines.length >= 1 && lines.length <= 5, `${lines.length} lines`);
  assert.match(lines[0]!, /lib\/pay\.ts/, 'the critical problem is first');
  for (const l of lines) assert.match(l, /^\d+\. .+\. First: .+/);
  assert.ok(r.markdown.indexOf('## Fix these first') < r.markdown.indexOf('All other problems'), 'nothing below is hidden: the full list is still there');
  assert.match(r.markdown, /\d+ more critical or high problems are listed below/);
});

test('fix first: html has the same summary above the problem list', () => {
  const r = buildReport(tmpProject({ 'scan.json': scanEnv([high(1), high(2)]), ...allAi() }));
  const i = r.html.indexOf('Fix these first');
  assert.ok(i > 0 && i < r.html.indexOf('Before launch'), 'summary comes before the groups');
  const block = r.html.slice(i, r.html.indexOf('</section>', i));
  assert.equal((block.match(/<li>/g) ?? []).length, 2);
  assert.match(block, /db\/m1\.sql/);
  assert.match(block, /First:/);
});

test('fix first: a report with no critical or high problem says so in one sentence, in both formats', () => {
  const r = buildReport(tmpProject({ 'scan.json': scanEnv([f({ id: 'S-070', check: 'config.debug_mode', class: 'config', severity: 'medium', file: 'a.ts', line: 1, resource: 'a.ts', title: 'Debug on', sources: ['scan:config.debug_mode'] })]), ...allAi() }));
  assert.ok(!r.markdown.includes('## Fix these first'));
  assert.match(r.markdown, /No critical or high problems were found\./);
  assert.match(r.html, /No critical or high problems were found\./);
  const none = buildReport(tmpProject({ 'scan.json': scanEnv([]), ...allAi() }));
  assert.match(none.markdown, /No critical or high problems were found\./);
});

test('fix first: a title that already names the file is not followed by the file again', () => {
  const crit = f({ id: 'S-050', check: 'secrets.key_pattern', class: 'secrets', resource: 'stripe_live_secret', file: 'lib/pay.ts', line: 9, severity: 'critical', title: 'Stripe live key in source', sources: ['scan:secrets.key_pattern'] });
  const r = buildReport(tmpProject({ 'scan.json': scanEnv([crit, high(1)]), ...allAi() }));
  const line = summary(r.markdown).find((l) => l.includes('lib/pay.ts'))!;
  assert.ok(line, 'the critical problem is listed');
  assert.equal(line.split('lib/pay.ts').length - 1, 1, line);
  const other = summary(r.markdown).find((l) => l.includes('db/m1.sql'))!;
  assert.match(other, /in `db\/m1\.sql`/, 'a title without the file still gets it');
  const html = r.html.slice(r.html.indexOf('Fix these first'), r.html.indexOf('</section>', r.html.indexOf('Fix these first')));
  assert.equal(html.split('lib/pay.ts').length - 1, 1);
});
