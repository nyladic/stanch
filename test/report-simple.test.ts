import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { STRIPE_LIVE_SECRET } from './fake-secrets.js';
import { f, scanEnv, allAi, tmpProject, type Raw } from './helpers.js';
import { buildReport } from '../src/report/index.js';
import { runReport } from '../bin/report.js';

const build = buildReport;
const env = (id: string, check: string, o: Raw = {}) => f({ id, check, class: 'secrets', severity: 'critical', file: '.env.production', resource: id, sources: [`scan:${check}`], ...o });
const pageOf = (findings: Raw[], options?: Raw): string => {
  const dir = tmpProject({ 'scan.json': scanEnv(findings), ...allAi() });
  build(dir, options);
  return fs.readFileSync(path.join(dir, '.stanch', 'report.html'), 'utf8');
};
const sections = (html: string): Record<string, string> => Object.fromEntries([...html.matchAll(/<section[^>]*>\s*<h2>([^<]+?)(?: <span[^>]*>\d+<\/span>)?<\/h2>([\s\S]*?)<\/section>/g)].map((m) => [m[1]!, m[2]!]));
const spread = () => [
  f({ id: 'T-1', resource: 'public.orders', severity: 'critical', file: 'a.sql', line: 1 }),
  f({ id: 'T-2', resource: 'public.orders', severity: 'critical', file: 'a.sql', line: 9, check: 'db.policy_true_hint' }),
  f({ id: 'T-3', resource: 'public.users', severity: 'high', file: 'b.sql', line: 2 }),
  f({ id: 'T-4', resource: 'public.logs', severity: 'medium', file: 'c.sql', line: 3 }),
  f({ id: 'T-5', resource: 'public.notes', severity: 'low', file: 'd.sql', line: 4 }),
];

test('simple report: the sections come in the order a reader needs them', () => {
  const html = pageOf(spread());
  const at = (s: string) => { const i = html.indexOf(s); assert.ok(i >= 0, s); return i; };
  const order = ['class="brand"', '<h1>', '<table', 'class="verdict"', '>Do today', '>Before launch', '>Soon', '>When you can', '>About this check', '<footer'].map(at);
  assert.deepEqual(order, [...order].sort((a, b) => a - b));
});

test('simple report: each problem sits in the group for its urgency', () => {
  const g = sections(pageOf(spread()));
  assert.deepEqual(Object.keys(g).slice(0, 4), ['Do today', 'Before launch', 'Soon', 'When you can']);
  assert.match(g['Do today']!, /id="T-1"|public\.orders/);
  assert.equal((g['Do today']!.match(/class="item"/g) ?? []).length, 1, 'two findings on one table are one problem');
  for (const [name, sev] of [['Before launch', 'High'], ['Soon', 'Medium'], ['When you can', 'Low']] as const) {
    assert.equal((g[name]!.match(/class="item"/g) ?? []).length, 1, name);
    assert.ok(g[name]!.includes(`>${sev} `) || g[name]!.includes(`${sev} ·`), name);
  }
});

test('simple report: an empty group is left out', () => {
  const g = sections(pageOf([f({ id: 'T-3', resource: 'public.users', severity: 'high', file: 'b.sql', line: 2 })]));
  assert.ok(!('Do today' in g) && !('Soon' in g) && 'Before launch' in g);
});

test('simple report: every problem shows a Do this line and a grey meta line with the first place and the id', () => {
  const g = sections(pageOf(spread()))['Do today']!;
  assert.match(g, /<p class="do"><span>Do this<\/span> [^<]+<\/p>/);
  const meta = /<p class="meta">([^<]+)<\/p>/.exec(g)![1]!;
  assert.match(meta, /^Critical · a\.sql:1 and 1 more · .+ · S-\d+$/);
});

test('simple report: the rest of a problem is folded in a native details element', () => {
  const g = sections(pageOf(spread()))['Do today']!;
  const d = /<details>([\s\S]*?)<\/details>/.exec(g)![1]!;
  for (const s of ['<summary>Details</summary>', 'Why it matters', 'Who fixes it', 'Steps', 'Where', 'a.sql:9']) assert.ok(d.includes(s), s);
  assert.ok(!g.includes('<details open'));
});

test('simple report: client and code copy rows appear only when given', () => {
  const bare = pageOf(spread());
  const table = (h: string) => /<table[^>]*>([\s\S]*?)<\/table>/.exec(h)![1]!;
  assert.ok(!/Client|Code copy/.test(table(bare)));
  for (const row of ['Repository', 'Checked on', 'Objective']) assert.ok(table(bare).includes(`<td>${row}</td>`), row);
  const full = table(pageOf(spread(), { client: 'Acme Ltd', objective: 'Check before the pilot', codeDeletedOn: '2026-12-08' }));
  assert.ok(full.includes('Acme Ltd') && full.includes('Check before the pilot') && full.includes('Deleted from our machine on 2026-12-08'));
  assert.ok(full.indexOf('Client') < full.indexOf('Repository') && full.indexOf('Objective') < full.indexOf('Code copy'));
});

test('simple report: given values are escaped', () => {
  const html = pageOf(spread(), { client: '<img src=x onerror=alert(1)>' });
  assert.ok(!html.includes('<img') && html.includes('&lt;img'));
});

test('simple report: the verdict line, the open-now sentence and the counts line', () => {
  const v = /<div class="verdict">([\s\S]*?)<\/div>/.exec(pageOf(spread()))![1]!;
  assert.match(v, /class="big">Not ready to launch</);
  assert.match(v, /problems? leave customer data, keys or accounts open to anyone today/);
  assert.match(v, /4 problems in all\. 1 critical, 1 high, 1 medium, 1 low\./);
});

test('simple report: no script is needed to read it, and it stays minimal', () => {
  const html = pageOf(spread());
  assert.ok(!/<script|<noscript|onclick|data-theme/i.test(html));
  assert.ok(!/https?:\/\/|<link|@import|url\(|<canvas|<svg|<img/i.test(html));
  assert.match(html, /prefers-color-scheme: ?dark/);
  assert.match(html, /@media print/);
  assert.match(html, /font:[^;]*system-ui/);
  assert.ok(!/class="(sev|pill|chip|tag)/.test(html), 'no badges');
});

test('simple report: About this check lists what passed and what was not checked', () => {
  const about = sections(pageOf(spread()))['About this check']!;
  for (const h of ['What we checked', 'What passed', 'Not checked']) assert.ok(about.includes(`<h3>${h}</h3>`), h);
});

test('simple report: a clean run has no groups and says so', () => {
  const html = pageOf([]);
  const g = sections(html);
  assert.ok(!('Do today' in g));
  assert.match(html, /No problems found/);
});

test('simple report: secrets stay masked in the page, the meta line and the details', () => {
  const C = STRIPE_LIVE_SECRET;
  const html = pageOf([env('S-1', 'secrets.env_committed', { line: 5, title: `key ${C}`, evidence: `k = "${C}"`, fix: `rotate ${C}`, file: `config-${C}.js` })]);
  assert.ok(!html.includes(C));
  assert.match(html, /Rotate the key at the service that issued it/);
  assert.ok(!html.includes('/stanch:fix S-1'), 'a secret has no fix command');
});

test('simple report: one row per problem, with every place and the stable id in the details', () => {
  const html = pageOf(spread());
  const ids = [...html.matchAll(/<li class="item" id="([^"]+)"/g)].map((x) => x[1]!);
  assert.equal(ids.length, 4);
  assert.equal(new Set(ids).size, 4);
  for (const id of ids) assert.match(id, /^S-\d+/);
  const orders = html.split('<li class="item"').find((row) => row.includes('a.sql:1'))!;
  assert.ok(orders.includes('a.sql:9'));
});

test('simple report: a secret lists every key and has no fix command', () => {
  const html = pageOf([env('S-1', 'secrets.env_committed', { line: 5, evidence: 'keys: A_KEY, B_KEY, C_KEY' }), f({ id: 'T-1', resource: 'public.t', severity: 'high', file: 'a.sql', line: 1 })]);
  for (const k of ['A_KEY', 'B_KEY', 'C_KEY']) assert.ok(html.includes(`<code>${k}</code>`), k);
  assert.ok(!html.includes('/stanch:fix S-1'));
  assert.match(html, /\/stanch:fix S-\d+<\/code> in Claude Code/);
});

test('simple report: a script in a title is escaped and never executable', () => {
  const evil = '</script><script>alert(1)</script>';
  const html = pageOf([f({ id: 'S-1', severity: 'critical', title: evil, check: 'ai.access.x' })]);
  assert.ok(!html.includes('<script') && html.includes('&lt;/script&gt;'));
});

test('stanch report passes the three optional rows as flags and refuses an unknown flag', () => {
  const sink = { write: () => true };
  const dir = tmpProject({ 'scan.json': scanEnv(spread()), ...allAi() });
  assert.equal(runReport([dir, '--client=Acme Ltd', '--objective=Pilot check', '--code-deleted-on=2026-12-08'], sink, sink), 0);
  const html = fs.readFileSync(path.join(dir, '.stanch', 'report.html'), 'utf8');
  for (const text of ['Acme Ltd', 'Pilot check', 'Deleted from our machine on 2026-12-08']) assert.ok(html.includes(text), text);
  const errors: string[] = [];
  assert.equal(runReport([dir, '--clent=Acme'], sink, { write: (text) => { errors.push(String(text)); return true; } }), 2);
  assert.match(errors.join(''), /Unknown option --clent/);
});

const TAGS = ['code', 'li', 'ul', 'ol', 'details', 'p', 'section', 'table', 'tr', 'td', 'div'];
const unbalanced = (html: string): string[] => TAGS.filter((tag) => (html.match(new RegExp(`<${tag}[ >]`, 'g')) ?? []).length !== (html.match(new RegExp(`</${tag}>`, 'g')) ?? []).length);

test('simple report: every rendered page has balanced tags', () => {
  const keyed = [
    env('S-1', 'secrets.env_committed', { line: 5, evidence: 'NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=eyJh[masked]' }),
    env('S-2', 'secrets.key_pattern', { line: 6, resource: 'STRIPE_SECRET_KEY', evidence: 'STRIPE_SECRET_KEY=sk_l[masked]' }),
    env('S-3', 'secrets.key_pattern', { line: 7, resource: 'OPENAI', evidence: 'NEXT_PUBLIC_OPENAI_API_KEY=sk-p[masked]' }),
  ];
  for (const findings of [spread(), keyed, [], [f({ severity: 'critical', title: '<b>x</b>' })]]) assert.deepEqual(unbalanced(pageOf(findings)), []);
});

test('simple report: adjacent evidence lines with key-shaped values stay separate items, both masked', () => {
  const A = STRIPE_LIVE_SECRET;
  const html = pageOf([
    env('S-1', 'secrets.env_committed', { line: 5, evidence: `STRIPE_SECRET_KEY=${A}` }),
    env('S-2', 'secrets.key_pattern', { line: 6, resource: 'OPENAI', evidence: 'NEXT_PUBLIC_OPENAI_API_KEY=sk-p[masked]' }),
    env('S-3', 'secrets.key_pattern', { line: 7, resource: 'SUPA', evidence: 'NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=eyJh[masked]' }),
  ]);
  assert.ok(!html.includes(A));
  const saw = [...html.matchAll(/What we saw<\/b> \(secrets masked\)<\/p><ul>([\s\S]*?)<\/ul>/g)].flatMap((x) => [...x[1]!.matchAll(/<li><code>([^<]*)<\/code><\/li>/g)].map((y) => y[1]!));
  assert.ok(saw.some((x) => x.startsWith('STRIPE_SECRET_KEY=')), 'first line is its own item');
  assert.ok(saw.some((x) => x.startsWith('NEXT_PUBLIC_OPENAI_API_KEY=sk-p[masked]')), 'second line is its own item');
  assert.ok(saw.some((x) => x.startsWith('NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=eyJh[masked]')), 'third line is its own item');
  assert.deepEqual(unbalanced(html), []);
});

test('stanch report rejects a --code-deleted-on that is not a real YYYY-MM-DD date', () => {
  const dir = tmpProject({ 'scan.json': scanEnv(spread()), ...allAi() });
  const sink = { write: () => true };
  for (const bad of ['31 February 2026', 'not-a-date', '2026-02-31', '2026-13-01', '2026-2-3', '8 December 2026']) {
    const errors: string[] = [];
    assert.equal(runReport([dir, `--code-deleted-on=${bad}`], sink, { write: (text) => { errors.push(String(text)); return true; } }), 2, bad);
    assert.match(errors.join(''), /--code-deleted-on.*YYYY-MM-DD/, bad);
  }
  assert.equal(runReport([dir, '--code-deleted-on=2028-02-29'], sink, sink), 0);
});
