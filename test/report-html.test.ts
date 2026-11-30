import test from 'node:test';
import { STRIPE_LIVE_SECRET } from './fake-secrets.js';
import { ROOT, type Raw } from './helpers.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { buildReport } from '../src/report/index.js';
import { f, scanEnv, allAi, tmpProject } from './helpers.js';

const env = (id: string, check: string, o: Raw = {}) => f({ id, check, class: 'secrets', severity: 'critical', file: '.env.production', resource: id, sources: [`scan:${check}`], ...o });
const dirOf = (findings: Raw[], o: Raw = {}) => { const d = tmpProject({ 'scan.json': scanEnv(findings, o.scan), ...allAi(), ...(o.files ?? {}) }); buildReport(d); return d; };
const htmlOf = (findings: Raw[], o: Raw = {}) => fs.readFileSync(path.join(dirOf(findings, o), '.stanch', 'report.html'), 'utf8');
const dataBlock = (html: string) => /<script type="application\/json" id="data">([\s\S]*?)<\/script>/.exec(html)![1]!;
const dataOf = (html: string): Raw => JSON.parse(dataBlock(html));
const many = () => [
  env('S-1', 'secrets.env_committed', { line: 5, evidence: 'keys: A_KEY, B_KEY, C_KEY' }),
  env('S-2', 'secrets.key_pattern', { line: 6, resource: 'A_KEY', evidence: 'A_KEY=sk_l[masked]' }),
  f({ id: 'T-1', resource: 'public.orders', severity: 'critical', file: 'a.sql', line: 1 }),
  f({ id: 'T-2', resource: 'public.orders', severity: 'high', file: 'a.sql', line: 9, check: 'db.policy_true_hint' }),
  f({ id: 'T-3', resource: 'public.users', severity: 'medium', file: 'b.sql', line: 2 }),
  f({ id: 'T-4', resource: 'public.logs', severity: 'low', file: 'c.sql', line: 3 }),
];

test('html: counts, headline and open-now all match the problem list', () => {
  const html = htmlOf(many());
  const d = dataOf(html);
  assert.equal(d.problems.length, 4, 'env file and orders table are one problem each');
  assert.equal(Object.values(d.counts).reduce((a: Raw, b: Raw) => a + b, 0), d.problems.length);
  for (const k of Object.keys(d.counts)) assert.equal(d.counts[k], d.problems.filter((p: Raw) => p.sev === k).length);
  assert.match(html, new RegExp(`id="headline">${d.problems.length} problems`));
  assert.equal(d.now, d.problems.filter((p: Raw) => p.now).length);
  assert.match(html, new RegExp(`Open right now \\(${d.now}\\)`));
  for (const [k, c] of [['critical', 'c'], ['high', 'h'], ['medium', 'm'], ['low', 'l']] as [string, string][]) assert.match(html, new RegExp(`chip ${c}"><b>${d.counts[k]}</b>`));
});

test('html: one row per problem, with every location and the stable id', () => {
  const d = dataOf(htmlOf(many()));
  const orders = d.problems.find((p: Raw) => p.locs.some((l: Raw) => l.at === 'a.sql:1'));
  assert.deepEqual(orders.locs.map((l: Raw) => l.at).sort(), ['a.sql:1', 'a.sql:9']);
  assert.equal(new Set(d.problems.map((p: Raw) => p.id)).size, d.problems.length);
  for (const p of d.problems) assert.match(p.id, /^S-\d+/, 'stable store id');
  assert.deepEqual(d.problems.filter((p: Raw) => p.rank).map((p: Raw) => p.rank), [1, 2]);
});

test('html: secrets have no fix command and list every key', () => {
  const html = htmlOf(many());
  const d = dataOf(html);
  const sec = d.problems.find((p: Raw) => p.secret);
  assert.equal(sec.cmd, '');
  assert.equal(sec.kind, 'rotate');
  assert.deepEqual([...sec.keys].sort(), ['A_KEY', 'B_KEY', 'C_KEY']);
  assert.ok(!html.includes(`/stanch:fix ${sec.id}`));
  assert.equal(sec.steps.filter((s: Raw) => s.startsWith("Rotate the key")).length, 1, 'no duplicated rotate step');
  const t = d.problems.find((p: Raw) => !p.secret);
  assert.equal(t.cmd, `/stanch:fix ${t.id}`);
});

test('html: a script in a title is escaped in the data and never executable', () => {
  const evil = '</script><script>alert(1)</script>';
  const html = htmlOf([f({ id: 'S-1', severity: 'critical', title: evil, check: 'ai.access.x' })]);
  assert.ok(!html.includes('</script><script>alert'));
  assert.ok(!dataBlock(html).includes('<'), 'every < escaped in the data block');
  assert.equal((html.match(/<script/gi) ?? []).length, 2);
  assert.ok(dataOf(html).problems[0].title.includes('alert(1)'), 'round trips as text');
  assert.ok(html.includes('&lt;/script&gt;'), 'noscript list is escaped');
});

test('html: the page script builds DOM with textContent only', () => {
  const js = fs.readFileSync(path.join(ROOT, 'src/report/html-client.ts'), 'utf8');
  assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(/.test(js.replace(/^\/\/.*$/gm, '')));
});

test('html: canary secrets are absent from the page and its data', () => {
  const C = STRIPE_LIVE_SECRET;
  const html = htmlOf([f({ severity: 'critical', title: `key ${C}`, evidence: `k = "${C}"`, fix: `rotate ${C}` })]);
  assert.ok(!html.includes(C));
});

test('html: noscript fallback lists every problem with severity and title; no network, fonts or links', () => {
  const html = htmlOf(many());
  const ns = /<noscript>([\s\S]*?)<\/noscript>/.exec(html)![1]!;
  for (const p of dataOf(html).problems) assert.ok(ns.includes(p.title.replace(/'/g, '&#39;')), p.title);
  assert.match(ns, /class="sev critical">!! critical</);
  assert.ok(!/https?:\/\/|<link|@import|url\(|fonts\./i.test(html));
  assert.match(html, /prefers-color-scheme:dark/);
});

test('html: overview holds the other sections; routing keys are the ids; copy uses the clipboard', () => {
  const html = htmlOf(many());
  const hs = dataOf(html).overview.map((s: Raw) => s.h);
  for (const h of ['What passed', 'Not checked', 'Technical details']) assert.ok(hs.includes(h), h);
  assert.match(html, /location\.hash = encodeURIComponent\(key\)/);
  assert.match(html, /navigator\.clipboard\.writeText/);
});
