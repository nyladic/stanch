import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { buildReport } from '../src/report/index.js';
import { open } from '../src/store/index.js';
import { f, scanEnv, allAi, tmpProject, type Raw } from './helpers.js';

const run = (findings: Raw, after?: (s: Raw) => void) => {
  const d = tmpProject({ 'scan.json': scanEnv(findings), ...allAi() });
  buildReport(d);
  if (after) { const s = open(d); try { after(s); } finally { s.close(); } buildReport(d); }
  const rd = (n: Raw) => fs.readFileSync(path.join(d, '.stanch', n), 'utf8');
  return { md: rd('report.md'), html: rd('report.html') };
};
const key = (html: Raw) => JSON.parse(/<script type="application\/json" id="data">([\s\S]*?)<\/script>/.exec(html)![1]!);
const secret = f({ id: 'K-1', check: 'secrets.key_pattern', class: 'secrets', severity: 'critical', file: 'a.js', line: 1, resource: 'A_KEY' });
const table = f({ id: 'T-1', severity: 'high' });

test('help: section exists in both files with the contact line', () => {
  const { md, html } = run([secret, table]);
  assert.match(md, /## Need a hand\?/);
  assert.match(md, /hello@nyladic\.com/);
  assert.match(md, /replies within two days/);
  assert.match(html, /hello@nyladic\.com/);
  assert.equal(key(html).help.head, 'Need a hand?');
  assert.match(html, /<noscript>[\s\S]*Need a hand\?[\s\S]*<\/noscript>/);
});

test('help: needs-you items are listed by id and title', () => {
  const { md, html } = run([secret, table]);
  const sec = md.split('## Need a hand?')[1];
  assert.match(sec!, /Needs you, outside the code/);
  assert.match(sec!, /S-\d+ .*key/i);
  assert.ok(key(html).help.you.items.length >= 1);
});

test('help: failed and unverified items are listed', () => {
  const { md, html } = run([table, f({ id: 'T-2', resource: 'public.users', severity: 'high' })], (s: Raw) => {
    const [a, b] = s.list();
    s.setStatus(a.id, 'in_progress'); s.setStatus(a.id, 'failed', 'two tries');
    s.setStatus(b.id, 'in_progress'); s.setStatus(b.id, 'unverified', 'no re-check');
  });
  const sec = md.split('## Need a hand?')[1];
  assert.match(sec!, /Needs a human/);
  const items = key(html).help.human.items;
  assert.equal(items.length, 2);
  for (const it of items) assert.ok(sec!.includes(it), `md lists ${it}`);
});

test('help: a go report with nothing open shows only the one friendly line', () => {
  const { md, html } = run([]);
  assert.doesNotMatch(md, /Need a hand\?/);
  assert.doesNotMatch(md, /fixed price/);
  assert.match(md, /write to hello@nyladic\.com/);
  assert.equal(key(html).help, null);
  assert.doesNotMatch(html, /fixed price/);
  assert.match(html, /id="closing"/);
});
