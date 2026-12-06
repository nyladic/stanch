import test from 'node:test';
import { STRIPE_LIVE_SHORT, CANARY_PASSWORD, STRIPE_LIVE_SECRET, JWT_SHORT, PEM_RSA_SHORT } from './fake-secrets.js';
import { ROOT, type Raw, stanchFile } from './helpers.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { mergeFindings, renderReport, buildReport } from '../src/report/index.js';
import { groupFindings } from '../src/report/group.js';
import { PLAIN, plainFor } from '../src/report/plain.js';
import { f, scanEnv, aiEnv, allAi, tmpProject } from './helpers.js';

const root = ROOT;
const env = (id: string, check: string, o: Raw = {}) => f({ id, check, class: 'secrets', severity: 'critical', file: '.env.production', resource: id, sources: [`scan:${check}`], ...o });
const run = (findings: Raw[], o: Raw = {}) => buildReport(tmpProject({ 'scan.json': scanEnv(findings, o.scan), ...allAi(), ...(o.files ?? {}) }));
const sidOf = (r: Raw, id: string) => r.findings.find((g: Raw) => g.id === id).sid;
const read = (dir: string, n: string) => fs.readFileSync(stanchFile(dir, n), 'utf8');
const dirOf = (findings: Raw[], o: Raw = {}) => { const d = tmpProject({ 'scan.json': scanEnv(findings, o.scan), ...allAi(), ...(o.files ?? {}) }); buildReport(d); return d; };

test('one env file with three keys is one problem and lists every key', () => {
  const g: Raw = groupFindings([
    env('S-1', 'secrets.env_committed', { line: 5, evidence: 'keys: STRIPE_SECRET_KEY, OPENAI_API_KEY, SUPA_SERVICE_KEY' }),
    env('S-2', 'secrets.key_pattern', { line: 6, resource: 'STRIPE_SECRET_KEY', evidence: 'STRIPE_SECRET_KEY=sk_l[masked]' }),
    env('S-3', 'secrets.key_pattern', { line: 9, resource: 'OPENAI_API_KEY', evidence: 'OPENAI_API_KEY=sk-p[masked]' }),
  ]);
  assert.equal(g.length, 1);
  assert.deepEqual(g[0].keys.sort(), ['OPENAI_API_KEY', 'STRIPE_SECRET_KEY', 'SUPA_SERVICE_KEY']);
  assert.equal(g[0].items.length, 3);
});

test('two different tables stay apart, one table seen twice joins', () => {
  const a = f({ id: 'A', resource: 'public.orders', file: 'a.sql' });
  const b = f({ id: 'B', resource: 'public.customers', file: 'a.sql', same_as: 'A' });
  const c = f({ id: 'C', resource: 'orders', file: 'b.sql', check: 'ai.access.orders-open', sources: ['ai:access'] });
  const g = groupFindings([a, b, c]);
  assert.equal(g.length, 2, 'same_as must not join two tables');
  assert.ok(g.some((p: Raw) => p.items.length === 2 && p.items.every((x: Raw) => x.id !== 'B')));
});

test('two different routes stay apart, one route across passes joins', () => {
  const r = (id: string, file: string, resource: string, o: Raw = {}) => f({ id, class: 'auth', check: 'ai.access.x', file, resource, ...o });
  const g: Raw = groupFindings([
    r('1', 'app/api/export/csv/route.ts', 'handler'),
    r('2', 'app/api/export/pdf/route.ts', 'handler'),
    r('3', 'lib/x.ts', '/api/export/csv'),
  ]);
  assert.equal(g.length, 2);
  assert.equal(g.find((p: Raw) => p.items.length === 2).items.map((x: Raw) => x.id).sort().join(), '1,3');
});

test('page one lists at most 5 problems and counts the rest', () => {
  const many = Array.from({ length: 9 }, (_, i) => f({ id: `S-${i + 1}`, resource: `public.t${i}`, severity: 'critical', file: 'm.sql', line: i + 1 }));
  const md = run(many).markdown;
  const pageOne = md.slice(0, md.indexOf('## All other problems'));
  assert.equal((pageOne.match(/^### \d+\. /gm) ?? []).length, 5);
  assert.match(pageOne, /4 other problems below\./);
  assert.ok(pageOne.split('\n').length < 100);
});

test('page one ranks by severity then reach', () => {
  const r = run([
    f({ id: 'LOW', resource: 'public.low', severity: 'high' }),
    f({ id: 'BIG', resource: 'public.big', severity: 'high', line: 20 }),
    f({ id: 'BIG2', resource: 'big', severity: 'high', line: 21 }),
    f({ id: 'CRIT', resource: 'public.crit', severity: 'critical', line: 30 }),
  ]);
  const md = r.markdown;
  const i = (s: Raw) => md.indexOf(`/stanch:fix ${sidOf(r, s)}`);
  assert.ok(i('CRIT') < i('BIG') && i('BIG') < i('LOW'), md);
});

test('inconclusive comes first, with the coverage gaps', () => {
  const { markdown } = run([f({ severity: 'medium' })], { files: { 'ai-access.json': aiEnv('access', [], { status: 'failed', errors: ['ran out of context'] }) } });
  assert.ok(markdown.startsWith('# Stanch: INCONCLUSIVE'));
  const i = (s: Raw) => markdown.indexOf(s);
  assert.ok(i('This check is not complete') > 0 && i('This check is not complete') < i('The most urgent problems in detail'));
  assert.match(markdown.slice(0, i('## What was checked')), /The AI review of who can get in did not finish/);
});

test('secrets get rotate steps and never a fix command', () => {
  const r = run([
    env('S-1', 'secrets.env_committed', { evidence: 'keys: A_KEY, B_KEY' }),
    f({ id: 'S-2', resource: 'public.t', severity: 'high' }),
  ]);
  const { markdown, html } = r;
  const s1 = sidOf(r, 'S-1'); const s2 = sidOf(r, 'S-2');
  assert.ok(!markdown.includes(`/stanch:fix ${s1}`));
  assert.ok(!html.includes(`/stanch:fix ${s1}`));
  assert.ok(markdown.includes(`/stanch:fix ${s2}`));
  assert.match(markdown, /Rotate each key listed below/);
  assert.match(markdown, /`A_KEY`, `B_KEY`/);
});

test('every problem on page one has why, who acts, first action and a fix or rotate line', () => {
  const r = run([f({ id: 'S-1', severity: 'critical' })]);
  const md = r.markdown;
  for (const label of ['Why it matters:', 'Who acts:', 'First action:', `Fix: \`/stanch:fix ${sidOf(r, 'S-1')}\``, 'Still unknown:', 'Details:']) assert.ok(md.includes(label), label);
});

test('the html escapes a script tag in a finding title and has no script or network', () => {
  const evil = '<script>alert(1)</script>"><img src=x onerror=alert(2)>';
  const d = dirOf([f({ id: 'S-1', severity: 'critical', title: evil, check: 'ai.access.x' }), f({ id: 'S-2', resource: 'z', severity: 'low', title: evil, fix: evil })]);
  const html = read(d, 'report.html');
  assert.ok(!/<img/i.test(html) && !html.includes('<script>alert'), 'raw tag present');
  assert.ok(!/<script/i.test(html), 'the page needs no script');
  assert.ok(html.includes('&lt;script&gt;'));
  assert.ok(!/https?:\/\//.test(html) && !/<link|@import|url\(/i.test(html), 'network reference');
  assert.match(html, /prefers-color-scheme: ?dark/);
  assert.match(html, /@media print/);
  assert.match(html, /<style>/);
});

test('the html shows severity as text, not colour alone', () => {
  const html = read(dirOf([f({ severity: 'critical' })]), 'report.html');
  assert.match(html, /<p class="meta">Critical · /);
});

test('canary secrets are absent from report.md and report.html', () => {
  const C = [STRIPE_LIVE_SHORT, CANARY_PASSWORD, STRIPE_LIVE_SECRET, JWT_SHORT, 'canaryLINE1'];
  const pem = PEM_RSA_SHORT;
  const d = dirOf([
    f({ severity: 'critical', evidence: `STRIPE = "${C[0]}"`, title: `key ${C[2]} found`, fix: `rotate ${C[3]}`, why: `leaked ${C[2]}` }),
    f({ id: 'S-2', resource: 'p', evidence: `password = "${C[1]}"` }),
    f({ id: 'S-3', resource: 'k', evidence: pem }),
    env('S-4', 'secrets.env_committed', { evidence: `keys: ${C[2]}` }),
  ], { scan: { errors: [`failed at ${C[2]}`] } });
  for (const n of ['report.md', 'report.html']) {
    const txt = read(d, n);
    for (const c of C) assert.ok(!txt.includes(c), `${n} leaks ${c}`);
    assert.ok(!txt.includes('MIIEowIBAAKCAQEA'), `${n} leaks pem`);
  }
});

test('report.html is written with mode 0600', { skip: process.platform === 'win32' && 'Windows has no Unix file modes' }, () => {
  const d = dirOf([f()]);
  assert.equal(fs.statSync(path.join(d, '.stanch', 'report.html')).mode & 0o777, 0o600);
});

test('a plain why exists for every check family in the scan', () => {
  const ids = new Set<string>();
  const walk = (d: Raw) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else if (p.endsWith('.ts')) for (const m of fs.readFileSync(p, 'utf8').matchAll(/['"`]((?:secrets|db|auth|ci|config|flows|claims)\.[a-z_]+)['"`]/g)) ids.add(m[1]!); } };
  walk(path.join(root, 'src'));
  assert.ok(ids.size >= 35, `found ${ids.size} checks`);
  for (const id of ids) {
    const e = PLAIN[id];
    assert.ok(e, `no plain entry for ${id}`);
    assert.ok(e.why.length > 20 && e.first && e.who, id);
    assert.ok(plainFor({ check: id, class: 'config', resource: 'r', file: 'f', title: 't', sources: [], fix: 'Do this.' } as Raw).known);
  }
});

test('an AI why and who_acts win over the family default, bad values fall back', () => {
  const g: Raw = { check: 'ai.access.x', class: 'database', file: 'a', title: 't', sources: [], fix: 'Do this. Then that.', why: "Anyone on the internet can read every customer's messages.", who_acts: 'supabase' };
  const p = plainFor(g);
  assert.match(p.why, /every customer's messages/);
  assert.match(p.whoLabel, /Supabase/);
  assert.equal(plainFor({ ...g, who_acts: 'wizard', why: 'x' }).who, 'supabase'); // database class default
  const md = renderReport({ findings: mergeFindings([f({ check: 'ai.access.x', sources: ['ai:access'], why: g.why, severity: 'critical' })]) });
  assert.match(md, /Anyone on the internet can read every customer's messages\./);
});

test('agent prompts ask for why and who_acts', () => {
  for (const n of ['access', 'money-data', 'flows', 'claims', 'logic', 'general']) {
    const s = fs.readFileSync(path.join(root, 'agents', `${n}.md`), 'utf8');
    assert.match(s, /"why":"/, n);
    assert.match(s, /"who_acts":"/, n);
  }
});

// ---- research follow-up: harm now, certainty, what passed, never "safe", effort, secret framing
test('exposed-now problems outrank a higher-severity problem that is not exposed now', () => {
  const r = run([
    f({ id: 'FLOW', check: 'ai.flows.x', class: 'flows', resource: 'checkout', severity: 'critical', sources: ['ai:flows'], file: 'a.ts', line: 3 }),
    f({ id: 'OPEN', check: 'db.rls_missing', resource: 'public.msgs', severity: 'high', line: 40 }),
  ]);
  const md = r.markdown;
  assert.ok(md.indexOf(`/stanch:fix ${sidOf(r, 'OPEN')}`) < md.indexOf(`/stanch:fix ${sidOf(r, 'FLOW')}`));
  assert.match(md, /Is your customers' data exposed right now\? Yes/);
});

test('each problem shows a visible certainty state', () => {
  const md = run([f({ id: 'A', confidence: 'certain' }), f({ id: 'B', resource: 'public.b', confidence: 'likely', check: 'ai.access.b', sources: ['ai:access'], severity: 'high' })]).markdown;
  assert.match(md, /Certainty: Confirmed in your code/);
  assert.match(md, /Certainty: Likely, not confirmed/);
});

test('what passed lists clean families and never calls the app safe', () => {
  const { markdown, html } = run([f({ id: 'A', check: 'db.rls_missing' })], { scan: { checked: ['secrets.key_pattern', 'db.rls_missing'] } });
  assert.match(markdown, /## What passed[\s\S]*Keys and passwords in code/);
  assert.ok(!/Database access rules,|, Database access rules/.test(markdown.split('## What passed')[1]!.split('## Not checked')[0]!), 'dirty family listed as passed');
  assert.match(markdown, /A clean result is not a promise that the app is safe/);
  assert.match(html, /What passed/);
  assert.ok(!/\b(is|are) safe\b/i.test(markdown.replace(/not a promise that the app is safe/, '').replace(/cannot say your app is safe/, '')));
});

test('nothing passes when the scan did not finish', () => {
  const { markdown } = run([], { scan: { status: 'failed', errors: ['boom'] } });
  assert.match(markdown, /Nothing was cleared with certainty/);
});

test('top problems carry a rough effort, secrets carry the leak framing', () => {
  const md = run([env('S-1', 'secrets.key_pattern'), f({ id: 'S-2', resource: 'public.t', severity: 'high' })]).markdown;
  assert.match(md, /Rough effort: about 30 minutes per key/);
  assert.match(md, /Rough effort: about 15 to 30 minutes/);
  assert.match(md, /check the provider's logs for use you do not recognise/);
  assert.match(md, /tell the people affected/);
});

test('F1 grouping: different checks on one resource stay separate entries in md and html', () => {
  const a = f({ id: 'A', check: 'db.rls_missing', resource: 'public.orders', title: 'RLS is off on orders', fix: 'enable rls', file: 'a.sql', line: 1 });
  const b = f({ id: 'B', check: 'db.policy_true_hint', resource: 'public.orders', title: 'Policy allows everyone on orders', fix: 'tighten the policy', file: 'a.sql', line: 9 });
  const c = f({ id: 'C', check: 'db.rls_missing', resource: 'public.orders', title: 'RLS is off on orders', fix: 'enable rls', file: 'a.sql', line: 30 });
  assert.equal(groupFindings([a, b]).length, 2);
  const grouped = groupFindings([a, b, c]);
  assert.equal(grouped.length, 2, 'the same check twice is one problem, a different check is another');
  assert.equal(grouped.find((p: Raw) => p.items.length === 2)?.items.every((x: Raw) => x.check === 'db.rls_missing'), true);
  const dir = tmpProject({ 'scan.json': scanEnv([a, b]), ...allAi() });
  buildReport(dir);
  const md = fs.readFileSync(path.join(dir, '.stanch', 'report.md'), 'utf8');
  const html = fs.readFileSync(path.join(dir, '.stanch', 'report.html'), 'utf8');
  assert.equal((md.match(/^### \d+\. /gm) ?? []).length, 2);
  assert.equal((md.match(/^- Why it matters: /gm) ?? []).length, 2, 'each problem keeps its own why');
  assert.match(md, /Finding: RLS is off on orders/);
  assert.match(md, /Finding: Policy allows everyone on orders/);
  assert.match(md, /Fix: tighten the policy/);
  assert.equal((html.match(/class="item"/g) ?? []).length, 2);
  assert.match(html, /tighten the policy/);
  for (const text of [md, html]) assert.doesNotMatch(text, /Found in 2 places/);
});

test('G2 passed: an AI finding of the same class removes the passed line of that check', () => {
  const cors = f({ id: 'AI1', check: 'ai.access.cors_open', class: 'config', resource: 'cors', file: 'api/server.ts', line: 4, severity: 'high', sources: ['ai:access'], title: 'Any origin is allowed with credentials' });
  const { markdown } = run([cors], { scan: { checked: ['config.cors_credentials', 'secrets.key_pattern'] } });
  const passed = markdown.split('## What passed')[1]!.split('## Not checked')[0]!;
  assert.ok(!passed.includes('CORS'), 'CORS listed as passed next to an AI CORS finding');
  assert.match(passed, /Keys and passwords in code/);
});
