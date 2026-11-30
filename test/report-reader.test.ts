import test from 'node:test';
import assert from 'node:assert/strict';
import { buildReport } from '../src/report/index.js';
import { f, scanEnv, aiEnv, allAi, tmpProject, repo, type Raw } from './helpers.js';
import { scan } from '../src/scan.js';

const run = (findings: Raw[], o: Raw = {}) => buildReport(tmpProject({ 'scan.json': scanEnv(findings, o.scan), ...allAi(o.ai), ...(o.files ?? {}) }));

test('the claim extractor never takes class or attribute strings', () => {
  const dir = repo({
    'package.json': '{"dependencies":{"next":"14.0.0"}}',
    'app/page.tsx': 'export default function P(){\n  const a = "mx-auto max-w-5xl px-4 sm:px-6 lg:px-8 secure";\n  return <div className="mx-auto max-w-5xl px-4 secure encrypted">\n<p>We never share your data with third parties.</p></div>;\n}\n',
  });
  const claims = scan(dir, { audit: false, history: false }).scan.claims ?? [];
  const map = scan(dir, { audit: false, history: false });
  const texts = (map.map?.claims ?? claims).map((c: Raw) => c.text);
  assert.ok(texts.some((t: string) => t.includes('never share your data')), JSON.stringify(texts));
  assert.ok(!texts.some((t: string) => t.includes('max-w-5xl')), JSON.stringify(texts));
});

test('judged claims show their own text once; only broken or cannot-tell are listed; Q answers carry the question', () => {
  const map = { stanch: '0.1', claims: [{ claim_id: 'C-001', text: 'We never share your data with third parties.', file: 'a.tsx', line: 1, category: 'privacy' }, { claim_id: 'C-002', text: 'Bank-level encryption everywhere.', file: 'a.tsx', line: 2, category: 'security' }] };
  const out = (id: string, outcome: string) => ({ claim_id: id, outcome, evidence: [{ file: 'a.tsx', line: 1 }], note: 'n' });
  const r = run([], {
    files: { 'map.json': map },
    ai: {
      claims: aiEnv('claims', [], { claims: [out('C-001', 'kept'), out('C-002', 'cannot_tell')] }),
      general: aiEnv('general', [], { claims: [out('C-002', 'cannot_tell')] }),
      'money-data': aiEnv('money-data', [], { claims: [out('Q1', 'kept'), out('Q2', 'broken')] }),
    },
  });
  const sec = r.markdown.split('## Claims and questions judged')[1]?.split('\n## ')[0] ?? '';
  assert.equal((sec.match(/Bank-level encryption/g) ?? []).length, 1, sec);
  assert.ok(!sec.includes('never share your data') && !/C-00\d|Q1\b/.test(sec), sec);
  assert.match(sec, /Is a payment marked paid only after a confirmed charge/);
  assert.match(sec, /1 kept|kept: 2|2 .*kept/i);
});

test('what passed names plain categories; internal notes and check ids stay in the technical section', () => {
  const r = run([f({ check: 'secrets.key_pattern', class: 'secrets', resource: 'k', sources: ['scan:secrets.key_pattern'] })], { scan: { checked: ['secrets.key_pattern', 'config.cors_credentials', 'secrets.webhook_secret'], notRun: [{ check: 'x', why: 'crashed' }] } });
  const md = r.markdown;
  const passed = md.split('## What passed')[1]!.split('\n## ')[0]!;
  assert.match(passed, /No problems found in:.*CORS/);
  assert.match(passed, /webhook/i);
  assert.ok(!/\b(secrets|config|db)\.[a-z_]+/.test(passed), passed);
  const checked = md.split('## What was checked')[1]!.split('\n## ')[0]!;
  assert.ok(!checked.includes('secrets.key_pattern'), checked);
  assert.match(md.split('## Technical details')[1] ?? '', /secrets\.key_pattern/);
  assert.match(md.split('## Not checked')[1] ?? '', /\S/);
  assert.ok(!md.includes('Nothing is listed as passed'));
});

test('html keeps check ids only inside a folded technical list', () => {
  const r = run([], { scan: { checked: ['secrets.key_pattern'] } });
  const before = r.html.split('<script type="application/json"')[0]!;
  assert.ok(!before.includes('secrets.key_pattern'));
  const data = JSON.parse(/id="data">([\s\S]*?)<\/script>/.exec(r.html)![1]!);
  const tech = data.overview.find((s: Raw) => s.h === 'Technical details');
  assert.ok(tech.fold && tech.code.includes('secrets.key_pattern'));
  assert.equal(data.overview.filter((s: Raw) => JSON.stringify(s).includes('secrets.key_pattern')).length, 1);
});

test('a test key is called a test key, stays low and has no rotate-now framing', () => {
  const r = run([f({ check: 'secrets.key_pattern', class: 'secrets', severity: 'low', resource: 'stripe_secret', file: 'tests/fixtures/k.js', title: 'Stripe secret key in source (test value)', sources: ['scan:secrets.key_pattern'] })]);
  assert.ok(!/live secret key/i.test(r.markdown), r.markdown);
  assert.match(r.markdown, /test key/i);
  assert.ok(!/Rotate this key|exposed right now\? Yes/.test(r.markdown), r.markdown);
});

test('the headline counts problems to fix and how many are confirmed open right now', () => {
  const r = run([
    f({ id: 'A', check: 'db.rls_missing', resource: 'public.a', severity: 'critical' }),
    f({ id: 'B', check: 'db.rls_missing', resource: 'public.b', severity: 'critical', line: 20 }),
    f({ id: 'C', check: 'flows.x', class: 'flows', resource: 'checkout', severity: 'high', file: 'z.ts', line: 3 }),
  ]);
  assert.match(r.markdown, /3 problems to fix before launch \(2 confirmed open right now\)/);
  assert.ok(!/serious issues? found in/.test(r.markdown));
});

test('each top problem has an urgency line: critical Do today, high Before launch, medium Soon', () => {
  const r = run([
    f({ id: 'A', check: 'db.rls_missing', resource: 'public.a', severity: 'critical' }),
    f({ id: 'B', check: 'flows.x', class: 'flows', resource: 'checkout', severity: 'high', file: 'z.ts', line: 3 }),
  ]);
  assert.match(r.markdown, /Urgency: Do today/);
  assert.match(r.markdown, /Urgency: Before launch/);
  const m = run([f({ severity: 'medium' })]);
  assert.match(m.markdown, /Urgency: Soon/);
});

test('page one ends with a glossary of only the jargon words used there', () => {
  const r = run([f({ check: 'db.rls_missing', resource: 'public.a', severity: 'critical' })]);
  const one = r.markdown.split('## All other problems')[0]!;
  assert.match(one, /Words used above[\s\S]*RLS \(row level security\)/);
  assert.ok(!one.includes('- Webhook:') && !one.includes('- CORS:'), one);
  assert.match(r.html, /Words used above/);
  const none = run([f({ check: 'flows.link_unresolved', class: 'flows', resource: 'l', severity: 'high', file: 'z.tsx', line: 2 })]);
  assert.ok(!(none.markdown.split('## All other problems')[0]!).includes('Words used above') || !/RLS|Service-role/.test(none.markdown.split('Words used above')[1]?.split('##')[0] ?? ''));
});

test('an AI finding\'s first_action is the first action shown, in plain words', () => {
  const g = f({ id: 'AI1', check: 'ai.access.x', class: 'auth', resource: 'r', severity: 'critical', sources: ['ai:access'], first_action: 'Turn on row level security for the orders table in Supabase', file: 'a.ts', line: 2 });
  const r = run([], { ai: { access: aiEnv('access', [g]) } });
  assert.match(r.markdown, /First action: Turn on row level security for the orders table in Supabase\./);
});
