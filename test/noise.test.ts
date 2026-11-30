import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { scan } from '../src/scan.js';
import { mergeFindings, buildReport } from '../src/report/index.js';
import { f, scanEnv, aiEnv, allAi, tmpProject, repo, type Raw } from './helpers.js';

const ai = (o: Raw) => f({ id: 'A-1', sources: ['ai:access'], ...o });
const PKG = (o: Raw) => JSON.stringify({ name: 'x', ...o });

// ---- advisories
const adv = (name: Raw, sev = 'high') => ({ [name]: { name, severity: sev, isDirect: false, range: '<9', via: [{ source: 1, name, title: 'Bad', url: 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc', severity: sev }] } });
function advisory(files: Raw, vulns: Raw) {
  const dir = repo(files); const snap = path.join(dir, '..', `snap-${path.basename(dir)}.json`);
  fs.writeFileSync(snap, JSON.stringify({ vulnerabilities: vulns }));
  return scan(dir, { history: false, auditSnapshot: snap }).scan.findings.filter((x) => x.check === 'config.dependency_advisory');
}
test('advisory: a build tool that is dev-only per the lockfile is at most medium', () => {
  const lock = JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/glob': { version: '7.0.0', dev: true }, 'node_modules/postcss': { version: '8.0.0' } } });
  const g = advisory({ 'package.json': PKG({ dependencies: { postcss: '8.0.0' }, devDependencies: { glob: '7.0.0' } }), 'package-lock.json': lock }, { ...adv('glob'), ...adv('postcss') });
  assert.equal(g.find((x) => x.resource === 'glob')!.severity, 'medium');
  assert.equal(g.find((x) => x.resource === 'postcss')!.severity, 'high', 'a runtime advisory keeps its severity');
});
test('advisory: without lock data a build tool that is not a runtime dependency is capped, a runtime dependency is not', () => {
  const g = advisory({ 'package.json': PKG({ dependencies: { next: '14.0.0', glob: '7.0.0' }, devDependencies: { vite: '5.0.0' } }) }, { ...adv('esbuild', 'critical'), ...adv('rollup'), ...adv('glob') });
  assert.equal(g.find((x) => x.resource === 'esbuild')!.severity, 'medium');
  assert.equal(g.find((x) => x.resource === 'rollup')!.severity, 'medium');
  assert.equal(g.find((x) => x.resource === 'glob')!.severity, 'high');
});

// ---- service-role routes that are public by design
test('auth: contact, subscribe and lead routes are not high', () => {
  const svc = (body: Raw) => `import { createClient } from '@supabase/supabase-js';\nconst db = createClient(u, process.env.SUPABASE_SERVICE_ROLE_KEY);\nexport async function POST(req: Request) {\n  const b = await req.json();\n  ${body}\n}\n`;
  const r = scan(repo({ 'package.json': PKG({ dependencies: { next: '14.0.0', '@supabase/supabase-js': '2' } }),
    'app/api/contact/route.ts': svc("await db.from('messages').insert({ body: b.body });"),
    'app/api/newsletter/subscribe/route.ts': svc("await db.from('subs').insert({ email: b.email });"),
    'app/api/lead/route.ts': svc("await db.from('leads').insert({ email: b.email });"),
    'app/api/orders/route.ts': svc("return Response.json(await db.from('orders').select('*').eq('id', b.id));") }), { audit: false, history: false });
  const by = Object.fromEntries(r.scan.findings.filter((x) => x.check === 'auth.service_role_no_identity').map((x) => [x.resource, x.severity]));
  for (const p of ['/api/contact', '/api/newsletter/subscribe', '/api/lead']) assert.ok(['low', 'medium'].includes(by[p]!), `${p} ${by[p]}`);
  assert.equal(by['/api/orders'], 'critical');
});
test('report: an AI access finding rated high on missing auth needs why_not_public, else it is capped at medium', () => {
  const run = (extra: Raw) => buildReport(tmpProject({ 'scan.json': scanEnv([]), ...allAi({ access: aiEnv('access', [ai({ class: 'auth', check: 'ai.access.service_role_no_identity', resource: '/api/x', severity: 'high', file: 'a.ts', line: 3, ...extra })]) }) }));
  const bare = run({});
  assert.equal(bare.findings[0]!.severity, 'medium'); assert.equal(bare.verdict, 'go');
  const cited = run({ why_not_public: 'it returns other users invoices' });
  assert.equal(cited.findings[0]!.severity, 'high'); assert.equal(cited.verdict, 'not yet');
});

// ---- secret labels
test('secrets: whsec_ is a webhook signing secret, and the provider is named only when the code proves it', () => {
  const key = 'whsec_' + 'abcdefghijklmnopqrstuvwx';
  const t = (src: Raw) => scan(repo({ 'package.json': PKG({ dependencies: { next: '14.0.0' } }), 'lib/w.ts': src }), { audit: false, history: false }).scan.findings.find((x) => x.check === 'secrets.webhook_secret');
  const bare = t(`export const s = '${key}';\n`);
  assert.match(bare!.title, /webhook signing secret/i); assert.doesNotMatch(bare!.title, /stripe/i);
  const proven = t(`import Stripe from 'stripe';\nconst e = stripe.webhooks.constructEvent(b, sig, '${key}');\n`);
  assert.match(proven!.title, /webhook signing secret/i); assert.match(proven!.title, /stripe/i);
});

// ---- dedupe
test('dedupe: same file, overlapping lines and same family merge, different tables do not', () => {
  assert.equal(mergeFindings([f({ end_line: 12 }), f({ id: 'S-2', check: 'db.update_no_check', line: 11 })]).length, 1);
  assert.equal(mergeFindings([f({ end_line: 12 }), f({ id: 'S-2', check: 'db.update_no_check', line: 11, resource: 'public.messages' })]).length, 2);
  assert.equal(mergeFindings([f(), f({ id: 'S-2', check: 'auth.client_admin_gate', class: 'database', resource: 'public.orders' })]).length, 2, 'different families stay apart');
});
test('dedupe: an AI and a scan finding within 3 lines in one class are the same without same_as', () => {
  assert.equal(mergeFindings([f(), ai({ check: 'ai.access.rls', resource: 'orders table', line: 13 })]).length, 1);
  assert.equal(mergeFindings([f(), ai({ check: 'ai.access.rls', resource: 'orders table', line: 14 })]).length, 2);
  assert.equal(mergeFindings([f(), ai({ check: 'ai.access.rls', resource: 'orders table', line: 12, class: 'config' })]).length, 2);
  assert.equal(mergeFindings([f(), ai({ check: 'ai.access.rls', resource: 'public.messages', line: 11 })]).length, 2, 'two different tables stay separate');
});
