// Fixes from the 2026-11-30 real-app trial. General classes only, never per-app names.
import { AI_PASSES } from '../src/config.js';
import test from 'node:test';
import { ROOT, BUILT } from './helpers.js';
import { pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { scan } from '../src/scan.js';
import { buildReport, PASSES } from '../src/report/index.js';
import { buildContext } from '../src/context.js';
import { buildScopePlan, missingShards } from '../src/plan.js';
import { claimCategory } from '../src/checks/claims.js';

import { FP, f, scanEnv, aiEnv, allAi, tmpProject, repo, tempDir, type Raw } from './helpers.js';
import type { ScanResult } from '../src/types.js';
import { UNVERIFIABLE } from '../src/report/ai-rules.js';
import { AI_AREA } from '../src/report/render.js';

const root = pathToFileURL(ROOT + path.sep);
const rd = (p: string) => fs.readFileSync(new URL(p, root), 'utf8');
const sc = (files: Raw) => scan(repo(files), { audit: false, history: false });
const of = (r: ScanResult, prefix: string) => r.scan.findings.filter((x) => x.check.startsWith(prefix));
const BIN = path.join(BUILT, 'bin/stanch.js');

// ---- 1. shard completion
test('SKILL.md runs shards in the foreground, in batches of at most 6, and waits for every one', () => {
  const t = rd('skills/check/SKILL.md');
  assert.match(t, /foreground/i);
  assert.match(t, /never[^.\n]*run_in_background/i);
  assert.match(t, /batches? of at most 6/i);
  assert.match(t, /wait for every/i);
  assert.match(t, /stanch\.js shards/);
  assert.match(t, /code\.claude\.com\/docs\/en\/sub-agents/);
  assert.ok(!t.includes('ONE message so they run in parallel'), 'the old launch-everything-at-once step is gone');
  assert.match(t, /stanch:logic/);
});

function planProject(plan: Raw, present: string[]) {
  const files: Raw = { 'map.json': { claims: [], scopePlan: plan } };
  for (const n of present) files[n] = '{}';
  return tmpProject(files);
}
const onePlan = (access: Raw) => ({ shardMax: 25, passes: Object.fromEntries(AI_PASSES.map((p) => [p, p === 'access' ? { files: [], shards: access } : { files: [], shards: [{ n: 1, files: [] }] }])) });
test('missingShards lists every planned shard file that does not exist', () => {
  const dir = planProject(onePlan([{ n: 1, files: ['a'] }, { n: 2, files: ['b'] }, { n: 3, files: ['c'] }]),
    ['ai-access-1.json', ...AI_PASSES.filter((p) => p !== 'access').map((p) => `ai-${p}.json`)]);
  assert.deepEqual(missingShards(dir).map((m) => m.file), ['ai-access-2.json', 'ai-access-3.json']);
  assert.deepEqual(missingShards(dir).map((m) => [m.pass, m.n]), [['access', 2], ['access', 3]]);
});
test('missingShards is empty when all exist, and accepts ai-<pass>-1.json for a one-shard pass', () => {
  const dir = planProject(onePlan([{ n: 1, files: ['a'] }]), [...AI_PASSES.map((p) => `ai-${p}${p === 'access' ? '-1' : ''}.json`)]);
  assert.deepEqual(missingShards(dir), []);
});
test('stanch shards exits 1 and names the missing files, 0 when complete', () => {
  const miss = planProject(onePlan([{ n: 1, files: ['a'] }, { n: 2, files: ['b'] }]), []);
  const dir = path.dirname(path.join(miss, '.stanch'));
  let out = ''; let code = 0;
  try { execFileSync('node', [BIN, 'shards', dir], { encoding: 'utf8' }); } catch (e) { const x = e as { status: number; stdout: string }; code = x.status; out = x.stdout; }
  assert.equal(code, 1);
  assert.match(out, /ai-access-2\.json/);
  assert.match(out, /ai-logic\.json/);
  const ok = planProject(onePlan([{ n: 1, files: ['a'] }]), AI_PASSES.map((p) => `ai-${p}.json`));
  assert.equal(execFileSync('node', [BIN, 'shards', ok], { encoding: 'utf8' }), 'Stanch · shards\n\nAll shard files are present.\n');
});

// ---- 2. logic pass
test('logic is a required pass, with coverage, an area word and an agent prompt', () => {
  assert.ok(PASSES.includes('logic') && AI_PASSES.includes('logic'));
  assert.ok(AI_AREA['logic']);
  const t = rd('agents/logic.md');
  for (const w of [/float/i, /refund|reversal/i, /oversell|hold/i, /per customer|per plan|free tier/i, /date range|filter/i, /CSV/, /unbounded/i, /cron|outbox/i, /refresh[- ]token/i, /redirect/i, /client[^.]*server|contract/i, /"scenario"/, /file and line|file:line/i, /ai\.logic\./]) assert.match(t, w);
});
test('a missing ai-logic.json makes the report inconclusive and names the pass', () => {
  const files = { 'scan.json': scanEnv([]), ...allAi() }; delete files['ai-logic.json'];
  const r = buildReport(tmpProject(files));
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, /AI pass logic did not finish/);
  assert.match(r.markdown, /business logic/i);
});
test('the scope plan gives logic the domain-logic files and not UI, tests or generated code', () => {
  const dir = repo({
    'package.json': '{"dependencies":{"next":"14.0.0","@supabase/supabase-js":"2"}}',
    'src/lib/pricing.ts': 'export const total = (a: number) => a * 1.2;',
    'src/services/orders.ts': 'export async function place() {}',
    'src/app/actions/refund.ts': '"use server"\nexport async function refund() {}',
    'src/app/api/orders/route.ts': 'export async function POST() {}',
    'src/jobs/reminders.ts': 'export async function run() {}',
    'src/workers/outbox.ts': 'export async function run() {}',
    'src/hooks/useOrders.ts': 'import { supabase } from "@/lib/c"; export const useOrders = () => supabase.from("orders").select("*");',
    'src/hooks/useToggle.ts': 'export const useToggle = () => 1;',
    'src/components/Button.tsx': 'export const Button = () => null;',
    'src/lib/pricing.test.ts': 'test()',
    'src/lib/types.generated.ts': 'export type X = 1;',
  });
  const ctx = buildContext(dir, {});
  const files = buildScopePlan(ctx, []).passes.logic.files;
  for (const p of ['src/lib/pricing.ts', 'src/services/orders.ts', 'src/app/actions/refund.ts', 'src/app/api/orders/route.ts', 'src/jobs/reminders.ts', 'src/workers/outbox.ts', 'src/hooks/useOrders.ts']) assert.ok(files.includes(p), p);
  for (const p of ['src/hooks/useToggle.ts', 'src/components/Button.tsx', 'src/lib/pricing.test.ts', 'src/lib/types.generated.ts']) assert.ok(!files.includes(p), p);
});
test('a logic finding without a concrete failing scenario is capped at medium and says so', () => {
  const g = (o: Raw) => f({ id: 'L-1', check: 'ai.logic.refund_no_rollback', resource: 'refund', class: 'logic', severity: 'high', confidence: 'likely', file: 'src/lib/refund.ts', line: 12, sources: ['ai:logic'], ...o });
  const run = (o: Raw) => buildReport(tmpProject({ 'scan.json': scanEnv([]), ...allAi({ logic: aiEnv('logic', [g(o)]) }) }));
  const bare = run({});
  assert.equal(bare.findings[0]!.severity, 'medium');
  assert.match(bare.findings[0]!.evidence, /no failing scenario/);
  const full = run({ scenario: 'A customer refunds order 7 twice: the second call refunds again because paid is never reset, so the shop pays out twice.' });
  assert.equal(full.findings[0]!.severity, 'high');
  assert.match(full.findings[0]!.evidence, /refunds order 7 twice/);
  assert.match(full.markdown, /business logic/i);
});

// ---- 3. deploy and PWA checks
const LONG = 'public, max-age=31536000, immutable';
test('deploy: long cache on HTML routes is found in netlify.toml, vercel.json, _headers and nginx', () => {
  const r = sc({
    'netlify.toml': `[[headers]]\n  for = "/*"\n  [headers.values]\n    Cache-Control = "${LONG}"\n`,
    'vercel.json': JSON.stringify({ headers: [{ source: '/(.*)', headers: [{ key: 'Cache-Control', value: LONG }] }] }),
    'public/_headers': `/*\n  Cache-Control: ${LONG}\n`,
    'nginx/site.conf': `server {\n  root /usr/share/nginx/html;\n  location / {\n    add_header Cache-Control "${LONG}";\n  }\n}\n`,
  });
  const hits = of(r, 'deploy.html_long_cache').map((x) => x.file).sort();
  assert.deepEqual(hits, ['netlify.toml', 'nginx/site.conf', 'public/_headers', 'vercel.json']);
});
test('deploy: long cache on hashed assets only, or no-cache on HTML, is not flagged', () => {
  const r = sc({
    'netlify.toml': `[[headers]]\n  for = "/assets/*"\n  [headers.values]\n    Cache-Control = "${LONG}"\n[[headers]]\n  for = "/index.html"\n  [headers.values]\n    Cache-Control = "no-cache"\n`,
    'vercel.json': JSON.stringify({ headers: [{ source: '/assets/(.*)', headers: [{ key: 'Cache-Control', value: LONG }] }] }),
    'public/_headers': `/assets/*\n  Cache-Control: ${LONG}\n/*\n  X-Frame-Options: DENY\n`,
    'nginx/site.conf': `server {\n  root /usr/share/nginx/html;\n  location ~* \\.(js|css|png|woff2)$ {\n    expires 1y;\n  }\n  location / {\n    add_header Cache-Control "no-cache";\n  }\n}\n`,
  });
  assert.deepEqual(of(r, 'deploy.html_long_cache'), []);
});
test('deploy: a service worker that caches API or user data responses is found', () => {
  const r = sc({
    'public/sw.js': `self.addEventListener('fetch', (e) => {\n  e.respondWith(caches.open('v1').then((c) => fetch(e.request).then((res) => { c.put(e.request, res.clone()); return res; })));\n});\n`,
    'public/service-worker.js': `workbox.routing.registerRoute(({url}) => url.pathname.startsWith('/api/'), new workbox.strategies.StaleWhileRevalidate());\nself.addEventListener('fetch', () => {});\n`,
  });
  assert.deepEqual(of(r, 'deploy.sw_caches_private').map((x) => x.file).sort(), ['public/service-worker.js', 'public/sw.js']);
});
test('deploy: a service worker that caches static assets only is not flagged', () => {
  const r = sc({
    'public/sw.js': `self.addEventListener('fetch', (e) => {\n  const url = new URL(e.request.url);\n  if (url.pathname.startsWith('/api/') || e.request.method !== 'GET') return;\n  if (e.request.destination === 'style' || e.request.destination === 'script') e.respondWith(caches.match(e.request).then((m) => m || fetch(e.request)));\n});\n`,
    'public/precache-sw.js': `self.addEventListener('install', (e) => e.waitUntil(caches.open('s').then((c) => c.addAll(['/index.html', '/app.css']))));\nself.addEventListener('fetch', (e) => e.respondWith(caches.match(e.request).then((m) => m || fetch(e.request))));\n`,
  });
  assert.deepEqual(of(r, 'deploy.sw_caches_private'), []);
});
test('deploy: a migration that uses a table before it is created, or code using a table no migration creates, is found', () => {
  const r = sc({
    'package.json': '{"dependencies":{"@supabase/supabase-js":"2"}}',
    'supabase/migrations/001_a.sql': 'create policy "p" on public.orders for select using (true);\nalter table public.orders enable row level security;\n',
    'supabase/migrations/002_b.sql': 'create table public.orders (id int primary key);\n',
    'src/data.ts': "export const a = () => supabase.from('orders').select();\nexport const b = () => supabase.from('invoices').select();\nexport const c = () => supabase.storage.from('avatars').upload('a', 1);\n",
  });
  const hits = of(r, 'deploy.migration_replay');
  const early = hits.find((x) => x.resource === 'public.orders');
  assert.ok(early && early.file === 'supabase/migrations/001_a.sql' && early.line === 1, 'used before created');
  assert.match(early.title, /created later/);
  const missing = hits.find((x) => x.resource === 'public.invoices');
  assert.ok(missing && missing.confidence === 'likely', 'never created');
  assert.match(missing.title, /cannot tell/i);
  assert.ok(!hits.some((x) => x.resource.includes('avatars')), 'a storage bucket is not a table');
});
test('deploy: migrations that create tables in order, and no migrations at all, are not flagged', () => {
  const ok = sc({
    'package.json': '{"dependencies":{"@supabase/supabase-js":"2"}}',
    'supabase/migrations/001_a.sql': 'create table public.orders (id int primary key);\nalter table public.orders enable row level security;\ncreate policy "p" on public.orders for select using (auth.uid() is not null);\ncreate index on public.orders (id);\nalter table auth.users add column x int;\n',
    'src/data.ts': "export const a = () => supabase.from('orders').select();\n",
  });
  assert.deepEqual(of(ok, 'deploy.migration_replay'), []);
  const none = sc({ 'package.json': '{"dependencies":{"@supabase/supabase-js":"2"}}', 'src/data.ts': "supabase.from('anything').select();\n" });
  assert.deepEqual(of(none, 'deploy.migration_replay'), []);
});
test('deploy: nginx serving the repo root or exposing dotfiles is found', () => {
  const r = sc({
    'Dockerfile': 'FROM nginx\nWORKDIR /app\nCOPY . .\n',
    'nginx/a.conf': 'server {\n  listen 80;\n  root /app;\n  location / { try_files $uri /index.html; }\n}\n',
    'nginx/b.conf': 'server {\n  root /;\n}\n',
    'nginx/c.conf': 'server {\n  root /usr/share/nginx/html;\n  location /files/ { autoindex on; }\n  location ~ /\\. { allow all; }\n}\n',
  });
  assert.deepEqual(of(r, 'deploy.nginx_root_repo').map((x) => x.file).sort(), ['nginx/a.conf', 'nginx/b.conf']);
  assert.deepEqual(of(r, 'deploy.nginx_dotfiles').map((x) => x.file), ['nginx/c.conf']);
});
test('deploy: nginx serving a build folder and denying dotfiles is not flagged', () => {
  const r = sc({
    'Dockerfile': 'FROM node\nWORKDIR /app\nCOPY . .\nRUN build\nFROM nginx\nCOPY --from=0 /app/dist /usr/share/nginx/html\n',
    'nginx/a.conf': 'server {\n  root /usr/share/nginx/html;\n  location ~ /\\. { deny all; }\n  location / { try_files $uri /index.html; }\n}\n',
  });
  assert.deepEqual(of(r, 'deploy.nginx'), []);
});

// ---- 4. noise
const adv = (name: string, sev: string) => ({ [name]: { name, severity: sev, isDirect: false, range: '<9', via: [{ source: 1, name, title: 'Bad', url: 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc', severity: sev }] } });
test('dev-only advisories are marked devOnly by the scan, and the report keeps them out of problems and counts', () => {
  const dir = repo({ 'package.json': JSON.stringify({ dependencies: { next: '14.0.0' }, devDependencies: { vitest: '1.0.0' } }) });
  const snap = path.join(tempDir('snap'), 'audit.json');
  fs.writeFileSync(snap, JSON.stringify({ vulnerabilities: { ...adv('vitest', 'high'), ...adv('next', 'high') } }));
  const g = scan(dir, { history: false, auditSnapshot: snap }).scan.findings.filter((x) => x.check === 'config.dependency_advisory') as Raw[];
  assert.equal(g.find((x) => x.resource === 'vitest').devOnly, true);
  assert.ok(!g.find((x) => x.resource === 'next').devOnly);
  const dev = g.find((x) => x.resource === 'vitest');
  const r = buildReport(tmpProject({ 'scan.json': scanEnv([dev]), ...allAi() }));
  assert.equal(r.verdict, 'go');
  assert.equal(r.findings.length, 0);
  assert.match(r.markdown, /Development tools with updates/);
  assert.match(r.markdown, /vitest/);
  assert.match(r.html, /<details[^>]*>[^]*Development tools with updates/);
  assert.ok(!r.markdown.includes('Fix these first'));
});
test('generated and vendored files are excluded from every check and AI scope, and listed as not checked', () => {
  const key = 'sk_live_' + 'a1B2c3D4e5F6g7H8i9J0k1L2';
  const dir = repo({
    'package.json': '{"dependencies":{"next":"14.0.0"}}',
    'src/types.generated.ts': `export const k = "${key}";\n`,
    'docs.generated.json': `{"key":"${key}"}\n`,
    'src/header.ts': `// This file is automatically generated. Do not edit.\nexport const k = "${key}";\n`,
    'vendor/lib/x.js': `const k = "${key}";\n`,
    'dist/app.js': `const k = "${key}";\n`,
    'coverage/lcov.js': `const k = "${key}";\n`,
    'public/app.min.js': `const k = "${key}";\n`,
    'src/real.ts': 'export const ok = 1;\n',
  });
  const r = scan(dir, { audit: false, history: false });
  assert.deepEqual(r.scan.findings.filter((x) => x.class === 'secrets'), []);
  assert.ok(!r.scan.scope.some((p) => /generated|vendor|dist|coverage|\.min\./.test(p) || p === 'src/header.ts'), r.scan.scope.join());
  const ex = r.scan.excluded.map((x) => x.path).join('\n');
  for (const p of ['src/types.generated.ts', 'docs.generated.json', 'src/header.ts', 'vendor/', 'dist/', 'coverage/', 'public/app.min.js']) assert.ok(ex.includes(p), p);
  const files = Object.values(r.map.scopePlan.passes).flatMap((p) => p.files);
  assert.ok(!files.some((p) => /generated|vendor|dist|coverage|\.min\./.test(p)));
  const rep = buildReport(tmpProject({ 'scan.json': { ...r.scan, fingerprint: FP }, ...allAi() }));
  assert.match(rep.markdown, /Generated or vendored files were not checked[^\n]*docs\.generated\.json/);
});
test('secrets: a value must be a literal in the code', () => {
  const r = sc({
    'src/a.ts': "const accessToken = hash.split('access_token=')[1]?.split('&')[0];\nif (hash && hash.includes('access_token=')) go();\n",
    'src/b.ts': "const apiKey = process.env.PAYMENT_API_KEY;\nconst secret = process.env['APP_SECRET'] ?? '';\nconst token = import.meta.env.VITE_TOKEN;\n",
    'src/c.ts': "const password = 'hunter2hunter2x9';\n",
  });
  const hits = of(r, 'secrets.hardcoded_credential');
  assert.deepEqual(hits.map((x) => x.file), ['src/c.ts']);
});
test('security definer on a trigger that only sets timestamps is low; other definer functions keep their rating', () => {
  const r = sc({
    'package.json': '{"dependencies":{"@supabase/supabase-js":"2"}}',
    'supabase/migrations/001.sql': `create table public.t (id int, updated_at timestamptz);
create function public.set_updated_at() returns trigger language plpgsql security definer as $$
begin new.updated_at = now(); return new; end; $$;
create function public.bump() returns trigger language plpgsql security definer as $$
begin update public.t set id = id + 1; return new; end; $$;
`,
  });
  const d = of(r, 'db.security_definer');
  assert.equal(d.find((x) => x.resource === 'public.set_updated_at')!.severity, 'low');
  assert.equal(d.find((x) => x.resource === 'public.bump')!.severity, 'medium');
});
test('generic legal boilerplate is not an unverifiable promise, security privacy compliance uptime and limits are', () => {
  for (const t of ['The service is provided "as is" without warranty of any kind and we are not liable for any damages.', 'All rights reserved. Governing law is the state of Delaware.', 'Limitation of liability: we may update these terms.']) assert.equal(claimCategory(t), 'legal', t);
  for (const c of ['security', 'privacy', 'compliance', 'uptime', 'limit']) assert.ok(UNVERIFIABLE.has(c), c);
  assert.ok(!UNVERIFIABLE.has('legal') && !UNVERIFIABLE.has('other'));
  assert.equal(claimCategory('Your data is encrypted and we never sell it.'), 'encryption');
});
