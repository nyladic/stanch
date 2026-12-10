import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { scan } from '../src/scan.js';
import { repo, type Raw } from './helpers.js';
import { tempDir } from './helpers.js';

const PKG = '{"dependencies":{"next":"14.0.0","@supabase/supabase-js":"2"}}';
const run = (files: Raw, opts = {}) => scan(repo({ 'package.json': PKG, ...files }), { audit: false, history: false, ...opts });
const got = (r: Raw, check: Raw) => r.scan.findings.filter((x: Raw) => x.check === check);
const sev = (r: Raw, check: Raw) => got(r, check).map((x: Raw) => x.severity);

// ---- next.config
test('next.config: ignoreBuildErrors and ignoreDuringBuilds true are medium, false or absent are safe', () => {
  const bad = run({ 'next.config.js': 'module.exports = {\n typescript: { ignoreBuildErrors: true },\n eslint: { ignoreDuringBuilds: true },\n};\n' });
  assert.deepEqual(got(bad, 'config.next_ignore_errors').map((x: Raw) => [x.line, x.severity]), [[2, 'medium'], [3, 'medium']]);
  const ok = run({ 'next.config.mjs': 'export default {\n typescript: { ignoreBuildErrors: false },\n // eslint: { ignoreDuringBuilds: true },\n};\n' });
  assert.deepEqual(got(ok, 'config.next_ignore_errors'), []);
});

// ---- Dockerfile
const SAFE_DF = 'FROM node:20.11-alpine AS build\nWORKDIR /app\nCOPY package*.json ./\nRUN npm ci\nCOPY src ./src\nFROM node:20.11-alpine\nCOPY --from=build /app /app\nUSER node\nCMD ["node","index.js"]\n';
test('Dockerfile: safe file raises nothing', () => {
  const r = run({ Dockerfile: SAFE_DF });
  assert.deepEqual(r.scan.findings.filter((x) => x.check.startsWith("config.docker")), []);
});
test('Dockerfile: no USER in the final stage is medium, a USER only in an earlier stage still counts', () => {
  const r = run({ Dockerfile: 'FROM node:20.11-alpine AS build\nUSER node\nFROM node:20.11-alpine\nCMD ["node","a.js"]\n' });
  assert.deepEqual(sev(r, 'config.docker_root'), ['medium']);
  assert.deepEqual(sev(run({ Dockerfile: 'FROM node:20.11-alpine\nUSER root\nCMD ["x"]\n' }), 'config.docker_root'), ['medium']);
});
test('Dockerfile: secrets in ARG or ENV and copied .env files are high; public names are fine', () => {
  const r = run({ Dockerfile: 'FROM node:20.11-alpine\nARG NPM_TOKEN\nENV DATABASE_PASSWORD=hunter2hunter2\nENV NEXT_PUBLIC_SUPABASE_ANON_KEY=abc\nENV NODE_ENV=production\nCOPY .env .env\nUSER node\n' });
  const g = got(r, 'config.docker_secret');
  assert.deepEqual(g.map((x: Raw) => x.line), [2, 3, 6]);
  assert.ok(g.every((x: Raw) => x.severity === 'high'));
  assert.ok(!JSON.stringify(r.scan).includes('hunter2hunter2'));
});
test('Dockerfile: COPY . . without a .dockerignore excluding .env and .git is medium', () => {
  const df = 'FROM node:20.11-alpine\nCOPY . .\nUSER node\n';
  assert.deepEqual(sev(run({ Dockerfile: df }), 'config.docker_copy_all'), ['medium']);
  assert.deepEqual(sev(run({ Dockerfile: df, '.dockerignore': 'node_modules\n.env\n' }), 'config.docker_copy_all'), ['medium'], 'missing .git');
  assert.deepEqual(got(run({ Dockerfile: df, '.dockerignore': 'node_modules\n.env*\n.git\n' }), 'config.docker_copy_all'), []);
  assert.deepEqual(got(run({ 'svc/Dockerfile': df, 'svc/.dockerignore': '**/.env\n.git/\n' }), 'config.docker_copy_all'), []);
});
test('Dockerfile: latest or no tag on the base image is low; pinned, digest, stage names and scratch are fine', () => {
  const r = run({ Dockerfile: 'FROM node:latest AS a\nFROM ubuntu\nFROM a AS b\nFROM scratch\nFROM node:20@sha256:' + 'a'.repeat(64) + '\nFROM node:20.11\nUSER app\n' });
  assert.deepEqual(got(r, 'config.docker_latest').map((x: Raw) => [x.line, x.severity]), [[1, 'low'], [2, 'low']]);
});

// ---- compose
test('docker-compose: inline secrets are flagged, ${VAR} references and plain settings are not', () => {
  const bad = run({ 'docker-compose.yml': 'services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: s3cretPassw0rd99\n      - API_TOKEN=abcd1234efgh5678\n' });
  assert.deepEqual(got(bad, 'config.compose_secret').map((x: Raw) => x.line), [5, 6]);
  assert.ok(!JSON.stringify(bad.scan).includes('s3cretPassw0rd99'));
  const ok = run({ 'compose.yaml': 'services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: ${DB_PASSWORD}\n      POSTGRES_DB: app\n      LOG_LEVEL: debug\n' });
  assert.deepEqual(got(ok, 'config.compose_secret'), []);
});

// ---- hosting headers
test('vercel.json and netlify.toml: CORS * and emptied security headers are medium, ordinary headers are safe', () => {
  const v = run({ 'vercel.json': JSON.stringify({ headers: [{ source: '/api/(.*)', headers: [{ key: 'Access-Control-Allow-Origin', value: '*' }, { key: 'X-Frame-Options', value: '' }] }] }, null, 1) });
  assert.deepEqual(got(v, 'config.hosting_headers').map((x: Raw) => x.severity), ['medium', 'medium']);
  const n = run({ 'netlify.toml': '[[headers]]\n  for = "/*"\n  [headers.values]\n    Access-Control-Allow-Origin = "*"\n    Content-Security-Policy = ""\n' });
  assert.equal(got(n, 'config.hosting_headers').length, 2);
  const ok = run({ 'vercel.json': JSON.stringify({ headers: [{ source: '/(.*)', headers: [{ key: 'X-Frame-Options', value: 'DENY' }, { key: 'Access-Control-Allow-Origin', value: 'https://app.example.com' }, { key: 'Cache-Control', value: 'no-store' }] }] }) });
  assert.deepEqual(got(ok, 'config.hosting_headers'), []);
});

// ---- secrets must name the cause
test('a key in a public-prefixed variable says the prefix ships it to the browser and to rotate', () => {
  const key = 'sk-' + 'Ab3dE5gH7jK9mN1pQ3sT5vX7zB2dF4hJ6kL8';
  const r = run({ '.env.production': `NEXT_PUBLIC_OPENAI_KEY=${key}\nOTHER=1\n`, '.env.local': `VITE_AI_KEY=${key}\n` });
  const g = got(r, 'secrets.key_pattern');
  assert.ok(g.length >= 1);
  for (const x of g) { assert.match(x.title, /NEXT_PUBLIC_OPENAI_KEY|VITE_AI_KEY/); assert.match(x.title, /prefix .*browser/i); assert.match(x.fix, /rotate/i); }
  assert.ok(!JSON.stringify(r.scan).includes(key));
});
test('a key with no public prefix keeps the ordinary text', () => {
  const key = 'sk-' + 'Ab3dE5gH7jK9mN1pQ3sT5vX7zB2dF4hJ6kL8';
  const g = got(run({ 'src/a.ts': `const OPENAI_KEY = '${key}';\n` }), 'secrets.key_pattern');
  assert.equal(g.length, 1); assert.doesNotMatch(g[0].title, /prefix/);
});

// ---- false alarm calibration
const FN = (sig: Raw, body: Raw, ret = 'json') => `create function public.${sig} returns ${ret} language plpgsql security definer set search_path = '' as $$ begin ${body} end $$;\n`;
const mig = (sql: Raw) => run({ 'supabase/migrations/0001.sql': sql });
test('definer: a single-row lookup by an unguessable token is public by design (low), enumerating is not', () => {
  const safe = mig(FN('track_by_token(p_token text)', 'return (select row_to_json(s) from public.shipments s where s.public_token = p_token limit 1);'));
  const t = got(safe, 'db.definer_executable');
  assert.equal(t.length, 1); assert.equal(t[0].severity, 'low'); assert.match(t[0].title, /public lookup by token/i);
  const bad = [
    FN('list_by_token(p_token text)', 'return query select * from public.shipments s where s.public_token like p_token || \'%\';', 'setof public.shipments'),
    FN('all_for_token(p_token text)', 'return (select json_agg(s) from public.shipments s);'),
    FN('by_email(p_email text)', 'return (select row_to_json(s) from public.shipments s where s.email = p_email limit 1);'),
    FN('track_join(p_token text)', 'return (select row_to_json(s) from public.shipments s join public.users u on u.id = s.user_id where s.public_token = p_token);'),
  ].join('');
  const b = got(mig(bad), 'db.definer_executable');
  assert.equal(b.length, 4);
  assert.ok(b.every((x: Raw) => x.severity === 'high'), b.map((x: Raw) => x.severity).join());
});

const lock = (deps: Raw) => JSON.stringify({ name: 'x', lockfileVersion: 3, packages: { '': {}, ...Object.fromEntries(deps.map((d: Raw) => [`node_modules/${d}`, { version: '1.0.0' }])) } });
const snapFor = (names: Raw) => { const p = path.join(tempDir('f'), `snap-${process.pid}-${Math.random().toString(36).slice(2)}.json`); fs.writeFileSync(p, JSON.stringify({ vulnerabilities: Object.fromEntries(names.map((n: Raw) => [n, { name: n, severity: 'high', isDirect: true, range: '<9', via: [{ source: 1, name: n, title: 'bad', url: 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc', severity: 'high' }] }])) })); return p; };
test('advisories: build-time-only packages are at most medium, runtime-imported ones stay high', () => {
  const names = ['zod', 'postcss', 'eslint', 'typescript', 'left-pad', 'lodash'];
  const r = scan(repo({
    'package.json': JSON.stringify({ dependencies: { next: '14.0.0', '@supabase/supabase-js': '2', zod: '3', lodash: '4', 'left-pad': '1' }, devDependencies: { postcss: '8', eslint: '8', typescript: '5' } }),
    'package-lock.json': lock(names),
    'scripts/check-env.mjs': "import { z } from 'zod';\nz.object({});\n",
    'postcss.config.js': 'module.exports = { plugins: {} };\n',
    'app/page.tsx': "import _ from 'lodash';\nimport pad from 'left-pad';\nexport default function P(){return null}\n",
  }), { history: false, auditSnapshot: snapFor(names) });
  const by = Object.fromEntries(got(r, 'config.dependency_advisory').map((x: Raw) => [x.resource, x.severity]));
  assert.deepEqual(by, { zod: 'medium', postcss: 'medium', eslint: 'medium', typescript: 'medium', 'left-pad': 'high', lodash: 'high' });
});
test('advisories: a package imported by app code is high even when it is also used in a config file', () => {
  const r = scan(repo({
    'package.json': JSON.stringify({ dependencies: { next: '14.0.0', '@supabase/supabase-js': '2', zod: '3' } }),
    'package-lock.json': lock(['zod']),
    'scripts/check.mjs': "import { z } from 'zod';\n",
    'app/api/route.ts': "import { z } from 'zod';\nexport const S = z.object({});\n",
  }), { history: false, auditSnapshot: snapFor(['zod']) });
  assert.deepEqual(got(r, 'config.dependency_advisory').map((x: Raw) => x.severity), ['high']);
});

test('package.json: one wrong-typed field is reported and the dependency checks still run', () => {
  const r = scan(repo({
    'package.json': JSON.stringify({ name: 7, dependencies: { next: '14.0.0', '@supabase/supabase-js': '2', 'left-pad': '1' } }),
    'package-lock.json': lock(['left-pad']),
    'app/page.tsx': "import pad from 'left-pad';\nexport default function P(){return null}\n",
  }), { history: false, auditSnapshot: snapFor(['left-pad']) });
  assert.deepEqual(got(r, 'config.dependency_advisory').map((x: Raw) => x.resource), ['left-pad']);
  assert.ok(r.scan.errors.some((e: Raw) => e.includes('field name') && e.includes('ignored')), r.scan.errors.join('|'));
});
