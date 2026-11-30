import test from 'node:test';
import { STRIPE_LIVE_ALPHA } from './fake-secrets.js';
import assert from 'node:assert/strict';
import { scan } from '../src/scan.js';
import { repo, type Raw } from './helpers.js';

const run = (files: Raw, o = {}) => scan(repo(files, o), { audit: false, history: false });
const hits = (r: Raw, check: Raw) => r.scan.findings.filter((x: Raw) => x.check === check);
const PKG = '{"dependencies":{"next":"14.0.0","@supabase/supabase-js":"2.0.0"}}';

// ---- CI workflows
const wf = (name: Raw, body: Raw) => ({ [`.github/workflows/${name}.yml`]: body });
test('ci: pull_request_target that checks out the PR head is high', () => {
  const r = run(wf('a', `on: pull_request_target\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: \${{ github.event.pull_request.head.sha }}\n      - run: npm test\n`));
  const g = hits(r, 'ci.pr_target_checkout');
  assert.equal(g.length, 1); assert.equal(g[0].severity, 'high'); assert.equal(g[0].file, '.github/workflows/a.yml'); assert.equal(g[0].line, 8);
});
test('ci: pull_request_target with a plain base checkout, or plain pull_request, is safe', () => {
  assert.equal(hits(run(wf('b', `on:\n  pull_request_target:\n    types: [labeled]\njobs:\n  t:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo hi\n`)), 'ci.pr_target_checkout').length, 0);
  assert.equal(hits(run(wf('c', `on: pull_request\njobs:\n  t:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: \${{ github.event.pull_request.head.sha }}\n`)), 'ci.pr_target_checkout').length, 0);
});
test('ci: secrets in a pull_request_target workflow are flagged, GITHUB_TOKEN alone is not', () => {
  const body = (s: Raw) => `on: pull_request_target\njobs:\n  t:\n    runs-on: x\n    steps:\n      - run: ./deploy.sh\n        env:\n          K: \${{ secrets.${s} }}\n`;
  const g = hits(run(wf('d', body('DEPLOY_KEY'))), 'ci.fork_secrets');
  assert.equal(g.length, 1); assert.ok(['medium', 'high'].includes(g[0].severity)); assert.match(g[0].evidence, /DEPLOY_KEY/);
  assert.equal(hits(run(wf('e', body('GITHUB_TOKEN'))), 'ci.fork_secrets').length, 0);
});
test('ci: permissions write-all is flagged, scoped permissions are not', () => {
  const g = hits(run(wf('f', `on: push\npermissions: write-all\njobs:\n  t:\n    runs-on: x\n    steps:\n      - run: echo\n`)), 'ci.write_all');
  assert.equal(g.length, 1); assert.equal(g[0].line, 2); assert.equal(g[0].severity, 'high');
  assert.equal(hits(run(wf('g', `on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: x\n    steps:\n      - run: echo\n`)), 'ci.write_all').length, 0);
});
test('ci: unpinned third-party actions are low, pinned shas, first-party and local actions are not', () => {
  const r = run(wf('h', `on: push\njobs:\n  t:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n      - uses: ./.github/actions/local\n      - uses: evil/thing@v1\n      - uses: ok/pinned@0123456789abcdef0123456789abcdef01234567\n`));
  const g = hits(r, 'ci.unpinned_action');
  assert.equal(g.length, 1); assert.equal(g[0].severity, 'low'); assert.match(g[0].evidence, /evil\/thing@v1/); assert.doesNotMatch(g[0].evidence, /ok\/pinned|checkout/);
});

// ---- committed env files
test('env files: live-looking value in a tracked env file is high and shows key names only', () => {
  const r = run({ 'package.json': PKG, '.env.production': `STRIPE_SECRET_KEY=${STRIPE_LIVE_ALPHA}\nNEXT_PUBLIC_URL=https://x.io\n` }, { git: true });
  const g = hits(r, 'secrets.env_committed');
  assert.equal(g.length, 1); assert.equal(g[0].severity, 'high'); assert.equal(g[0].file, '.env.production'); assert.equal(g[0].line, 1);
  assert.match(g[0].evidence, /STRIPE_SECRET_KEY/);
  assert.doesNotMatch(JSON.stringify(r.scan), new RegExp(STRIPE_LIVE_ALPHA));
});
test('env files: a tracked env file not covered by .gitignore is medium even with placeholder values', () => {
  const g = hits(run({ 'package.json': PKG, '.env.local': 'API_URL=http://localhost\nSECRET=changeme\n' }, { git: true }), 'secrets.env_committed');
  assert.equal(g.length, 1); assert.equal(g[0].severity, 'medium');
});
test('env files: examples, ignored untracked env files and ignored placeholder files are safe', () => {
  assert.equal(hits(run({ 'package.json': PKG, '.env.example': `STRIPE_SECRET_KEY=${STRIPE_LIVE_ALPHA}\n`, '.env.sample': 'A=1\n' }, { git: true }), 'secrets.env_committed').length, 0);
  assert.equal(hits(run({ 'package.json': PKG, '.gitignore': '.env*\n!.env.example\n', '.env': `STRIPE_SECRET_KEY=${STRIPE_LIVE_ALPHA}\n` }, { git: true }), 'secrets.env_committed').filter((x: Raw) => x.severity === 'high').length, 1, 'tracked with a live value is still high even if ignored');
  assert.equal(hits(run({ 'package.json': PKG, '.gitignore': '.env*\n', '.env': 'A=your-key-here\n' }, { git: true }), 'secrets.env_committed').length, 0);
});

// ---- query injection
const route = (body: Raw) => ({ 'package.json': PKG, 'app/api/s/route.ts': body });
test('injection: request value interpolated into .or() is flagged, with a variable taint through destructuring', () => {
  const r = run(route("import { NextRequest } from 'next/server';\nexport async function GET(req: NextRequest) {\n  const q = req.nextUrl.searchParams.get('q');\n  const { data } = await supabase.from('posts').select('*').or(`title.ilike.%${q}%,body.ilike.%${q}%`);\n  return Response.json(data);\n}\n"));
  const g = hits(r, 'db.query_injection');
  assert.equal(g.length, 1); assert.equal(g[0].line, 4); assert.equal(g[0].file, 'app/api/s/route.ts'); assert.ok(['high', 'medium'].includes(g[0].severity));
  const r2 = run(route("export async function POST(req: Request) {\n  const { name } = await req.json();\n  const x = await supabase.from('t').select().filter('name', 'eq', 'a' + name);\n  const y = await supabase.from('t').select().textSearch('doc', `${name}`);\n  return Response.json([x, y]);\n}\n"));
  assert.equal(hits(r2, 'db.query_injection').length, 2);
});
test('injection: static filters, parameterised calls and server-derived values are safe', () => {
  const r = run(route("export async function GET(req: Request) {\n  const { user } = await getUser();\n  const q = new URL(req.url).searchParams.get('q');\n  const a = await supabase.from('t').select().or('a.eq.1,b.eq.2');\n  const b = await supabase.from('t').select().or(`owner.eq.${user.id}`);\n  const c = await supabase.from('t').select().ilike('name', `%${q}%`);\n  const d = await supabase.rpc('search', { term: `${q}` });\n  return Response.json([a, b, c, d]);\n}\n"));
  assert.deepEqual(hits(r, 'db.query_injection'), []);
});
test('injection: rpc with a built function name is flagged', () => {
  const g = hits(run(route("export async function GET(req: Request) {\n  const fn = new URL(req.url).searchParams.get('fn');\n  return Response.json(await supabase.rpc(`run_${fn}`, {}));\n}\n")), 'db.query_injection');
  assert.equal(g.length, 1);
});

// ---- production URL fallbacks
test('url fallback: localhost fallback in a Stripe or auth redirect is high', () => {
  const r = run({ 'package.json': PKG, 'app/api/checkout/route.ts': "const appUrl = process.env.NEXT_PUBLIC_APP_URL || 'http://localhost:3000';\nexport async function POST(){\n  return stripe.checkout.sessions.create({ success_url: `${appUrl}/ok`, cancel_url: `${appUrl}/no` });\n}\n",
    'lib/auth.ts': "export const signIn = (s) => s.auth.signInWithOAuth({ provider: 'github', options: { redirectTo: (process.env.SITE_URL ?? 'http://localhost:3000') + '/cb' } });\n" });
  const g = hits(r, 'config.url_localhost_fallback');
  assert.equal(g.length, 2); for (const x of g) assert.equal(x.severity, 'high');
  assert.deepEqual(g.map((x: Raw) => x.file).sort(), ['app/api/checkout/route.ts', 'lib/auth.ts']);
});
test('url fallback: email links and CORS are medium, unused or dev-guarded fallbacks and other vars are not flagged', () => {
  const r = run({ 'package.json': PKG,
    'lib/mail.ts': "const base = process.env.APP_URL || 'http://localhost:3000';\nexport const link = (t) => sendEmail({ html: `<a href=\"${base}/verify?t=${t}\">verify</a>` });\n",
    'lib/unused.ts': "export const u = process.env.APP_URL || 'http://localhost:3000';\nconsole.log('x');\n",
    'lib/dev.ts': "const o = process.env.NODE_ENV === 'development' ? 'http://localhost:3000' : process.env.APP_URL;\nexport const cors = { origin: o };\n",
    'lib/db.ts': "export const dbHost = process.env.DB_HOST || 'localhost';\n" });
  const g = hits(r, 'config.url_localhost_fallback');
  assert.equal(g.length, 1); assert.equal(g[0].file, 'lib/mail.ts'); assert.equal(g[0].severity, 'medium');
});
