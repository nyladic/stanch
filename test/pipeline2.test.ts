import test from 'node:test';
import { ROOT, type Raw } from './helpers.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { scan } from '../src/scan.js';
import { mergeFindings } from '../src/report/index.js';
import { compareExact } from '../src/report/merge.js';
import { f } from './helpers.js';
import { canonicalBase } from '../src/store/index.js';
import { tempDir } from './helpers.js';

function proj(files: Raw) {
  const dir = tempDir('p2');
  for (const [n, c] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, n)), { recursive: true }); fs.writeFileSync(path.join(dir, n), c as string); }
  return dir;
}
const run = (files: Raw, o = {}) => scan(proj(files), { audit: false, history: false, ...o });
const of = (r: Raw, check: Raw) => r.scan.findings.filter((x: Raw) => x.check === check);
const PKG = JSON.stringify({ name: 'x', dependencies: { vite: '5.0.0' } });

// ---- 1a. client bundle exposes the environment
test('config.env_exposed: vite define of whole process.env, whole import.meta.env, envPrefix empty or server-wide', () => {
  const cases = [
    'define: { "process.env": process.env }',
    'define: { "process.env": JSON.stringify(process.env) }',
    'define: { "import.meta.env": JSON.stringify(loadEnv(mode, process.cwd(), "")) }',
    'envPrefix: ""',
    'envPrefix: ["VITE_", "SUPABASE_"]',
    'envPrefix: "STRIPE_"',
  ];
  for (const body of cases) {
    const r = run({ 'package.json': PKG, 'vite.config.ts': `export default { ${body} }\n` });
    assert.equal(of(r, 'config.env_exposed').length, 1, body);
    assert.equal(of(r, 'config.env_exposed')[0].severity, 'high');
  }
});
test('config.env_exposed: next env with secret-looking names', () => {
  const r = run({ 'package.json': PKG, 'next.config.js': 'module.exports = { env: { STRIPE_SECRET_KEY: process.env.STRIPE_SECRET_KEY, API_URL: "x", NEXT_PUBLIC_X: "1" } }\n' });
  const x = of(r, 'config.env_exposed');
  assert.equal(x.length, 1); assert.equal(x[0].resource, 'STRIPE_SECRET_KEY');
});
test('config.env_exposed safe: specific defines, VITE_ prefix, public next env', () => {
  const r = run({ 'package.json': PKG,
    'vite.config.ts': 'export default { envPrefix: "VITE_", define: { "process.env.APP_VERSION": JSON.stringify("1") } }\n',
    'next.config.js': 'module.exports = { env: { API_URL: "x", NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY: "pk" } }\n' });
  assert.deepEqual(of(r, 'config.env_exposed'), []);
});

// ---- 1b. supabase auth settings
test('config.supabase_auth: weak settings are found', () => {
  const r = run({ 'package.json': PKG, 'supabase/config.toml': [
    '[auth]', 'site_url = "https://*.example.com"', 'additional_redirect_urls = [', '  "https://app.example.com",', '  "*",', ']',
    'jwt_expiry = 2592000', 'minimum_password_length = 6', '[auth.email]', 'enable_confirmations = false',
    '[remotes.production.auth]', 'site_url = "http://localhost:3000"', ''].join('\n') });
  const t = of(r, 'config.supabase_auth').map((x: Raw) => x.resource).sort();
  assert.deepEqual(t, ['auth.additional_redirect_urls', 'auth.email.enable_confirmations', 'auth.jwt_expiry', 'auth.minimum_password_length', 'auth.site_url', 'remotes.production.auth.site_url']);
});
test('config.supabase_auth safe: strong settings and localhost in the local section', () => {
  const r = run({ 'package.json': PKG, 'supabase/config.toml': [
    '[auth]', 'site_url = "http://127.0.0.1:3000"', 'additional_redirect_urls = ["https://127.0.0.1:3000/**"]', 'jwt_expiry = 3600', 'minimum_password_length = 10',
    '[auth.email]', 'enable_confirmations = true', ''].join('\n') });
  assert.deepEqual(of(r, 'config.supabase_auth'), []);
});

// ---- 1c. source maps
test('config.source_maps: exposed maps are found, upload-and-delete is safe', () => {
  const bad = run({ 'package.json': PKG, 'next.config.js': 'module.exports = { productionBrowserSourceMaps: true }\n', 'vite.config.ts': 'export default { build: { sourcemap: true } }\n',
    'sentry.client.config.js': 'withSentryConfig(c, { hideSourceMaps: false })\n' });
  assert.equal(of(bad, 'config.source_maps').length, 3);
  const ok = run({ 'package.json': PKG, 'vite.config.ts': 'export default { build: { sourcemap: true }, plugins: [sentryVitePlugin({ sourcemaps: { filesToDeleteAfterUpload: ["dist/**/*.map"] } })] }\n',
    'next.config.js': 'module.exports = { productionBrowserSourceMaps: false }\n' });
  assert.deepEqual(of(ok, 'config.source_maps'), []);
});

// ---- 1d. debug and test modes
test('config.debug_mode: forced NODE_ENV and payment sdk debug are found; tests and plain code are safe', () => {
  const bad = run({ 'package.json': PKG, 'src/boot.ts': 'process.env.NODE_ENV = "development";\n', 'src/pay.ts': 'import Stripe from "stripe";\nconst s = new Stripe(k, { debug: true });\n' });
  assert.equal(of(bad, 'config.debug_mode').length, 2);
  const ok = run({ 'package.json': PKG, 'src/a.ts': 'if (process.env.NODE_ENV === "production") {}\nconst o = { debug: true };\n', 'tests/pay.test.ts': 'import Stripe from "stripe";\nnew Stripe(k, { debug: true });\nprocess.env.NODE_ENV = "test";\n' });
  assert.deepEqual(of(ok, 'config.debug_mode'), []);
});

// ---- 1e. lockfiles
const advisory = (r: Raw) => r.scan.notRun.filter((n: Raw) => n.check === 'config.dependency_advisory');
const NOBIN = { audit: true, npmBin: '/nonexistent/npm', osvBin: '/nonexistent/osv' };
test('advisory: no lockfile is a plain not-checked line in notApplicable, not a gap in notRun', () => {
  const r = run({ 'package.json': PKG }, NOBIN);
  assert.deepEqual(advisory(r), []);
  assert.match(r.scan.notApplicable.find((n: Raw) => n.check === 'dependency_advisory_no_lockfile')?.why ?? '', /there is no lockfile/);
});
test('advisory: unsupported or unreadable lockfiles say why, per lockfile', () => {
  const r = run({ 'package.json': PKG, 'pnpm-lock.yaml': 'lockfileVersion: 9\n', 'yarn.lock': '# yarn\n', 'bun.lockb': 'x' }, NOBIN);
  const why = advisory(r).map((n: Raw) => n.why).join('\n');
  assert.match(why, /pnpm-lock\.yaml/); assert.match(why, /yarn\.lock/); assert.match(why, /bun\.lockb/);
  assert.match(why, /binary/);
});
test('advisory: yarn.lock and pnpm-lock.yaml are read through osv-scanner when present', { skip: process.platform === 'win32' && 'the fake scanner is a shebang script, which Windows cannot run' }, () => {
  const dir = proj({ 'package.json': PKG, 'yarn.lock': '# yarn\n', 'pnpm-lock.yaml': 'lockfileVersion: 9\n' });
  const bin = path.join(tempDir('f'), `fake-osv-${process.pid}.js`);
  fs.writeFileSync(bin, `#!/usr/bin/env node
if (process.argv[2] === '--version') { console.log('osv-scanner 2'); process.exit(0); }
const i = process.argv.findIndex((a) => a === '-L' || a === '--lockfile'); const lf = process.argv[i + 1];
console.log(JSON.stringify({ results: [{ source: { path: lf }, packages: [{ package: { name: 'pkg-' + lf.replace(/\\W/g, ''), version: '1.0.0', ecosystem: 'npm' }, vulnerabilities: [{ id: 'GHSA-aaaa-bbbb-cccc', database_specific: { severity: 'HIGH' } }] }] }] }));
`); fs.chmodSync(bin, 0o755);
  const r = scan(dir, { audit: true, history: false, npmBin: '/nonexistent/npm', osvBin: bin });
  assert.equal(of(r, 'config.dependency_advisory').length, 2);
  assert.deepEqual(advisory(r), []);
});

test('advisory: osv findings of a nested package-lock.json are kept when the root npm audit ran; the root file is not double-reported', { skip: process.platform === 'win32' && 'the fake scanner is a shebang script, which Windows cannot run' }, () => {
  const dir = proj({ 'package.json': PKG, 'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { '': {} } }), 'web/package.json': PKG, 'web/package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { '': {} } }) });
  const snapPath = path.join(tempDir('f'), `snap-nested-${process.pid}.json`); fs.writeFileSync(snapPath, JSON.stringify({ vulnerabilities: {} }));
  const bin = path.join(tempDir('f'), `fake-osv-nested-${process.pid}.js`);
  fs.writeFileSync(bin, `#!/usr/bin/env node
if (process.argv[2] === '--version') { console.log('osv-scanner 2'); process.exit(0); }
const i = process.argv.findIndex((a) => a === '-L' || a === '--lockfile'); const lf = process.argv[i + 1];
console.log(JSON.stringify({ results: [{ source: { path: lf }, packages: [{ package: { name: 'pkg-' + lf.replace(/\\W/g, ''), version: '1.0.0', ecosystem: 'npm' }, vulnerabilities: [{ id: 'GHSA-aaaa-bbbb-cccc', database_specific: { severity: 'HIGH' } }] }] }] }));
`); fs.chmodSync(bin, 0o755);
  const d = of(scan(dir, { audit: true, history: false, auditSnapshot: snapPath, osvBin: bin }), 'config.dependency_advisory');
  assert.deepEqual(d.map((f: Raw) => f.file), ['web/package-lock.json']);
});

// ---- 2. advisory noise
const lock = (pk: Raw) => JSON.stringify({ lockfileVersion: 3, packages: { '': {}, ...pk } });
const snap = (o: Raw) => { const p = path.join(tempDir('f'), `snap-${process.pid}-${Math.random().toString(36).slice(2)}.json`); fs.writeFileSync(p, JSON.stringify({ vulnerabilities: o })); return p; };
const adv = (id: Raw, range: Raw, sev = 'high') => ({ source: id.length, name: 'root-pkg', title: `T ${id}`, url: `https://github.com/advisories/${id}`, severity: sev, range });
test('advisories group by root package, take the fix from the patched range and never go below installed', () => {
  const dir = proj({ 'package.json': JSON.stringify({ name: 'x', dependencies: { 'top-dep': '1.0.0' } }), 'package-lock.json': lock({ 'node_modules/root-pkg': { version: '2.1.0' }, 'node_modules/top-dep': { version: '1.0.0' } }) });
  const s = snap({
    'root-pkg': { name: 'root-pkg', severity: 'high', isDirect: false, via: [adv('GHSA-aaaa-1111-aaaa', '<2.3.4'), adv('GHSA-bbbb-2222-bbbb', '>=2.0.0 <2.5.0')], effects: ['top-dep'], range: '<2.5.0', fixAvailable: { name: 'top-dep', version: '0.1.0', isSemVerMajor: true } },
    'top-dep': { name: 'top-dep', severity: 'high', isDirect: true, via: ['root-pkg'], effects: [], range: '*', fixAvailable: { name: 'top-dep', version: '0.1.0', isSemVerMajor: true } },
  });
  const r = scan(dir, { audit: true, history: false, auditSnapshot: s });
  const d = of(r, 'config.dependency_advisory');
  assert.equal(d.length, 1);
  assert.equal(d[0].resource, 'root-pkg');
  assert.ok(d[0].evidence.includes('GHSA-aaaa-1111-aaaa') && d[0].evidence.includes('GHSA-bbbb-2222-bbbb'));
  assert.match(d[0].fix, /2\.5\.0/); assert.ok(!d[0].fix.includes('0.1.0'));
});
test('a suggested fix lower than the installed version is never given', () => {
  const dir = proj({ 'package.json': JSON.stringify({ name: 'x', dependencies: { 'root-pkg': '9.0.0' } }), 'package-lock.json': lock({ 'node_modules/root-pkg': { version: '9.0.0' } }) });
  const s = snap({ 'root-pkg': { name: 'root-pkg', severity: 'high', isDirect: true, via: [adv('GHSA-cccc-3333-cccc', '<2.3.4')], effects: [], range: '<2.3.4', fixAvailable: { name: 'root-pkg', version: '2.3.4', isSemVerMajor: false } } });
  const d = of(scan(dir, { audit: true, history: false, auditSnapshot: s }), 'config.dependency_advisory')[0];
  assert.ok(!/2\.3\.4/.test(d.fix), d.fix);
});
test('dev-only dependency advisories are capped at medium', () => {
  const dir = proj({ 'package.json': JSON.stringify({ name: 'x', devDependencies: { 'dev-tool': '1.0.0' } }), 'package-lock.json': lock({ 'node_modules/dev-tool': { version: '1.0.0', dev: true } }) });
  const s = snap({ 'dev-tool': { name: 'dev-tool', severity: 'critical', isDirect: true, via: [adv('GHSA-dddd-4444-dddd', '<1.2.0', 'critical')], effects: [], range: '<1.2.0', fixAvailable: true } });
  const d = of(scan(dir, { audit: true, history: false, auditSnapshot: s }), 'config.dependency_advisory');
  assert.equal(d[0].severity, 'medium');
  assert.match(d[0].title, /dev/);
});

// ---- 3. dedupe AI findings
const a = (o: Raw) => f({ id: 'A-1', sources: ['ai:access'], class: 'secrets', ...o });
test('three passes reporting the same card storage problem become one finding', () => {
  const out = mergeFindings([
    a({ id: 'A-1', sources: ['ai:access'], check: 'ai.access.card-stored', resource: 'orders', file: 'app/api/pay/route.ts', line: 40, severity: 'high', title: 'Card number stored in orders table' }),
    a({ id: 'M-1', sources: ['ai:money-data'], check: 'ai.money.card-data', resource: 'app/api/pay/route.ts', file: 'app/api/pay/route.ts', line: 44, severity: 'critical', title: 'Full card data persisted unencrypted' }),
    a({ id: 'F-1', sources: ['ai:flows'], check: 'ai.flows.pan', resource: 'checkout', file: 'app/api/pay/route.ts', line: 43, severity: 'medium', title: 'Checkout saves the card in the database' }),
  ]);
  assert.equal(out.length, 1);
  assert.equal(out[0]!.severity, 'critical');
  assert.deepEqual([...out[0]!.sources].sort(), ['ai:access', 'ai:flows', 'ai:money-data']);
});
test('a sort injection and a missing page size on neighbouring lines stay two findings (bench run12 java-app)', () => {
  const inj = f({ id: 'A-1', sources: ['ai:access'], class: 'database', check: 'ai.access.sql_injection_sort', resource: 'GET /api/bookings?sort=', file: 'src/main/java/com/slotly/web/BookingController.java', line: 39, severity: 'critical', title: 'Booking list builds SQL from the sort parameter' });
  const page = f({ id: 'L-1', sources: ['ai:logic'], class: 'logic', check: 'ai.logic.unbounded_query', resource: 'GET /api/bookings', file: 'src/main/java/com/slotly/web/BookingController.java', line: 38, severity: 'low', title: 'Booking list and search have no page size' });
  assert.equal(mergeFindings([page, inj]).length, 2);
});
test('a merged entry takes title, why, fix and first action from its highest severity member, never mixed', () => {
  const base = { file: 'm.sql', line: 10, class: 'database', check: 'ai.x.a', resource: 'public.orders' };
  const lo = a({ ...base, id: 'A-1', sources: ['ai:access'], severity: 'low', title: 'Orders lack paging', why: 'WHY-LOW', fix: 'FIX-LOW', first_action: 'ACT-LOW' });
  const hi = a({ ...base, id: 'A-2', sources: ['ai:logic'], severity: 'critical', title: 'Orders built from raw SQL', why: 'WHY-HIGH', fix: 'FIX-HIGH', first_action: 'ACT-HIGH' });
  for (const order of [[lo, hi], [hi, lo]]) {
    const out = mergeFindings(order.map((x) => ({ ...x })));
    assert.equal(out.length, 1);
    const e = out[0]!;
    assert.deepEqual([e.title, e.why, e.fix, e.first_action, e.severity], ['Orders built from raw SQL', 'WHY-HIGH', 'FIX-HIGH', 'ACT-HIGH', 'critical']);
  }
});
test('a merged entry whose leader lacks why and first action does not borrow them from a weaker member', () => {
  const base = { file: 'm.sql', line: 10, class: 'database', check: 'ai.x.a', resource: 'public.orders' };
  const hi = a({ ...base, id: 'A-2', sources: ['ai:logic'], severity: 'critical', title: 'Orders built from raw SQL', fix: 'FIX-HIGH' });
  const lo = a({ ...base, id: 'A-1', sources: ['ai:access'], severity: 'low', title: 'Orders lack paging', why: 'WHY-LOW', fix: 'FIX-LOW', first_action: 'ACT-LOW', who_acts: 'WHO-LOW' as never });
  const e = mergeFindings([lo, hi])[0]!;
  assert.deepEqual([e.title, e.fix, e.why, e.first_action, e.who_acts], ['Orders built from raw SQL', 'FIX-HIGH', undefined, undefined, undefined]);
});
test('the lead may be the later copy: the entry stands at its place and the other copy stays whole in merged_from, in both orders', () => {
  const base = { class: 'database', check: 'ai.x.a', resource: 'public.orders', file: 'm.sql' };
  const lo = a({ ...base, id: 'A-1', sources: ['ai:access'], line: 10, severity: 'low', title: 'Orders lack paging', fix: '' });
  const hi = a({ ...base, id: 'A-2', sources: ['ai:logic'], line: 30, severity: 'critical', title: 'Orders built from raw SQL', fix: '' });
  for (const order of [[lo, hi], [hi, lo]]) {
    const e = mergeFindings(order.map((x) => ({ ...x })))[0]!;
    assert.deepEqual([e.id, e.title, e.line, e.fix], ['A-2', 'Orders built from raw SQL', 30, '']);
    assert.deepEqual((e.merged_from ?? []).map((x) => [x.title, x.line]), [['Orders lack paging', 10]]);
  }
});
test('when the lead is the later copy the entry is the lead whole: class, check and resource come with its id, place and text', () => {
  const lo = a({ id: 'A-1', sources: ['ai:access'], class: 'logic', check: 'ai.x.paging', resource: 'public.orders', file: 'm.sql', line: 10, severity: 'low', title: 'Orders lack paging' });
  const hi = a({ id: 'A-2', sources: ['ai:logic'], class: 'logic', check: 'ai.x.sql', resource: 'public.orders', file: 'm.sql', line: 11, severity: 'critical', title: 'Orders built from raw SQL' });
  for (const order of [[lo, hi], [hi, lo]]) {
    const e = mergeFindings(order.map((x) => ({ ...x })))[0]!;
    assert.deepEqual([e.id, e.check, e.title], ['A-2', 'ai.x.sql', 'Orders built from raw SQL']);
  }
});
test('a lead that already carries merged_from keeps those copies when it is merged again', () => {
  const old = a({ id: 'OLD-1', sources: ['ai:flows'], check: 'ai.x.a', resource: 'public.orders', file: 'm.sql', line: 12, severity: 'low', title: 'Older copy' });
  const hi = a({ id: 'A-2', sources: ['ai:logic'], check: 'ai.x.a', resource: 'public.orders', file: 'm.sql', line: 10, severity: 'critical', title: 'Orders built from raw SQL', merged_from: [old] });
  const lo = a({ id: 'A-1', sources: ['ai:access'], check: 'ai.x.a', resource: 'public.orders', file: 'm.sql', line: 11, severity: 'low', title: 'Orders lack paging' });
  for (const order of [[lo, hi], [hi, lo]]) {
    const e = mergeFindings(order.map((x) => ({ ...x })))[0]!;
    assert.equal(e.id, 'A-2');
    assert.deepEqual((e.merged_from ?? []).map((x) => x.id).sort(), ['A-1', 'OLD-1']);
  }
});
test('a carried finding keeps its check and resource when a stronger lead takes the entry, and an overlapping old copy is listed once', () => {
  const carried = a({ id: 'S-001', sid: 'S-001', anchor: 'anchor-text', sources: ['ai:access'], check: 'ai.x.a', resource: 'one', class: 'database', file: 'm.sql', line: 10, severity: 'low', title: 'Carried' });
  const lead = a({ id: 'A-2', sources: ['ai:logic'], check: 'ai.y.b', resource: 'two', class: 'logic', file: 'm.sql', line: 11, severity: 'critical', title: 'Stronger', same_as: 'S-001', merged_from: [{ ...carried }] });
  const e = mergeFindings([{ ...carried }, { ...lead }])[0]!;
  assert.deepEqual([e.title, e.check, e.resource, e.class], ['Stronger', 'ai.x.a', 'one', 'database']);
  assert.deepEqual([e.id, ...(e.merged_from ?? []).map((x) => x.id)], ['S-001', 'A-2']);
});
test('the store key of a merged entry is the same in both orders and across files, and a carried finding keeps its id and sid', () => {
  const carried = a({ id: 'S-001', sid: 'S-001', anchor: 'anchor-text', sources: ['ai:access'], check: 'ai.x.a', check_version: '2', resource: 'one', class: 'database', file: 'old.ts', line: 10, severity: 'low', title: 'Carried' });
  const strong = a({ id: 'A-2', sources: ['ai:logic'], check: 'ai.x.a', resource: 'one', class: 'logic', file: 'new.ts', line: 11, severity: 'critical', title: 'Stronger', evidence: 'strong evidence' });
  const plain = a({ id: 'A-3', sources: ['ai:flows'], check: 'ai.x.a', resource: 'one', class: 'database', file: 'old.ts', line: 12, severity: 'low', title: 'Unversioned copy', evidence: 'plain evidence' });
  const key = (e: Raw): string => `${canonicalBase(e, e.check_version)}|${e.file}`;
  const keys = new Set<string>();
  for (const order of [[carried, strong, plain], [plain, strong, carried], [strong, plain, carried]]) {
    const out = mergeFindings(order.map((x) => ({ ...x })));
    assert.equal(out.length, 1);
    const e = out[0]!;
    assert.deepEqual([e.id, e.sid, e.title, e.severity], ['S-001', 'S-001', 'Stronger', 'critical']);
    keys.add(key(e));
  }
  assert.equal(keys.size, 1, [...keys].join(' ; '));
  assert.equal([...keys][0], `${canonicalBase({ check: 'ai.x.a', resource: 'one', anchor: 'anchor-text' }, '2')}|old.ts`);
});
test('the earliest stored copy is chosen by the number in its sid, in both orders (S-999 before S-1000)', () => {
  const base = { check: 'ai.x.a', resource: 'one', class: 'database', line: 10, severity: 'low' as const, title: 'Copy' };
  const s999 = a({ ...base, id: 'S-999', sid: 'S-999', anchor: 'anchor-999', file: 'a.ts', sources: ['ai:access'] });
  const s1000 = a({ ...base, id: 'S-1000', sid: 'S-1000', anchor: 'anchor-1000', file: 'b.ts', sources: ['ai:logic'], severity: 'critical' });
  for (const order of [[s999, s1000], [s1000, s999]]) {
    const e = mergeFindings(order.map((x) => ({ ...x })))[0]!;
    assert.deepEqual([e.id, e.sid, e.file, e.anchor], ['S-999', 'S-999', 'a.ts', 'anchor-999']);
  }
});
test('a claims copy without claim_id never lends identity; one with claim_id lends all of it', () => {
  const lead = a({ id: 'A-2', anchor: 'lead-anchor', sources: ['ai:logic'], check: 'ai.x.a', resource: 'one', class: 'database', file: 'src/a.ts', line: 4, severity: 'critical', title: 'Lead' });
  const claim = (extra: Raw) => a({ id: 'CL-1', class: 'claims', anchor: 'claim-anchor', sources: ['ai:claims'], check: 'ai.x.a', resource: 'one', file: 'README.md', line: 3, severity: 'low', title: 'Claim', ...extra });
  for (const order of [0, 1]) {
    const pair = (c: Raw) => (order ? [lead, c] : [c, lead]).map((x) => ({ ...x }));
    const without = mergeFindings(pair(claim({})))[0]!;
    assert.deepEqual([without.id, without.file, without.anchor, without.class, without.title], ['A-2', 'src/a.ts', 'lead-anchor', 'database', 'Lead']);
    const withId = mergeFindings(pair(claim({ claim_id: 'cl1' })))[0]!;
    assert.deepEqual([withId.id, withId.file, withId.anchor, withId.class, withId.title], ['CL-1', 'README.md', 'claim-anchor', 'claims', 'Lead']);
  }
});
test('the anchor is the identity member\'s own evidence: a lower finding\'s evidence never sets the lead\'s anchor, in both orders', () => {
  const base = { check: 'ai.x.a', resource: 'one', class: 'database', file: 'm.sql' };
  const lead = a({ ...base, id: 'A-2', sources: ['ai:logic'], line: 10, severity: 'critical', title: 'Lead', evidence: 'z lead evidence' });
  const low = a({ ...base, id: 'A-1', sources: ['ai:access'], line: 11, severity: 'low', title: 'Low', evidence: 'a other evidence' });
  for (const order of [[lead, low], [low, lead]]) {
    const e = mergeFindings(order.map((x) => ({ ...x })))[0]!;
    assert.deepEqual([e.title, e.anchor], ['Lead', 'z lead evidence']);
  }
});
test('the lead is chosen the same way in every input order, also between equal members', () => {
  const base = { check: 'ai.x.a', resource: 'one', class: 'database', file: 'm.sql', severity: 'high' as const };
  const p = a({ ...base, id: 'A-1', sources: ['ai:access'], line: 10, title: 'Aaaa bbbb', evidence: 'ev p' });
  const q = a({ ...base, id: 'A-2', sources: ['ai:logic'], line: 12, title: 'Cccc dddd', evidence: 'ev q' });
  const s1 = f({ id: 'S-1', check: 'ai.x.a', resource: 'one', sources: ['scan:x.y'], class: 'database', file: 'm.sql', line: 11, severity: 'low', title: 'Scan one', evidence: 'ev s1' });
  const s2 = f({ id: 'S-2', check: 'ai.x.a', resource: 'one', sources: ['scan:x.y'], class: 'database', file: 'm.sql', line: 13, severity: 'low', title: 'Scan two', evidence: 'ev s2' });
  const out = (list: Raw[]) => { const e = mergeFindings(list.map((x) => ({ ...x })))[0]!; return [e.id, e.title, e.anchor, e.line]; };
  assert.deepEqual(out([p, q]), out([q, p]));
  assert.deepEqual(out([s1, s2, p]), out([p, s2, s1]));
});
test('a lead with empty evidence keeps its empty anchor; a lower finding never lends one', () => {
  const base = { check: 'ai.x.a', resource: 'one', class: 'database', file: 'm.sql' };
  const lead = a({ ...base, id: 'A-2', sources: ['ai:logic'], line: 10, severity: 'high', title: 'Lead', evidence: '' });
  const low = a({ ...base, id: 'A-1', sources: ['ai:access'], line: 11, severity: 'low', title: 'Low', evidence: 'other' });
  for (const order of [[lead, low], [low, lead]]) assert.deepEqual([mergeFindings(order.map((x) => ({ ...x })))[0]!.title, mergeFindings(order.map((x) => ({ ...x })))[0]!.anchor], ['Lead', '']);
});
test('identity picks between tied stored copies and tied claim copies the same way in both orders', () => {
  const base = { check: 'ai.x.a', resource: 'one', class: 'database', file: 'm.sql', severity: 'low' as const };
  const s1 = a({ ...base, id: 'A-1', sid: 'S-001', anchor: 'one', evidence: 'e1', line: 10, sources: ['ai:access'] });
  const s2 = a({ ...base, id: 'A-2', sid: 'S-001', anchor: 'two', evidence: 'e2', line: 11, sources: ['ai:logic'] });
  const c = (id: string, anchor: string, line: number) => a({ ...base, id, class: 'claims', claim_id: 'cl1', anchor, evidence: anchor, line, sources: ['ai:claims'] });
  for (const [x, y] of [[s1, s2], [c('CL-a', 'one', 3), c('CL-b', 'two', 4)]] as const) {
    const out = (list: Raw[]) => { const e = mergeFindings(list.map((g) => ({ ...g })))[0]!; return [e.id, e.anchor]; };
    assert.deepEqual(out([x, y]), out([y, x]));
  }
});
test('otherwise identical tied copies differing only in anchor pick the same identity in both orders, and a lone copy keeps its supplied anchor', () => {
  const base = { check: 'ai.x.a', resource: 'one', class: 'claims', claim_id: 'cl1', file: 'm.sql', line: 3, severity: 'low' as const, evidence: 'same', id: 'CL-1', sources: ['ai:claims'] };
  const x = a({ ...base, anchor: 'one' });
  const y = a({ ...base, anchor: 'two' });
  assert.equal(mergeFindings([x, y].map((g) => ({ ...g })))[0]!.anchor, mergeFindings([y, x].map((g) => ({ ...g })))[0]!.anchor);
  const lone = a({ id: 'A-1', sources: ['ai:access'], check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 3, anchor: 'stable', evidence: 'changed' });
  assert.equal(mergeFindings([lone])[0]!.anchor, 'stable');
});
test('identity order is plain code-unit order: canonically equal but different strings are never tied, in both orders', () => {
  const composed = '\u00e9'; const decomposed = 'e\u0301';
  assert.notEqual(compareExact(composed, decomposed), 0);
  assert.equal(compareExact(composed, decomposed), -compareExact(decomposed, composed));
  assert.equal(compareExact('same', 'same'), 0);
  const base = { check: 'ai.x.a', resource: 'one', class: 'claims', claim_id: 'cl1', file: 'm.sql', line: 3, severity: 'low' as const, evidence: 'same', id: 'CL-1', sources: ['ai:claims'] };
  const x = a({ ...base, anchor: composed });
  const y = a({ ...base, anchor: decomposed });
  assert.equal(mergeFindings([x, y].map((g) => ({ ...g })))[0]!.anchor, mergeFindings([y, x].map((g) => ({ ...g })))[0]!.anchor);
});
test('near AI findings stay apart without a shared noun, beyond 5 lines, in another file or class, or on different tables', () => {
  const base = { file: 'm.sql', line: 10, class: 'database', check: 'ai.x.a', title: 'Card stored', resource: 'public.orders' };
  const sep = (o: Raw) => { assert.equal(mergeFindings([a(base), a({ ...base, id: 'A-2', check: 'ai.y.b', ...o })]).length, 2, JSON.stringify(o)); };
  sep({ title: 'Logs leak tokens', resource: 'logger' });
  sep({ line: 17 });
  sep({ file: 'other.sql' });
  sep({ class: 'auth', title: 'Logs leak tokens', resource: 'logger' });
  sep({ title: 'Card stored', resource: 'public.cards' });
  assert.equal(mergeFindings([a(base), a({ ...base, id: 'A-2', check: 'ai.y.b', line: 15, title: 'Card data kept', resource: 'orders' })]).length, 1);
});
test('two scan findings are never merged by closeness', () => {
  const s = (o: Raw) => f({ class: 'database', file: 'm.sql', title: 'policy', ...o });
  assert.equal(mergeFindings([s({ line: 9, check: 'db.policy_true_hint', resource: 'public.messages' }), s({ id: 'S-2', line: 12, resource: 'public.orders' })]).length, 2);
});

// ---- 4/5. calibration
test('unauthenticated-by-design routes are capped at medium', () => {
  const svc = "import { createClient } from '@supabase/supabase-js';\nconst c = createClient(u, process.env.SUPABASE_SERVICE_ROLE_KEY);\nexport async function POST(r) { await c.from('t').insert({}); return Response.json({}); }\n";
  const r = run({ 'package.json': JSON.stringify({ name: 'x', dependencies: { next: '14', '@supabase/supabase-js': '2' } }), 'app/api/password-reset/route.ts': svc, 'app/api/signup/route.ts': svc, 'app/api/health/route.ts': svc, 'app/api/orders/route.ts': svc });
  const by = Object.fromEntries(of(r, 'auth.service_role_no_identity').map((x: Raw) => [x.resource, x.severity]));
  assert.equal(by['/api/orders'], 'critical');
  for (const p of ['/api/password-reset', '/api/signup', '/api/health']) assert.ok(['low', 'medium'].includes(by[p]), p);
});
test('using (true) on catalogue tables is at most low; private tables stay medium', () => {
  const sql = (t: Raw, cols: Raw) => `create table public.${t} (id uuid primary key, ${cols});\nalter table public.${t} enable row level security;\ncreate policy "read" on public.${t} for select using (true);\n`;
  const r = run({ 'package.json': PKG, 'supabase/migrations/0001.sql': sql('subscription_plans', 'name text, price int, description text') + sql('messages', 'body text, user_id uuid') });
  const by = Object.fromEntries(of(r, 'db.policy_true_hint').map((x: Raw) => [x.resource, x.severity]));
  assert.equal(by['public.subscription_plans'], 'low');
  assert.equal(by['public.messages'], 'medium');
});
test('test keys in example files and fixtures are at most low', () => {
  const k = 'sk_' + 'test_' + 'abcdefghijklmnop1234';
  const r = run({ 'package.json': PKG, '.env.example': `STRIPE=${k}\n`, 'fixtures/cfg.js': `export const k = "${k}";\n` });
  assert.ok(r.scan.findings.every((x) => x.severity === 'low'));
});

// ---- 6. history
test('git history: two different keys of the same type in two commits are both reported', () => {
  const dir = proj({ 'a.js': 'x' });
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')));
  const g = (...x: Raw[]) => execFileSync('git', ['-c', 'core.fsmonitor=false', '-c', 'user.name=t', '-c', 'user.email=t@users.noreply.github.com', ...x], { cwd: dir, env, stdio: 'pipe' }).toString();
  g('init', '-q');
  const key = (s: Raw) => 'sk_' + 'live_' + s;
  fs.writeFileSync(path.join(dir, '.env'), `STRIPE=${key('aaaa1111bbbb2222cccc3333')}\n`); g('add', '-f', '.'); g('commit', '-qm', 'one');
  fs.writeFileSync(path.join(dir, '.env'), `STRIPE=${key('dddd4444eeee5555ffff6666')}\n`); g('add', '-f', '.'); g('commit', '-qm', 'two');
  fs.rmSync(path.join(dir, '.env')); g('add', '-A'); g('commit', '-qm', 'rm');
  const r = scan(dir, { audit: false, history: true });
  const h = of(r, 'secrets.key_in_history');
  assert.equal(h.length, 2);
  assert.equal(new Set(h.map((x: Raw) => x.resource)).size, 2);
  assert.equal(mergeFindings(h).length, 2);
  assert.ok(!JSON.stringify(r.scan).includes('aaaa1111bbbb2222cccc3333'));
});

// ---- prompts
for (const pass of ['access', 'money-data', 'flows', 'claims']) {
  test(`agents/${pass}.md names owners and the same_as rule`, () => {
    const t = fs.readFileSync(path.join(ROOT, `agents/${pass}.md`), 'utf8');
    assert.match(t, /access owns auth and database, money-data owns payments, cards, webhooks and deletion, flows owns user journeys, claims owns promises/);
    assert.match(t, /Never report a problem another pass owns/);
    assert.match(t, /whenever you repeat a scan finding, set `same_as`/i);
  });
}
test('access pass prompt asks should-this-be-public and the coverage checks', () => {
  const t = fs.readFileSync(path.join(ROOT, 'agents/access.md'), 'utf8');
  assert.match(t, /should this be public\?/i);
  assert.match(t, /password reset request, signup, login, magic link, public webhooks with verification, health/);
  assert.match(t, /every update and delete policy needs both ownership and role/i);
  assert.match(t, /every security definer function must check auth\.uid\(\) or a role inside, and set search_path/i);
});
test('claims pass prompt treats access-control promises as claims and uptime, SLA, certification as cannot_tell', () => {
  const t = fs.readFileSync(path.join(ROOT, 'agents/claims.md'), 'utf8');
  assert.match(t, /RLS on every table/);
  assert.match(t, /against all migrations/);
  assert.match(t, /uptime, SLAs and certifications.*always `cannot_tell`.*never `kept` or `broken`/s);
});
