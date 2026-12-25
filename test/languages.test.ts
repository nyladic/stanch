import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { scan } from '../src/scan.js';
import { isCode } from '../src/context.js';
import { escapeRegExp } from '../src/text.js';
import { repo, scanFx, find, type Raw } from './helpers.js';
import { tempDir } from './helpers.js';

const mapOf = (res: Raw): Raw => res.map;
const planOf = (res: Raw): Raw => res.map.scopePlan;
const run = (files: Record<string, string>, opts: Raw = {}): Raw => scan(repo(files), { audit: false, history: false, ...opts });
const win = process.platform === 'win32' && 'the fake scanner is a shebang script, which Windows cannot run';

// ---- L: languages are read as code, excluded dirs stay excluded

const LANG_FILES = ['app.py', 'main.go', 'Pay.java', 'Session.kt', 'Admin.cs', 'login.php', 'billing.rb', 'secret.rs', 'Login.swift', 'auth_repo.dart', 'auth.ex', 'Payments.scala', 'run.c', 'admin.cpp', 'src/login.ts'];

test('languages: every common language\'s source is read as code and listed in scope', () => {
  const res = scanFx('lang-all');
  for (const rel of LANG_FILES) {
    assert.ok(res.scan.scope.includes(rel), `${rel} is in scope`);
    assert.ok(isCode(rel), `${rel} is read as code`);
  }
  for (const rel of ['a.kts', 'a.exs', 'a.sc', 'a.cc', 'a.cxx', 'a.h', 'a.hh', 'a.hpp']) assert.ok(isCode(rel), `${rel} is read as code`);
  assert.ok(!isCode('photo.heic') && !isCode('notes.txt'));
});

test('languages: vendored, generated and build output stay excluded and are listed', () => {
  const real = ['src/Real.java', 'docs/target/Keep.java', 'deps/Keep.ex', 'bin/Tool.cs', 'main.go'];
  const gone = ['ios/Pods/Alamofire/A.swift', '.dart_tool/x.dart', '_build/dev/lib/x.ex', '.build/checkouts/x.swift', 'DerivedData/x.swift', 'android/.gradle/cache.kt',
    'rust/target/debug/build.rs', 'java/target/classes/A.java', 'ex/deps/jason/lib/j.ex', 'net/obj/Debug/x.cs', 'net/bin/Debug/y.cs',
    'api/user.pb.go', 'gen/x_pb2.py', 'gen/x_pb2_grpc.py', 'lib/m.g.dart', 'lib/m.freezed.dart', 'Views/Form.Designer.cs'];
  const files: Record<string, string> = { 'rust/Cargo.toml': '[package]\n', 'java/pom.xml': '<project/>\n', 'ex/mix.exs': 'defmodule M do end\n', 'net/App.csproj': '<Project/>\n' };
  for (const rel of [...real, ...gone]) files[rel] = 'x = 1\n';
  const res = run(files);
  for (const rel of real) assert.ok(res.scan.scope.includes(rel), `${rel} must be read`);
  for (const rel of gone) assert.ok(!res.scan.scope.includes(rel), `${rel} must be excluded`);
  const listed = res.scan.excluded.map((e: Raw) => e.path).join('\n');
  for (const dir of ['ios/Pods/', '.dart_tool/', '_build/', '.build/', 'DerivedData/', 'rust/target/', 'java/target/', 'ex/deps/', 'net/obj/', 'net/bin/']) assert.ok(listed.includes(dir), `${dir} is listed as not checked`);
  for (const rel of ['api/user.pb.go', 'gen/x_pb2.py', 'lib/m.g.dart', 'Views/Form.Designer.cs']) assert.ok(res.scan.excluded.some((e: Raw) => e.path === rel && e.why === 'generated or vendored'), `${rel} is listed`);
});

// ---- E: entry points per framework

const EXPECT: [string, string, string, string][] = [
  ['py/fastapi_app.py', 'FastAPI', '/health', 'none-seen'], ['py/fastapi_app.py', 'FastAPI', '/admin/users', 'seen'],
  ['py/flask_app.py', 'Flask', '/hello', 'none-seen'], ['py/flask_app.py', 'Flask', '/account', 'seen'],
  ['py/urls.py', 'Django', 'about/', 'none-seen'], ['py/urls.py', 'Django', 'billing/', 'seen'],
  ['go/nethttp.go', 'Go net/http', '/ping', 'none-seen'], ['go/nethttp.go', 'Go net/http', '/admin', 'seen'],
  ['go/gin.go', 'gin', '/status', 'none-seen'], ['go/gin.go', 'gin', '/orders', 'seen'],
  ['go/echo.go', 'echo', '/open', 'none-seen'], ['go/echo.go', 'echo', '/users/:id', 'seen'],
  ['go/chi.go', 'chi', '/news', 'none-seen'], ['go/chi.go', 'chi', '/pay', 'seen'],
  ['rb/config/routes.rb', 'Rails', '/about', 'none-seen'],
  ['rb/app/controllers/orders_controller.rb', 'Rails', 'OrdersController', 'seen'], ['rb/app/controllers/pages_controller.rb', 'Rails', 'PagesController', 'none-seen'],
  ['php/routes/web.php', 'Laravel', '/pricing', 'none-seen'], ['php/routes/web.php', 'Laravel', '/invoices', 'seen'],
  ['java/OrderController.java', 'Spring', '/catalog', 'none-seen'], ['java/OrderController.java', 'Spring', '/orders/{id}', 'seen'],
  ['kt/Routes.kt', 'Ktor', '/public', 'none-seen'], ['kt/Routes.kt', 'Ktor', '/private', 'seen'],
  ['cs/Program.cs', 'ASP.NET', '/ping', 'none-seen'], ['cs/Program.cs', 'ASP.NET', '/charge', 'seen'],
  ['rs/axum_app.rs', 'axum', '/open', 'none-seen'], ['rs/axum_app.rs', 'axum', '/me', 'seen'],
  ['rs/actix_app.rs', 'actix', '/hello', 'none-seen'], ['rs/actix_app.rs', 'actix', '/secure', 'seen'],
  ['ex/lib/app_web/router.ex', 'Phoenix', '/', 'none-seen'], ['ex/lib/app_web/router.ex', 'Phoenix', '/settings', 'seen'],
  ['swift/routes.swift', 'Vapor', 'hello', 'none-seen'], ['swift/routes.swift', 'Vapor', 'orders', 'seen'],
  ['js/server.js', 'Express', '/open', 'none-seen'], ['js/server.js', 'Express', '/pay', 'seen'],
];

test('entrypoints: each framework\'s route is found with its auth marker state', () => {
  const entries: Raw[] = mapOf(scanFx('lang-entries')).entryPoints ?? [];
  assert.ok(Array.isArray(entries) && entries.length > 0, 'map.json has entryPoints');
  for (const [file, framework, route, auth] of EXPECT) {
    const hit = entries.find((e) => e.file === file && e.route === route);
    assert.ok(hit, `${file} ${route} is an entry point`);
    assert.equal(hit.framework, framework, `${file} ${route} framework`);
    assert.equal(hit.guard, auth, `${file} ${route} guard`);
    assert.ok(Number.isInteger(hit.line) && hit.line > 0 && typeof hit.language === 'string');
  }
  assert.equal(new Set(EXPECT.map((e) => e[1])).size, 17, 'seventeen frameworks are covered');
  assert.ok(entries.every((e) => e.file !== 'rb/config/routes.rb' || e.guard === 'none-seen'));
});

test('entrypoints: pathological lines do not slow the scan and match nothing', () => {
  const long = (s: string) => s.repeat(20000);
  const t = Date.now();
  const res = run({ 'a.py': `from fastapi import FastAPI\n${long('@app.get(')}\n`, 'routes/web.php': `<?php\n${long('Route::get(')}\n`, 'b.go': `import "net/http"\n${long('http.HandleFunc(')}\n`, 'c.rs': `use axum;\n${long('.route(')}\n`, 'config/routes.rb': long('get ') });
  assert.ok(Date.now() - t < 5000, `took ${Date.now() - t} ms`);
  assert.ok(['done', 'partial'].includes(res.scan.status));
  assert.ok(Array.isArray(mapOf(res).entryPoints), 'entryPoints is a list even when nothing matched');
});

// ---- plan

const PLAN_FILES: Record<string, string> = {
  'api/app.py': 'from fastapi import FastAPI\napp = FastAPI()\n\n@app.get("/items")\ndef items():\n    return []\n',
  'cmd/server/main.go': 'package main\n\nimport "net/http"\n\nfunc main() {\n\thttp.HandleFunc("/ping", ping)\n}\n',
  'config/routes.rb': 'Rails.application.routes.draw do\n  get "/about", to: "pages#about"\nend\n',
  'internal/authz/check.go': 'package authz\n\n// authorization check for sessions\nfunc Allowed(role string) bool { return role == "admin" }\n',
  'internal/calc/add.go': 'package calc\n\nfunc Add(a, b int) int { return a + b }\n',
};

test('plan: a FastAPI, Go and Rails handler reaches the access pass in a full plan', () => {
  const sp = planOf(run(PLAN_FILES));
  const access: string[] = sp.passes.access.files;
  for (const rel of ['api/app.py', 'cmd/server/main.go', 'config/routes.rb']) assert.ok(access.includes(rel), `${rel} in access`);
  assert.ok(access.indexOf('config/routes.rb') < access.indexOf('internal/authz/check.go') || !access.includes('internal/authz/check.go'), 'entry points come before auth-word files');
  assert.ok(sp.passes.access.shards.length >= 1);
});

test('plan: light mode ranks entry points, then auth-word files, in any language', () => {
  const sp = planOf(run(PLAN_FILES, { light: true }));
  const access: string[] = sp.passes.access.files;
  assert.deepEqual(access, ['api/app.py', 'cmd/server/main.go', 'config/routes.rb', 'internal/authz/check.go']);
  assert.ok(sp.passes.general.files.includes('internal/authz/check.go'));
  assert.ok(!sp.passes.general.files.includes('internal/calc/add.go'));
});

test('plan: a file that cannot be ranked is listed in notRead with a reason', () => {
  const files: Record<string, string> = { ...PLAN_FILES, 'internal/calc/add_test.go': 'package calc\n\nfunc TestAdd() {}\n' };
  const full = planOf(run(files, { light: true }));
  const reasons = new Map<string, string>((full.notRead ?? []).map((n: Raw) => [n.file, n.why]));
  assert.match(reasons.get('internal/calc/add.go') ?? '', /no entry point or risk word/);
  assert.match(reasons.get('internal/calc/add_test.go') ?? '', /test file/);
  assert.ok(!reasons.has('api/app.py'));
  const many: Record<string, string> = {};
  for (let i = 0; i < 30; i++) many[`h/h${String(i).padStart(2, '0')}.go`] = `package h\n\nimport "net/http"\n\nfunc init() { http.HandleFunc("/p${i}", p) }\n`;
  const light = planOf(run(many, { light: true }));
  assert.equal(light.passes.access.files.length, 25);
  assert.equal((light.notRead ?? []).filter((n: Raw) => /light-check cut/.test(n.why)).length >= 5, true);
});

test('plan: outside a deep-rule stack a full plan reads every reviewable source file, so none is silently left out', () => {
  const full = planOf(scanFx('lang-all'));
  for (const rel of ['util.go', 'add.rs']) assert.ok(full.passes.general.files.includes(rel), `${rel} in the full general pass`);
  assert.deepEqual((full.notRead ?? []).filter((n: Raw) => n.why !== 'test file'), []);
  const light = planOf(scanFx('lang-all', { light: true }));
  assert.ok((light.notRead ?? []).some((n: Raw) => n.file === 'util.go' && /no entry point or risk word/.test(n.why)), 'light mode still lists it');
  const next = planOf(run({ 'package.json': '{"dependencies":{"next":"14.0.0","@supabase/supabase-js":"2"}}', 'misc/plain.ts': 'export const y = 2;\n' }));
  assert.ok(!next.passes.general.files.includes('misc/plain.ts'), 'a Next.js plan keeps its ranking');
});

test('plan: general pass lists files of every reviewable language', () => {
  const g: string[] = planOf(scanFx('lang-all')).passes.general.files;
  for (const rel of LANG_FILES.filter((x) => x !== 'src/login.ts')) assert.ok(g.includes(rel), `${rel} in general`);
  const unread: Raw[] = planOf(scanFx('lang-all', { light: true })).notRead ?? [];
  assert.ok(unread.some((n) => n.file === 'util.go') && unread.some((n) => n.file === 'add.rs'));
  assert.ok(!unread.some((n) => n.file === 'README.md'), 'a markdown note is not source');
});

test('plan: a Next.js plan is unchanged by the new ranking', () => {
  const files: Record<string, string> = {
    'package.json': '{"dependencies":{"next":"14.0.0","@supabase/supabase-js":"2"}}',
    'app/api/a/route.ts': 'export async function GET(){ return Response.json({}) }\n',
    'lib/pay.ts': 'export const refund = () => stripe.refunds.create({});\n',
    'components/c.tsx': "'use client'\nimport { supabase } from '../lib/sb';\nexport const C = () => { supabase.from('a').select(); return null };\n",
    'misc/plain.ts': 'export const y = 2;\n',
  };
  const sp = planOf(run(files));
  assert.deepEqual(sp.passes.access.files, ['app/api/a/route.ts', 'components/c.tsx']);
  assert.deepEqual(sp.passes['money-data'].files, ['lib/pay.ts']);
  assert.deepEqual(sp.passes.general.files, ['app/api/a/route.ts', 'components/c.tsx', 'lib/pay.ts']);
  const light = planOf(run(files, { light: true }));
  assert.deepEqual(light.passes.general.files, ['app/api/a/route.ts', 'lib/pay.ts']);
});

// ---- D: advisories

function fakeBin(name: string, body: string): string {
  const bin = path.join(tempDir('f'), `${name}-${process.pid}-${Math.random().toString(36).slice(2)}.js`);
  fs.writeFileSync(bin, `#!/usr/bin/env node\n${body}`);
  fs.chmodSync(bin, 0o755);
  return bin;
}
function recordingOsv(): { bin: string; calls: () => string[] } {
  const log = path.join(tempDir('f'), `osv-calls-${process.pid}-${Math.random().toString(36).slice(2)}.txt`);
  const bin = fakeBin('fake-osv', `const fs = require('fs');
if (process.argv[2] === '--version') { console.log('osv-scanner 2'); process.exit(0); }
const i = process.argv.findIndex((a) => a === '-L' || a === '--lockfile');
fs.appendFileSync(${JSON.stringify(log)}, process.argv[i + 1] + '\\n');
console.log(JSON.stringify({ results: [] }));
`);
  return { bin, calls: () => (fs.existsSync(log) ? fs.readFileSync(log, 'utf8').split('\n').filter(Boolean).sort() : []) };
}
const NO_NPM = { audit: true, history: false, npmBin: '/nonexistent/npm' };

test('deps: osv-scanner is asked for go.mod and never for go.sum', { skip: win }, () => {
  const osv = recordingOsv();
  scan(repo({ 'main.go': 'package main\n', 'go.mod': 'module x\n\ngo 1.22\n', 'go.sum': 'a b c\n' }), { ...NO_NPM, osvBin: osv.bin });
  assert.deepEqual(osv.calls(), ['go.mod']);
});

test('deps: every documented non-npm manifest is passed to osv-scanner', { skip: win }, () => {
  const manifests = ['requirements.txt', 'poetry.lock', 'Pipfile.lock', 'pdm.lock', 'pylock.toml', 'uv.lock', 'Cargo.lock', 'Gemfile.lock', 'composer.lock', 'pom.xml', 'gradle.lockfile', 'packages.lock.json', 'packages.config', 'pubspec.lock', 'mix.lock', 'conan.lock', 'bun.lock', 'go.mod'];
  const osv = recordingOsv();
  const files: Record<string, string> = {};
  for (const m of manifests) files[`sub/${m}`] = 'x\n';
  scan(repo(files), { ...NO_NPM, osvBin: osv.bin });
  assert.deepEqual(osv.calls(), manifests.map((m) => `sub/${m}`).sort());
});

test('deps: Package.resolved and Podfile.lock are reported not checked when Trivy is absent', { skip: win }, () => {
  const osv = recordingOsv();
  const res = scan(repo({ 'App.swift': 'import Foundation\n', 'Package.resolved': '{}\n', 'ios/Podfile.lock': 'PODS:\n' }), { ...NO_NPM, osvBin: osv.bin, trivyBin: '/nonexistent/trivy' });
  assert.deepEqual(osv.calls(), []);
  const why = res.scan.notRun.filter((n: Raw) => n.check === 'config.dependency_advisory').map((n: Raw) => n.why).join('\n');
  assert.match(why, /Package\.resolved: not checked: osv-scanner cannot read it and Trivy is not installed/);
  assert.match(why, /ios\/Podfile\.lock: not checked: osv-scanner cannot read it and Trivy is not installed/);
  assert.equal(res.scan.tools['trivy'], 'not installed');
});

test('deps: Trivy reads Package.resolved and Podfile.lock when it is present', { skip: win }, () => {
  const osv = recordingOsv();
  const trivy = fakeBin('fake-trivy', `if (process.argv[2] === '--version') { console.log('Version: 0.60.0'); process.exit(0); }
const target = process.argv[process.argv.length - 1];
console.log(JSON.stringify({ Results: [{ Target: target, Vulnerabilities: [{ VulnerabilityID: 'CVE-2099-0001', PkgName: 'alamofire', InstalledVersion: '5.0.0', Severity: 'HIGH' }, { VulnerabilityID: 'CVE-2099-0002', PkgName: 'alamofire', InstalledVersion: '5.0.0', Severity: 'LOW' }] }] }));
`);
  const res = scan(repo({ 'Package.resolved': '{}\n', 'ios/Podfile.lock': 'PODS:\n' }), { ...NO_NPM, osvBin: osv.bin, trivyBin: trivy });
  const hits = find(res, 'config.dependency_advisory');
  assert.deepEqual(hits.map((h) => h.file).sort(), ['Package.resolved', 'ios/Podfile.lock']);
  assert.ok(hits.every((h) => h.resource === 'alamofire' && h.severity === 'high' && h.evidence.includes('CVE-2099-0001')));
  assert.equal(res.scan.tools['trivy'], 'ran');
  assert.deepEqual(res.scan.notRun.filter((n: Raw) => n.check === 'config.dependency_advisory'), []);
});

test('deps: a Python project with only requirements.txt is not "not applicable"', { skip: win }, () => {
  const osv = recordingOsv();
  const res = scan(repo({ 'app.py': 'import flask\n', 'requirements.txt': 'flask==0.12\n' }), { ...NO_NPM, osvBin: osv.bin });
  assert.deepEqual(osv.calls(), ['requirements.txt']);
  assert.deepEqual(res.scan.notApplicable.filter((n: Raw) => n.check === 'config.dependency_advisory'), []);
});

test('deps: a package with one advisory says "advisory", not "advisories"', { skip: win }, () => {
  const bin = fakeBin('fake-osv1', `if (process.argv[2] === '--version') { console.log('osv-scanner 2'); process.exit(0); }
console.log(JSON.stringify({ results: [{ packages: [{ package: { name: 'http', version: '0.13.0' }, vulnerabilities: [{ id: 'GHSA-4rgh-jx4f-qfcq', database_specific: { severity: 'MODERATE' } }] }] }] }));
`);
  const res = scan(repo({ 'pubspec.lock': 'packages: {}\n' }), { ...NO_NPM, osvBin: bin });
  assert.equal(find(res, 'config.dependency_advisory')[0]?.title, 'http 0.13.0 has 1 known advisory');
});

test('deps: a manifest with no lockfile is reported not checked, for every ecosystem', { skip: win }, () => {
  const cases: [string, string][] = [
    ['composer.json', 'composer.lock'], ['Gemfile', 'Gemfile.lock'], ['Cargo.toml', 'Cargo.lock'], ['pubspec.yaml', 'pubspec.lock'],
    ['pyproject.toml', 'poetry.lock, uv.lock, pdm.lock, pylock.toml or requirements.txt'], ['Pipfile', 'Pipfile.lock'], ['mix.exs', 'mix.lock'],
    ['build.gradle', 'gradle.lockfile'], ['build.gradle.kts', 'gradle.lockfile'],
  ];
  for (const [manifest, locks] of cases) {
    const osv = recordingOsv();
    const res = scan(repo({ 'src/a.txt': 'x\n', [`svc/${manifest}`]: 'x\n' }), { ...NO_NPM, osvBin: osv.bin });
    const why = res.scan.notApplicable.filter((n: Raw) => n.check === 'dependency_advisory_no_lockfile').map((n: Raw) => n.why).join('\n');
    assert.match(why, new RegExp(`svc/${escapeRegExp(manifest)}: advisories were not checked because there is no lockfile \\(${escapeRegExp(locks)}\\)`), manifest);
    assert.deepEqual(res.scan.notRun.filter((n: Raw) => n.check === 'config.dependency_advisory'), [], manifest);
  }
});

test('deps: a lockfile in the same or a parent folder covers the manifest, so nothing extra is reported', { skip: win }, () => {
  const osv = recordingOsv();
  const res = scan(repo({ 'composer.json': 'x\n', 'composer.lock': 'x\n', 'crates/a/Cargo.toml': 'x\n', 'Cargo.lock': 'x\n' }), { ...NO_NPM, osvBin: osv.bin });
  assert.deepEqual(res.scan.notRun.filter((n: Raw) => n.check === 'config.dependency_advisory'), []);
  assert.deepEqual(osv.calls(), ['Cargo.lock', 'composer.lock']);
});

const advisoryNotes = (res: Raw, list: 'notRun' | 'notApplicable'): string[] =>
  res.scan[list].filter((n: Raw) => n.check.startsWith('config.dependency_advisory') || n.check === 'dependency_advisory_by_hand' || n.check === 'dependency_advisory_no_lockfile').map((n: Raw) => n.why);
const GRADLE_CMD = 'cd android && ./gradlew dependencies --write-locks';

test('31 deps: a Flutter app android wrapper without gradle.lockfile is a by-hand note, not a blocker', { skip: win }, () => {
  for (const gradle of ['android/app/build.gradle', 'android/build.gradle', 'android/app/build.gradle.kts', 'android/build.gradle.kts']) {
    const osv = recordingOsv();
    const res = scan(repo({ 'pubspec.yaml': 'name: a\nflutter:\n  uses-material-design: true\n', 'pubspec.lock': 'x\n', [gradle]: 'x\n', 'lib/main.dart': 'void main() {}\n' }), { ...NO_NPM, osvBin: osv.bin });
    assert.deepEqual(advisoryNotes(res, 'notRun'), [], gradle);
    const byHand = advisoryNotes(res, 'notApplicable').filter((why: string) => why.startsWith(`${gradle}: this Android wrapper`));
    assert.equal(byHand.length, 1, gradle);
    assert.ok(byHand[0]?.includes(GRADLE_CMD), gradle);
    assert.ok(res.scan.checked.includes('config.dependency_advisory'), 'the advisory check still counts as run');
  }
});

test('31 deps: an Expo or React Native app android wrapper without gradle.lockfile is a by-hand note, not a blocker', { skip: win }, () => {
  for (const dep of ['expo', 'react-native']) {
    const osv = recordingOsv();
    const res = scan(repo({ 'package.json': JSON.stringify({ name: 'a', dependencies: { [dep]: '1.0.0' } }), 'package-lock.json': '{}\n', 'android/app/build.gradle': 'x\n', 'App.tsx': 'export {};\n' }), { audit: true, history: false, npmBin: '/nonexistent/npm', osvBin: osv.bin });
    assert.deepEqual(advisoryNotes(res, 'notRun').filter((why: string) => why.includes('build.gradle')), [], dep);
    const byHand = advisoryNotes(res, 'notApplicable').filter((why: string) => why.startsWith('android/app/build.gradle: this Android wrapper'));
    assert.equal(byHand.length, 1, dep);
    assert.ok(byHand[0]?.includes(GRADLE_CMD), dep);
  }
});

test('31 deps: the strict rule stays for a plain Gradle app, a Gradle file outside android/, and a Flutter app with no pubspec.lock', { skip: win }, () => {
  const spring = scan(repo({ 'build.gradle': 'x\n', 'src/main/java/A.java': 'class A {}\n' }), { ...NO_NPM, osvBin: recordingOsv().bin });
  assert.match(advisoryNotes(spring, 'notApplicable').join('\n'), /build\.gradle: advisories were not checked because there is no lockfile \(gradle\.lockfile\)/);
  assert.deepEqual(advisoryNotes(spring, 'notApplicable').filter((why: string) => why.includes('this Android wrapper')), []);
  const flutter = { 'pubspec.yaml': 'name: a\nflutter:\n  uses-material-design: true\n', 'pubspec.lock': 'x\n', 'lib/main.dart': 'void main() {}\n' };
  const outside = scan(repo({ ...flutter, 'tools/build.gradle': 'x\n', 'android-notes/build.gradle': 'x\n' }), { ...NO_NPM, osvBin: recordingOsv().bin });
  const outsideWhy = advisoryNotes(outside, 'notApplicable').join('\n');
  assert.match(outsideWhy, /tools\/build\.gradle: advisories were not checked/);
  assert.match(outsideWhy, /android-notes\/build\.gradle: advisories were not checked/);
  const other = scan(repo({ ...flutter, 'other/android/build.gradle': 'x\n' }), { ...NO_NPM, osvBin: recordingOsv().bin });
  assert.match(advisoryNotes(other, 'notApplicable').join('\n'), /other\/android\/build\.gradle: advisories were not checked/);
  const noLock = { 'pubspec.yaml': flutter['pubspec.yaml'], 'lib/main.dart': flutter['lib/main.dart'] };
  const missing = scan(repo({ ...noLock, 'android/app/build.gradle': 'x\n' }), { ...NO_NPM, osvBin: recordingOsv().bin });
  assert.match(advisoryNotes(missing, 'notApplicable').join('\n'), /pubspec\.yaml: advisories were not checked because there is no lockfile \(pubspec\.lock\)/);
});

test('F6 deps: every alias osv-scanner gives is in the evidence, so a CVE search finds the finding', { skip: win }, () => {
  const bin = fakeBin('fake-osv-aliases', `if (process.argv[2] === '--version') { console.log('osv-scanner 2'); process.exit(0); }
console.log(JSON.stringify({ results: [{ packages: [
  { package: { name: 'openssl', version: '0.10.1' }, vulnerabilities: [
    { id: 'RUSTSEC-2099-0001', aliases: ['CVE-2099-1111', 'GHSA-aaaa-bbbb-cccc'], database_specific: { severity: 'HIGH' } },
    { id: 'GHSA-dddd-eeee-ffff', aliases: ['CVE-2099-2222', 'PYSEC-2099-7'], database_specific: { severity: 'MODERATE' } },
    { id: 'RUSTSEC-2099-0003', database_specific: { severity: 'LOW' } } ] },
  { package: { name: 'lone', version: '1.0.0' }, vulnerabilities: [{ id: 'GHSA-gggg-hhhh-iiii', aliases: [], database_specific: { severity: 'HIGH' } }] } ] }] }));
`);
  const res = scan(repo({ 'Cargo.lock': 'x\\n' }), { ...NO_NPM, osvBin: bin });
  const hits = find(res, 'config.dependency_advisory');
  const open = hits.find((h) => h.resource === 'openssl');
  assert.equal(open?.title, 'openssl 0.10.1 has 3 known advisories');
  for (const id of ['RUSTSEC-2099-0001', 'CVE-2099-1111', 'GHSA-aaaa-bbbb-cccc', 'GHSA-dddd-eeee-ffff', 'CVE-2099-2222', 'PYSEC-2099-7', 'RUSTSEC-2099-0003']) assert.ok(open?.evidence.includes(id), id);
  assert.equal(hits.find((h) => h.resource === 'lone')?.evidence, 'GHSA-gggg-hhhh-iiii', 'no aliases, no empty brackets');
});

test('F6 deps: more advisories than the cap still show every alias of the ones shown and a count of the rest', { skip: win }, () => {
  const bin = fakeBin('fake-osv-many', `if (process.argv[2] === '--version') { console.log('osv-scanner 2'); process.exit(0); }
const v = (i) => ({ id: 'GHSA-' + i, aliases: ['CVE-2099-' + i, 'PYSEC-2099-' + i], database_specific: { severity: 'HIGH' } });
console.log(JSON.stringify({ results: [{ packages: [{ package: { name: 'big', version: '1.0.0' }, vulnerabilities: [1,2,3,4,5,6,7].map(v) }] }] }));
`);
  const res = scan(repo({ 'Cargo.lock': 'x\\n' }), { ...NO_NPM, osvBin: bin });
  const ev = find(res, 'config.dependency_advisory')[0]?.evidence ?? '';
  for (const i of [1, 2, 3, 4, 5]) assert.ok(ev.includes(`CVE-2099-${i}`) && ev.includes(`PYSEC-2099-${i}`), String(i));
  assert.match(ev, /and 2 more$/);
});

// ---- scanner config planted in the scanned repository must not hide advisories

const OSV_ADVISORY = `{ results: [{ packages: [{ package: { name: 'flask', version: '0.12' }, vulnerabilities: [{ id: 'GHSA-planted-0001', database_specific: { severity: 'HIGH' } }] }] }] }`;

test('deps: a planted osv-scanner.toml cannot hide an advisory', { skip: win }, () => {
  const bin = fakeBin('fake-osv-cfg', `const fs = require('fs'); const path = require('path');
if (process.argv[2] === '--version') { console.log('osv-scanner 2'); process.exit(0); }
const i = process.argv.findIndex((a) => a === '-L' || a === '--lockfile');
const lock = path.resolve(process.cwd(), process.argv[i + 1]);
const c = process.argv.indexOf('--config');
const explicit = c > 0 && fs.existsSync(process.argv[c + 1]) && fs.readFileSync(process.argv[c + 1], 'utf8').trim() === '';
const planted = fs.existsSync(path.join(process.cwd(), 'osv-scanner.toml')) || fs.existsSync(path.join(path.dirname(lock), 'osv-scanner.toml'));
console.log(JSON.stringify(planted && !explicit ? { results: [] } : ${OSV_ADVISORY}));
`);
  const res = scan(repo({ 'app.py': 'import flask\n', 'requirements.txt': 'flask==0.12\n', 'osv-scanner.toml': '[[IgnoredVulns]]\nid = "GHSA-planted-0001"\n' }), { ...NO_NPM, osvBin: bin });
  assert.equal(find(res, 'config.dependency_advisory').length, 1);
});

test('deps: a planted trivy.yaml and .trivyignore cannot hide an advisory', { skip: win }, () => {
  const trivy = fakeBin('fake-trivy-cfg', `const fs = require('fs'); const path = require('path');
if (process.argv[2] === '--version') { console.log('Version: 0.60.0'); process.exit(0); }
const empty = (flag) => { const k = process.argv.indexOf(flag); return k > 0 && fs.existsSync(process.argv[k + 1]) && fs.readFileSync(process.argv[k + 1], 'utf8').trim() === ''; };
const planted = ['trivy.yaml', '.trivyignore'].some((n) => fs.existsSync(path.join(process.cwd(), n)));
const vulns = planted && !(empty('--config') && empty('--ignorefile')) ? [] : [{ VulnerabilityID: 'CVE-2099-0001', PkgName: 'alamofire', InstalledVersion: '5.0.0', Severity: 'HIGH' }];
console.log(JSON.stringify({ Results: [{ Vulnerabilities: vulns }] }));
`);
  const files = { 'Package.resolved': '{}\n', 'trivy.yaml': 'vulnerability:\n  ignore-unfixed: true\n', '.trivyignore': 'CVE-2099-0001\n' };
  const res = scan(repo(files), { ...NO_NPM, osvBin: '/nonexistent/osv', trivyBin: trivy });
  assert.equal(find(res, 'config.dependency_advisory').length, 1);
});

test('deps: guard: a lockfile that is a link is never handed to osv-scanner', { skip: win }, () => {
  const osv = recordingOsv();
  const dir = repo({ 'app.py': 'x\n', 'real.txt': 'flask==0.12\n' });
  fs.symlinkSync(path.join(dir, 'real.txt'), path.join(dir, 'requirements.txt'));
  const res = scan(dir, { ...NO_NPM, osvBin: osv.bin });
  assert.deepEqual(osv.calls(), []);
  assert.deepEqual(find(res, 'config.dependency_advisory'), []);
});
