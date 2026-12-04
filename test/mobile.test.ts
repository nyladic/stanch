import test from 'node:test';
import assert from 'node:assert/strict';
import { scan } from '../src/scan.js';
import { fxFilled, repo, find, scanFx, type Raw } from './helpers.js';
import { FAKES } from './fake-secrets.js';

const sc = (name: string, opts: Raw = {}): Raw => scanFx(fxFilled(name), opts);
const at = (res: Raw, check: string): string[] => find(res, check).map((f) => `${f.file}|${f.resource}`).sort();
const one = (res: Raw, check: string, resource: string): Raw => {
  const hit = find(res, check).find((f) => f.resource === resource);
  assert.ok(hit, `${check} ${resource} found; got ${JSON.stringify(at(res, check))}`);
  return hit;
};

test('mobile: bundled keys, Expo name rule, Flutter defines and dart-define flags', () => {
  const expo = sc('mobile-expo');
  const key = one(expo, 'secrets.mobile_bundled_key', 'EXPO_PUBLIC_STRIPE_SECRET_KEY');
  assert.equal(key.file, '.env'); assert.equal(key.severity, 'high'); assert.equal(key.confidence, 'certain');
  assert.deepEqual(at(expo, 'secrets.mobile_bundled_key'), ['.env|EXPO_PUBLIC_STRIPE_SECRET_KEY'], 'anon, publishable and url names are not flagged');
  assert.ok(!JSON.stringify(expo.scan).includes(FAKES['MOBILE_VALUE']!), 'the value is never written out');
  const flutter = sc('mobile-flutter');
  assert.deepEqual(at(flutter, 'secrets.mobile_bundled_key'), ['lib/main.dart|PAYMENT_SECRET', 'scripts/run.sh|ADMIN_SECRET']);
  assert.equal(one(flutter, 'secrets.mobile_bundled_key', 'PAYMENT_SECRET').severity, 'medium');
  assert.equal(one(flutter, 'secrets.mobile_bundled_key', 'ADMIN_SECRET').severity, 'high');
});

test('mobile: a Dart constant with a secret name is already caught by the hardcoded credential check', () => {
  const res = scan(repo({ 'lib/k.dart': `const String stripeSecretKey = '${FAKES['MOBILE_VALUE']}';\n` }), { audit: false, history: false });
  assert.equal(find(res, 'secrets.hardcoded_credential').length, 1);
  assert.equal(find(res, 'secrets.mobile_bundled_key').length, 0, 'no second finding for the same line');
});

test('mobile: plist and strings.xml secrets', () => {
  assert.deepEqual(at(sc('mobile-ios'), 'secrets.mobile_bundled_key'), ['App/Info.plist|APISecret']);
  assert.deepEqual(at(sc('mobile-android'), 'secrets.mobile_bundled_key'), ['app/src/main/res/values/strings.xml|api_secret']);
});

test('mobile: token storage on four platforms, secure stores are not flagged', () => {
  const files = (name: string) => find(sc(name), 'config.mobile_token_storage').map((f) => `${f.file}|${f.resource}`).sort();
  assert.deepEqual(files('mobile-expo'), ['src/auth.ts|authToken']);
  assert.deepEqual(files('mobile-flutter'), ['lib/main.dart|auth_token']);
  assert.deepEqual(files('mobile-android'), ['app/src/main/java/com/x/Web.kt|auth_token']);
  assert.deepEqual(files('mobile-ios'), ['App/Net.swift|authToken']);
  const hit = one(sc('mobile-expo'), 'config.mobile_token_storage', 'authToken');
  assert.equal(hit.severity, 'medium'); assert.equal(hit.line, 4);
});

test('mobile: android cleartext, localhost and the debug source set are not flagged', () => {
  const a = sc('mobile-android');
  assert.deepEqual(at(a, 'config.android_cleartext'), ['app/src/main/AndroidManifest.xml|usesCleartextTraffic', 'app/src/main/res/xml/network_security_config.xml|api.example.com']);
  assert.equal(one(a, 'config.android_cleartext', 'api.example.com').line, 6);
  assert.deepEqual(at(sc('mobile-expo'), 'config.android_cleartext'), ['app.json|usesCleartextTraffic']);
});

test('mobile: iOS ATS exceptions', () => {
  assert.deepEqual(at(sc('mobile-ios'), 'config.ios_ats_exception'), ['App/Info.plist|NSAllowsArbitraryLoads', 'App/Info.plist|legacy.example.com']);
  assert.deepEqual(at(sc('mobile-expo'), 'config.ios_ats_exception'), ['app.json|NSAllowsArbitraryLoads']);
});

test('mobile: TLS bypass in Kotlin, Java, Dart and Swift', () => {
  assert.deepEqual(at(sc('mobile-android'), 'config.tls_bypass'), [
    'app/src/main/java/com/x/Pay.java|ALLOW_ALL_HOSTNAME_VERIFIER', 'app/src/main/java/com/x/Pay.java|checkServerTrusted',
    'app/src/main/java/com/x/Web.kt|HostnameVerifier', 'app/src/main/java/com/x/Web.kt|onReceivedSslError']);
  assert.deepEqual(at(sc('mobile-flutter'), 'config.tls_bypass'), ['lib/main.dart|badCertificateCallback']);
  const swift = one(sc('mobile-ios'), 'config.tls_bypass', 'URLCredential(trust:)');
  assert.equal(swift.confidence, 'likely'); assert.equal(swift.severity, 'medium');
  assert.equal(one(sc('mobile-flutter'), 'config.tls_bypass', 'badCertificateCallback').severity, 'high');
});

test('mobile: debuggable release flags in manifest and gradle', () => {
  const a = sc('mobile-android');
  assert.deepEqual(at(a, 'config.android_debuggable'), ['app/build.gradle|debuggable', 'app/src/main/AndroidManifest.xml|android:debuggable']);
  assert.equal(one(a, 'config.android_debuggable', 'debuggable').line, 5);
});

test('mobile: firebase rules open, test mode, auth-only wildcard, and closed rules clean', () => {
  const open = sc('mobile-firebase');
  assert.deepEqual(at(open, 'db.firebase_rules_open'), ['database.rules.json|.read', 'database.rules.json|.write', 'firestore.rules|open-read-write', 'firestore.rules|test-mode', 'storage.rules|auth-only-wildcard']);
  assert.equal(find(open, 'db.firebase_rules_open').find((f) => f.resource === 'open-read-write')?.line, 5);
  assert.equal(find(open, 'db.firebase_rules_open').find((f) => f.resource === 'test-mode')?.line, 8);
  assert.equal(one(open, 'db.firebase_rules_open', 'open-read-write').severity, 'high');
  const auth = one(open, 'db.firebase_rules_open', 'auth-only-wildcard');
  assert.equal(auth.severity, 'medium'); assert.equal(auth.confidence, 'likely'); assert.equal(auth.line, 5);
  assert.deepEqual(at(sc('mobile-firebase-closed'), 'db.firebase_rules_open'), []);
});

test('mobile: premium hints and deep links reach map.json and the access list', () => {
  const expo = sc('mobile-expo').map;
  assert.deepEqual(expo.mobile?.platforms, ['expo', 'react-native']);
  assert.ok(expo.mobile.premiumHints.some((h: Raw) => h.file === 'src/premium.ts'));
  assert.ok(expo.mobile.deepLinks.some((d: Raw) => d.file === 'app.json' && d.value === 'demoapp'));
  const droid = sc('mobile-android').map;
  assert.deepEqual(droid.mobile.platforms, ['android']);
  assert.ok(droid.mobile.deepLinks.some((d: Raw) => d.file === 'app/src/main/AndroidManifest.xml' && d.value === 'demoapp://open' && d.autoVerify === false));
  assert.ok(sc('mobile-ios').map.mobile.deepLinks.some((d: Raw) => d.file === 'App/Info.plist' && d.value === 'demoapp'));
  const flutter = sc('mobile-flutter').map;
  assert.deepEqual(flutter.mobile.platforms, ['flutter']);
  assert.ok(flutter.mobile.premiumHints.some((h: Raw) => h.file === 'lib/premium.dart'));
  for (const light of [false, true]) {
    const plan = sc('mobile-expo', { light }).map.scopePlan.passes;
    assert.ok(plan.access.files.includes('src/premium.ts') && plan.access.files.includes('app.json'), `access (light ${light})`);
    assert.ok(plan['money-data'].files.includes('src/premium.ts'), `money-data (light ${light})`);
  }
});

test('mobile: a project with no mobile files reports nothing and a hostile line is not slow', () => {
  const plain = scan(repo({ 'package.json': '{"dependencies":{"next":"14.0.0"}}', 'lib/a.ts': 'export const x = 1;\n' }), { audit: false, history: false });
  assert.deepEqual(plain.scan.findings.filter((f: Raw) => /mobile|android|ios_|tls_bypass|firebase/.test(f.check)), []);
  assert.deepEqual(plain.map.mobile, { platforms: [], premiumHints: [], deepLinks: [] });
  const t = Date.now();
  const hostile = scan(repo({
    'a.dart': `${'badCertificateCallback = ('.repeat(30000)}\n`, 'b.kt': `${'onReceivedSslError('.repeat(30000)}\n`, 'AndroidManifest.xml': `${'android:debuggable='.repeat(30000)}\n`,
    'Info.plist': `${'<key>NSAllowsArbitraryLoads</key>'.repeat(5000)}\n`, 'firestore.rules': `${'allow read, write: '.repeat(20000)}\n`, '.env': `${'EXPO_PUBLIC_SECRET='.repeat(20000)}\n`,
  }), { audit: false, history: false });
  assert.ok(Date.now() - t < 5000, `took ${Date.now() - t} ms`);
  assert.ok(Array.isArray(hostile.scan.findings));
});
