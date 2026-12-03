import test from 'node:test';
import assert from 'node:assert/strict';
import { STRIPE_LIVE_SECRET } from './fake-secrets.js';
import { scan } from '../src/scan.js';
import fs from 'node:fs';
import path from 'node:path';
import { buildReport } from '../src/report/index.js';
import { repo, tmpProject, scanEnv, allAi, f, type Raw } from './helpers.js';

// Built from parts at run time: a Google API key is "AIza" followed by 35 URL-safe characters.
const GKEY = ['AI', 'za', 'SyD3mo0Zq8Xv2LmN7pRt5WyB3KdH9Jc4Fab'].join('');
const PKG = '{"dependencies":{"firebase":"10.0.0"}}';
const web = `import { initializeApp } from 'firebase/app';\nconst firebaseConfig = {\n  apiKey: "${GKEY}",\n  authDomain: "demo.firebaseapp.com",\n  projectId: "demo",\n  messagingSenderId: "123456789012",\n  appId: "1:123456789012:web:abc123def456",\n};\nexport const app = initializeApp(firebaseConfig);\n`;
const dart = `static const FirebaseOptions android = FirebaseOptions(\n  apiKey: '${GKEY}',\n  appId: '1:123456789012:android:abc123def456',\n  messagingSenderId: '123456789012',\n  projectId: 'demo',\n);\n`;
const gjson = `{"project_info":{"project_id":"demo"},"client":[{"api_key":[{"current_key":"${GKEY}"}]}]}\n`;
const plist = `<?xml version="1.0"?>\n<plist version="1.0"><dict>\n<key>API_KEY</key>\n<string>${GKEY}</string>\n<key>GCM_SENDER_ID</key>\n<string>123456789012</string>\n</dict></plist>\n`;
const secretsOf = (r: Raw) => r.scan.findings.filter((x: Raw) => /secret|firebase|credential|key/i.test(x.check));

test('F3 firebase: a client API key in the four Firebase files is at most low and never a blocker', () => {
  const r: Raw = scan(repo({ 'package.json': PKG, 'src/firebase.ts': web, 'lib/firebase_options.dart': dart, 'android/app/google-services.json': gjson, 'ios/Runner/GoogleService-Info.plist': plist }), { audit: false, history: false });
  const all = r.scan.findings.filter((x: Raw) => !x.check.startsWith('deps.'));
  // the web file is not a named client file, so its key is a finding: no heuristic outside the three named files
  assert.deepEqual(all.filter((x: Raw) => ['high', 'critical'].includes(x.severity)).map((x: Raw) => x.file), ['src/firebase.ts'], JSON.stringify(all));
  const keyed = all.filter((x: Raw) => x.check === 'config.firebase_public_key');
  assert.deepEqual(keyed.map((x: Raw) => x.file).sort(), ['android/app/google-services.json', 'ios/Runner/GoogleService-Info.plist', 'lib/firebase_options.dart']);
  assert.ok(keyed.every((x: Raw) => x.severity === 'low' && /restrict/i.test(x.fix) && /rules/i.test(x.fix)));
  assert.ok(!JSON.stringify(r).includes('SyD3mo0Zq8Xv2LmN7p'), 'masked everywhere');
});

test('F3 firebase: a real secret next to the public key still fires high', () => {
  const r: Raw = scan(repo({ 'package.json': PKG, 'lib/firebase_options.dart': `${dart}const stripeKey = "${STRIPE_LIVE_SECRET}";\n`, 'src/firebase.ts': web }), { audit: false, history: false });
  const real = r.scan.findings.filter((x: Raw) => x.check === 'secrets.key_pattern');
  assert.equal(real.length, 1);
  assert.equal(real[0].severity, 'critical');
});

test('F3 firebase lookalikes: the same key shape outside Firebase config keeps its severity', () => {
  const server = `export const maps = { apiKey: "${GKEY}", region: "us" };\n`;
  const r: Raw = scan(repo({ 'package.json': '{}', 'src/server/maps.ts': server }), { audit: false, history: false });
  const hits = secretsOf(r);
  assert.equal(hits.length, 1, JSON.stringify(hits));
  assert.equal(hits[0].check, 'secrets.hardcoded_credential');
  assert.equal(hits[0].severity, 'high');
});

test('F3 firebase lookalikes: a Firebase file holding a non-Google credential name stays a finding', () => {
  const svc = `${dart}const adminToken = "Hq7Zx2Lm9Np4Rt8Wy1Bk3Dc6Jf5";\n`;
  const r: Raw = scan(repo({ 'package.json': PKG, 'lib/firebase_options.dart': svc }), { audit: false, history: false });
  assert.deepEqual(secretsOf(r).map((x: Raw) => x.resource).sort(), ['adminToken', 'google_api_key']);
  assert.equal(secretsOf(r).find((x: Raw) => x.resource === 'adminToken').severity, 'high');
  assert.equal(secretsOf(r).find((x: Raw) => x.resource === 'google_api_key').severity, 'low');
});

test('F3 firebase lookalikes: a FIREBASE_API_KEY in a tracked .env is not a live secret, a real one beside it is', () => {
  const r: Raw = scan(repo({ 'package.json': PKG, '.env': `FIREBASE_API_KEY=${GKEY}\nSTRIPE_SECRET_KEY=${STRIPE_LIVE_SECRET}\n` }, { git: true }), { audit: false, history: false });
  const env = r.scan.findings.filter((x: Raw) => x.check === 'secrets.env_committed');
  assert.equal(env.length, 1);
  assert.match(env[0].evidence, /STRIPE_SECRET_KEY/);
  assert.doesNotMatch(env[0].evidence, /FIREBASE_API_KEY/);
});

test('F3 firebase: the report gives restrict-and-rules advice and the finding alone never blocks a launch', () => {
  const g = f({ id: 'S-001', check: 'config.firebase_public_key', class: 'config', resource: 'google_api_key', severity: 'low', confidence: 'likely', file: 'lib/firebase_options.dart', title: 'Firebase or Google API key in a client config (public by design)', fix: 'Restrict the key', sources: ['scan:config.firebase_public_key'] });
  const dir = tmpProject({ 'scan.json': scanEnv([g]), ...allAi() });
  buildReport(dir);
  const md = fs.readFileSync(path.join(dir, '.stanch', 'report.md'), 'utf8');
  assert.doesNotMatch(md, /NOT YET/);
  assert.match(md, /Restrict the key in the Google Cloud console and rely on Firebase (security )?rules/);
  assert.doesNotMatch(md, /Rotate this key/);
});

test('whole-branch round 1: a Firebase marker does not make a Gemini key in the same file public', () => {
  const src = `const firebaseConfig = { authDomain: "x.firebaseapp.com" };\nconst geminiApiKey = "${GKEY}";\n`;
  const r: Raw = scan(repo({ 'package.json': PKG, 'src/ai.ts': src }), { audit: false, history: false });
  const hits = r.scan.findings.filter((x: Raw) => /secret|firebase|credential|key/i.test(x.check));
  assert.ok(hits.some((x: Raw) => !x.noted && x.severity === 'high'), JSON.stringify(hits));
  assert.ok(!hits.some((x: Raw) => x.check === 'config.firebase_public_key'));
});

test('rounds 3 to 5: a Google key is public only as the Firebase key field of its own, in a named client file', () => {
  const scanHits = (files: Record<string, string>): Raw[] => {
    const r: Raw = scan(repo({ 'package.json': PKG, ...files }), { audit: false, history: false });
    return r.scan.findings.filter((x: Raw) => /secret|firebase|credential|key/i.test(x.check));
  };
  const loud = (files: Record<string, string>): void => {
    const hits = scanHits(files);
    assert.ok(hits.some((x: Raw) => !x.noted && x.severity === 'high'), JSON.stringify(files) + JSON.stringify(hits));
    assert.ok(!hits.some((x: Raw) => x.check === 'config.firebase_public_key'), JSON.stringify(files));
  };
  loud({ 'src/ai.ts': `const firebaseConfig = {};\nconst apiKey = "${GKEY}";\nconst model = 'gemini-pro';\n` });
  loud({ 'src/ai.ts': `function init() {\n  const firebaseConfig = {};\n  const apiKey = "${GKEY}";\n}\n` });
  loud({ 'src/vertex.ts': `const vertex = {\n  projectId: "my-cloud-project",\n  apiKey: "${GKEY}"\n};\n` });
  loud({ 'src/firebase.ts': web });
  loud({ 'lib/firebase_options.dart': `static const o = FirebaseOptions(\n  projectId: 'demo',\n  geminiApiKey: '${GKEY}',\n);\n` });
  const second = GKEY.replace('SyD3', 'SyD4');
  const same = scanHits({ 'lib/firebase_options.dart': `const o = FirebaseOptions(apiKey: "${GKEY}", serverApiKey: "${second}");\n` });
  assert.equal(same.filter((x: Raw) => x.check === 'config.firebase_public_key').length, 1, 'only the apiKey field is public');
  assert.ok(same.some((x: Raw) => !x.noted && x.severity === 'high'), JSON.stringify(same));
  const compact = scanHits({ 'ios/Runner/GoogleService-Info.plist': `<plist><dict><key>API_KEY</key><string>${GKEY}</string><key>SERVER_API_KEY</key><string>${second}</string></dict></plist>\n` });
  assert.equal(compact.filter((x: Raw) => x.check === 'config.firebase_public_key').length, 1, JSON.stringify(compact));
  const repeated = scanHits({ 'lib/firebase_options.dart': `const o = FirebaseOptions(apiKey: "${GKEY}", serverApiKey: "${GKEY}");\n` });
  assert.ok(repeated.some((x: Raw) => !x.noted && x.severity === 'high'), JSON.stringify(repeated));
  assert.ok(!scanHits({ 'android/app/google-services.json': `{"client":[{"serverApiKey":"${GKEY}"}]}\n` }).some((x: Raw) => x.check === 'config.firebase_public_key'));
});

test('round 5: only a FIREBASE_API_KEY env name is a public Firebase key', () => {
  const r: Raw = scan(repo({ 'package.json': PKG, '.env': `FIREBASE_GEMINI_API_KEY=${GKEY}\n` }, { git: true }), { audit: false, history: false });
  assert.equal(r.scan.findings.filter((x: Raw) => x.check === 'secrets.env_committed').length, 1);
});

test('round 7: plist key and string pairs are read as assignments, on one line or several, and the evidence never shows another value', () => {
  const second = GKEY.replace('SyD3', 'SyD4');
  const run = (text: string): Raw[] => (scan(repo({ 'package.json': PKG, 'ios/Runner/GoogleService-Info.plist': text }), { audit: false, history: false }) as Raw).scan.findings;
  for (const text of [
    `<plist><dict><key>API_KEY</key><string>${GKEY}</string><key>SERVER_API_KEY</key><string>${second}</string></dict></plist>\n`,
    `<plist><dict>\n<key>API_KEY</key>\n  <string>${GKEY}</string>\n<key>SERVER_API_KEY</key>\n\t<string>${second}</string>\n</dict></plist>\n`,
  ]) {
    const findings = run(text);
    assert.equal(findings.filter((x: Raw) => x.check === 'config.firebase_public_key').length, 1, text);
    const loud = findings.filter((x: Raw) => x.check === 'secrets.hardcoded_credential' && !x.noted);
    assert.equal(loud.length, 1, JSON.stringify(findings));
    assert.equal(loud[0].resource, 'SERVER_API_KEY');
    assert.ok(!JSON.stringify(findings).includes(second.slice(6)), 'the server key is masked everywhere');
    assert.ok(!JSON.stringify(findings).includes(GKEY.slice(6)), 'the public key is masked everywhere');
  }
  const other = run(`<plist><dict><key>CLIENT_SECRET</key><string>Hq7Zx2Lm9Np4Rt8Wy1Bk3Dc6Jf5</string></dict></plist>\n`);
  assert.ok(other.some((x: Raw) => x.resource === 'CLIENT_SECRET' && x.severity === 'high'), JSON.stringify(other));
});

test('round 8: plist parsing is additive, a pair on a line never hides another value of that line', () => {
  const live = STRIPE_LIVE_SECRET;
  const scanText = (text: string): Raw[] => (scan(repo({ 'package.json': PKG, 'ios/Runner/GoogleService-Info.plist': text }), { audit: false, history: false }) as Raw).scan.findings.filter((x: Raw) => !x.check.startsWith('deps.'));
  const idOf = (x: Raw): string => `${x.check}|${x.resource}|${x.line}`;
  const compact = `<plist><dict><key>NAME</key><string>value</string><key>KEYS</key><array><string>${live}</string></array></dict></plist>\n`;
  assert.ok(scanText(compact).some((x: Raw) => x.check === 'secrets.key_pattern'), 'the live key beside a pair is still found');
  assert.ok(!JSON.stringify(scanText(compact)).includes(live.slice(8)), 'and masked');
  const texts = [
    compact,
    `<plist><dict><key>API_KEY</key><string>${GKEY}</string><key>SERVER_API_KEY</key><string>${GKEY.replace('SyD3', 'SyD4')}</string></dict></plist>\n`,
    `<dict>\n<key>CLIENT_SECRET</key>\n<string>Hq7Zx2Lm9Np4Rt8Wy1Bk3Dc6Jf5</string>\n<key>x</key><string>${live}</string>\n</dict>\n`,
    `<key>a</key><string>b</string> token = "Hq7Zx2Lm9Np4Rt8Wy1Bk3Dc6Jf5" <key>c</key><string>${live}</string>\n`,
  ];
  for (const text of texts) {
    const without = new Set(scanText(text.replaceAll('<key>', '<kex>').replaceAll('</key>', '</kex>')).map(idOf)); // no pair is recognised
    const withParsing = new Set(scanText(text).map(idOf));
    for (const id of without) assert.ok(withParsing.has(id), `${id} lost by plist parsing in ${text}`);
  }
});
