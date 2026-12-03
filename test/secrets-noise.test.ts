import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { scan } from '../src/scan.js';
import { repo, type Raw } from './helpers.js';

// Secret-shaped text is built from parts at run time, never written as a literal.
const TEST_KEY = 'sk_test_' + 'a1B2c3D4e5F6g7H8i9J0k1L2';
const LIVE_KEY = 'sk_live_' + 'a1B2c3D4e5F6g7H8i9J0k1L2';
const GOOGLE_KEY = 'AIza' + 'SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7'.slice(0, 35);
const AWS_KEY = 'AKIA' + 'ABCDEFGHIJKLMNOP';
const OPENAI_KEY = 'sk-' + 'proj-' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8';
const ANTHROPIC_KEY = 'sk-' + 'ant-' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4';

const run = (files: Record<string, string>, opts: Raw = {}) => scan(repo({ 'README.md': '# x\n', ...files }, opts.git ? { git: true } : {}), { audit: false, history: opts.history === true });
const counted = (r: ReturnType<typeof run>, prefix = 'secrets.') => r.scan.findings.filter((g) => g.check.startsWith(prefix) && g.noted !== true);
const noted = (r: ReturnType<typeof run>) => r.scan.findings.filter((g) => g.noted === true);

// ---- downgrades: value kind and location must agree

test('secrets noise S1: a test-mode payment key in a test location is noted, not counted', () => {
  const r = run({ 'tests/pay.test.ts': `const key = '${TEST_KEY}';\n` });
  assert.deepEqual(counted(r), []);
  assert.equal(noted(r).length, 1);
  assert.match(noted(r)[0]!.title, /test/i);
});

test('secrets noise S1 lookalikes: a test key outside tests stays low, a live key inside tests stays loud', () => {
  const outside = counted(run({ 'src/pay.ts': `const key = '${TEST_KEY}';\n` }));
  assert.equal(outside.length, 1);
  assert.equal(outside[0]!.severity, 'low');
  const inside = counted(run({ 'tests/live.test.ts': `const key = '${LIVE_KEY}';\n` }));
  assert.equal(inside.length, 1);
  assert.equal(inside[0]!.severity, 'critical', 'the key kind decides, not the folder');
});

const COMPOSE = (ports: string): string => `services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: postgres\n${ports}`;
const composeSeverity = (ports: string): string[] => run({ 'docker-compose.yml': COMPOSE(ports) }).scan.findings.filter((g) => g.check === 'config.compose_secret').map((g) => g.severity);

test('secrets noise S2: a weak default database password is at most low when the port is loopback only or unpublished', () => {
  assert.deepEqual(composeSeverity('    ports:\n      - "127.0.0.1:5432:5432"\n'), ['low']);
  assert.deepEqual(composeSeverity(''), ['low']);
  assert.deepEqual(composeSeverity('    ports:\n      - "localhost:5432:5432"\n'), ['low']);
});

test('secrets noise S2 lookalikes: a database published on all interfaces keeps its severity', () => {
  assert.deepEqual(composeSeverity('    ports:\n      - "5432:5432"\n'), ['medium']);
  assert.deepEqual(composeSeverity('    ports:\n      - "0.0.0.0:5432:5432"\n'), ['medium']);
});

test('secrets noise S3: a seed script password that refuses in production is noted, and is low without a recognised guard', () => {
  const guarded = run({ 'prisma/seed.ts': "if (process.env.NODE_ENV === 'production') { console.error('refusing to seed production'); process.exit(1); }\nconst password = 'demo1234';\n" });
  assert.deepEqual(counted(guarded), []);
  assert.equal(noted(guarded).length, 1);
  const unguarded = counted(run({ 'scripts/seed-demo.ts': "const password = 'demo1234';\n" }));
  assert.equal(unguarded.length, 1);
  assert.equal(unguarded[0]!.severity, 'low');
});

test('secrets noise S3 lookalike: a default password on a production path with no guard stays high', () => {
  const g = counted(run({ 'src/auth/bootstrap.ts': "export const adminPassword = 'admin1234';\n" }));
  assert.equal(g.length, 1);
  assert.equal(g[0]!.severity, 'high');
});

test('secrets noise S4: a Firebase client key is noted, and the note points at the rules finding when there is one', () => {
  const cfg = `export const firebaseConfig = { apiKey: "${GOOGLE_KEY}", authDomain: "x.firebaseapp.com", messagingSenderId: "1" };\n`;
  const r = run({ 'src/firebase.ts': cfg, 'database.rules.json': '{ "rules": { ".read": true, ".write": true } }\n', 'firebase.json': '{ "database": { "rules": "database.rules.json" } }\n' });
  assert.deepEqual(counted(r, 'config.firebase_public_key'), []);
  const n = noted(r).filter((g) => g.check === 'config.firebase_public_key');
  assert.equal(n.length, 1);
  const rules = r.scan.findings.find((g) => g.check === 'db.firebase_rules_open');
  assert.ok(rules, 'the rules finding exists');
  assert.ok(n[0]!.fix.includes(rules.id), 'the note names the rules finding');
});

test('secrets noise S4 lookalike: a Google key in a server file with no Firebase marker stays a hardcoded credential', () => {
  const g = counted(run({ 'server/gemini.ts': `const apiKey = "${GOOGLE_KEY}";\n` }));
  assert.equal(g.length, 1);
  assert.equal(g[0]!.check, 'secrets.hardcoded_credential');
  assert.equal(g[0]!.severity, 'high');
});

// ---- stays loud

test('secrets noise L1: a live payment key as a config default is critical', () => {
  const g = counted(run({ 'src/config.ts': `export const stripeKey = process.env.STRIPE_KEY || '${LIVE_KEY}';\n` }));
  assert.equal(g.length, 1);
  assert.equal(g[0]!.severity, 'critical');
});

test('secrets noise L2: every credential of a deleted real env file stays listed from history', () => {
  const dir = repo({ 'README.md': '# x\n', '.env': `STRIPE_SECRET_KEY=${LIVE_KEY}\nAWS_ACCESS_KEY_ID=${AWS_KEY}\n` }, { git: true });
  const git = (...a: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@users.noreply.github.com', ...a], { cwd: dir, stdio: 'ignore' });
  git('rm', '-q', '--cached', '.env'); execFileSync('rm', [path.join(dir, '.env')]); git('commit', '-q', '-m', 'remove env');
  const h = scan(dir, { audit: false, history: true }).scan.findings.filter((g) => g.check === 'secrets.key_in_history');
  assert.equal(h.length, 2);
  assert.ok(h.every((g) => g.severity === 'high' && g.confidence === 'certain'));
});

test('secrets noise L3: a signing secret, an auth library key and a pepper in a config or initializer stay high', () => {
  const g = counted(run({ 'config/initializers/devise.rb': "Devise.setup do |config|\n  config.secret_key = 'a1b2c3d4e5f6a7b8c9d0e1f2'\n  config.pepper = 'p9e8p7p6e5r4a3b2c1d0e9f8'\n  config.token_secret = 'ts1b2c3d4e5f6a7b8c9d0e1f2'\nend\n" }));
  assert.equal(g.length, 3);
  assert.ok(g.every((x) => x.severity === 'high'));
});

test('secrets noise L4: server keys in a client bundle are loud, whatever the folder', () => {
  const r = run({ 'public/bundle.js': `var a = '${LIVE_KEY}';\nvar b = '${OPENAI_KEY}';\nvar c = '${ANTHROPIC_KEY}';\n` });
  const by = Object.fromEntries(counted(r).map((g) => [g.resource, g.severity]));
  assert.deepEqual(by, { stripe_live_secret: 'critical', openai_key: 'high', anthropic_key: 'high' });
});

test('whole-branch round 1: an inverted or commented production test is not a guard', () => {
  for (const guard of ["if (process.env.NODE_ENV !== 'production') return;\n", "// if (process.env.NODE_ENV === 'production') process.exit(1);\n"]) {
    const r = run({ 'scripts/seed.ts': `${guard}const password = 'demo1234';\n` });
    assert.equal(noted(r).length, 0, guard);
    assert.equal(counted(r).length, 1, guard);
  }
  const outside = run({ 'scripts/seed.ts': "if (process.env.NODE_ENV !== 'development') { process.exit(1); }\nconst password = 'demo1234';\n" });
  assert.equal(noted(outside).length, 1);
});

test('whole-branch round 2: a return elsewhere in the file is not a production refusal, a refusal in the guard block is', () => {
  const r = run({ 'scripts/seed.ts': "if (process.env.NODE_ENV === 'production') console.log('production');\nfunction helper() { return 1; }\nconst password = 'demo1234';\n" });
  assert.equal(noted(r).length, 0);
  assert.equal(counted(r).length, 1);
  const block = run({ 'scripts/seed.py': "if os.environ.get('ENV') == 'production':\n    sys.exit(1)\npassword = 'demo1234'\n" });
  assert.equal(noted(block).length, 1);
});
