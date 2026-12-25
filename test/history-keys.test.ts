import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { STRIPE_LIVE_HISTORY, AWS_ACCESS_KEY, SUPABASE_SECRET_KEY } from './fake-secrets.js';
import { scan } from '../src/scan.js';
import { buildReport } from '../src/report/index.js';
import { groupFindings } from '../src/report/group.js';
import { repo, tmpProject, scanEnv, allAi, type Raw } from './helpers.js';

const gitc = (dir: string, msg: string) => { const g = (...a: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@users.noreply.github.com', ...a], { cwd: dir, stdio: 'ignore' }); g('add', '-A'); g('commit', '-q', '-m', msg); };

test('F2 history: a removed .env with three credential kinds names every key to rotate', () => {
  const dbUrl = ['postgres://app', 'Zq8Xv2LmN7pRt5Wy@pg.acme-prod.net:5432/app'].join(':');
  const signing = ['Hq7', 'Zx2Lm9Np4Rt8Wy1Bk3Dc6Jf5Gs0'].join('');
  const env = `STRIPE_SECRET_KEY=${STRIPE_LIVE_HISTORY}\nDATABASE_URL=${dbUrl}\nSESSION_SIGNING_SECRET=${signing}\nAWS_ACCESS_KEY_ID=${AWS_ACCESS_KEY}\nSUPABASE_SECRET=${SUPABASE_SECRET_KEY}\nAPP_NAME=demo\nPORT=3000\n`;
  const dir = repo({ 'package.json': '{}', '.env': env }, { git: true });
  fs.rmSync(path.join(dir, '.env'));
  gitc(dir, 'remove env');
  const r: Raw = scan(dir, { audit: false, history: true });
  const hist = r.scan.findings.filter((x: Raw) => x.check === 'secrets.key_in_history');
  assert.deepEqual(hist.map((x: Raw) => x.evidence.split('=')[0]).sort(), ['AWS_ACCESS_KEY_ID', 'DATABASE_URL', 'SESSION_SIGNING_SECRET', 'STRIPE_SECRET_KEY', 'SUPABASE_SECRET']);
  const problems = groupFindings(hist);
  assert.equal(problems.length, 1, 'one leaked file is one problem');
  assert.deepEqual([...problems[0]!.keys].sort(), ['AWS_ACCESS_KEY_ID', 'DATABASE_URL', 'SESSION_SIGNING_SECRET', 'STRIPE_SECRET_KEY', 'SUPABASE_SECRET']);
  const out = tmpProject({ 'scan.json': scanEnv(hist), ...allAi() });
  buildReport(out);
  const md = fs.readFileSync(path.join(out, '.stanch', 'report.md'), 'utf8');
  for (const k of ['STRIPE_SECRET_KEY', 'DATABASE_URL', 'SESSION_SIGNING_SECRET', 'AWS_ACCESS_KEY_ID', 'SUPABASE_SECRET']) assert.match(md, new RegExp(`Keys to rotate[^\\n]*${k}`));
  assert.ok(!md.includes('zzzz1234567890abcdef') && !md.includes('Zq8Xv2LmN7pRt5Wy') && !md.includes('Hq7Zx2Lm'), 'masked');
  assert.ok(!JSON.stringify(r).includes('Zq8Xv2LmN7pRt5Wy') && !JSON.stringify(r).includes('Hq7Zx2Lm'), 'masked in scan');
});

test('F2 history lookalike: a removed .env with one credential still names one key, a source file adds no key list', () => {
  const dir = repo({ 'package.json': '{}', 'lib/pay.ts': `const k = "${STRIPE_LIVE_HISTORY}";\n` }, { git: true });
  fs.writeFileSync(path.join(dir, 'lib/pay.ts'), 'const k = process.env.K;\n');
  gitc(dir, 'remove key');
  const hist = scan(dir, { audit: false, history: true }).scan.findings.filter((x: Raw) => x.check === 'secrets.key_in_history');
  assert.deepEqual(groupFindings(hist).map((p: Raw) => p.keys), [[]]);
});

test('F2 history lookalikes: placeholders, public values and a non-env file add no credential', () => {
  const env = 'APP_NAME=demo\nPORT=3000\nAPI_URL=https://example.com/v1\nSTRIPE_SECRET_KEY=changeme\nDATABASE_URL=postgres://localhost/app\nNEXT_PUBLIC_SITE=mysite123456789012345678\n';
  const dir = repo({ 'package.json': '{}', '.env': env, 'notes.txt': 'SESSION_SIGNING_SECRET=Hq7Zx2Lm9Np4Rt8Wy1Bk3Dc6\n' }, { git: true });
  fs.rmSync(path.join(dir, '.env'));
  fs.rmSync(path.join(dir, 'notes.txt'));
  gitc(dir, 'remove env');
  const hist = scan(dir, { audit: false, history: true }).scan.findings.filter((x: Raw) => x.check === 'secrets.key_in_history');
  assert.deepEqual(hist, []);
});

test('G1 history: an example env file holding placeholders gives nothing', () => {
  const env = ['STRIPE_SECRET_KEY=changeme', 'DATABASE_URL=<your database url>', 'SESSION_SECRET=your-secret-here', 'JWT_SECRET=xxxxxxxx', 'API_TOKEN=dummy', 'AUTH_TOKEN=test', 'SERVICE_KEY=SERVICE_KEY', 'MAIL_PASSWORD=example', 'SIGNING_KEY=', 'DATABASE_URL=postgres://user:password@db.acme-prod.net:5432/app', 'REDIS_URL=redis://:dummy@cache.acme-prod.net:6379', ''].join('\n');
  for (const name of ['.env.example', '.env.sample', '.env.template', '.env.dist', 'config.json.example']) {
    const dir = repo({ 'package.json': '{}', [name]: env }, { git: true });
    const hist = scan(dir, { audit: false, history: true }).scan.findings.filter((x: Raw) => x.check === 'secrets.key_in_history');
    assert.deepEqual(hist, [], name);
  }
});

test('G1 history: a changed example file never says the file is no longer in the tree', () => {
  const real = ['Hq7', 'Zx2Lm9Np4Rt8Wy1Bk3Dc6Jf5Gs0'].join('');
  const dir = repo({ 'package.json': '{}', '.env.example': `SESSION_SIGNING_SECRET=${real}\n` }, { git: true });
  fs.writeFileSync(path.join(dir, '.env.example'), 'SESSION_SIGNING_SECRET=changeme\n');
  gitc(dir, 'placeholder');
  const hist = scan(dir, { audit: false, history: true }).scan.findings.filter((x: Raw) => x.check === 'secrets.key_in_history');
  assert.equal(hist.length, 1);
  assert.equal(hist[0]!.severity, 'high'); // a key of valid structure keeps its severity in an example file too (docs/reference.md)
  assert.match(hist[0]!.title, /replace with a placeholder/);
  assert.match(hist[0]!.title, /file is still in the tree/);
  assert.ok(!hist[0]!.title.includes('no longer in the tree'));
});

test('G1 history: a removed real env file is still high and says no longer in the tree', () => {
  const real = ['Hq7', 'Zx2Lm9Np4Rt8Wy1Bk3Dc6Jf5Gs0'].join('');
  const dir = repo({ 'package.json': '{}', '.env': `SESSION_SIGNING_SECRET=${real}\n` }, { git: true });
  fs.rmSync(path.join(dir, '.env'));
  gitc(dir, 'remove env');
  const hist = scan(dir, { audit: false, history: true }).scan.findings.filter((x: Raw) => x.check === 'secrets.key_in_history');
  assert.equal(hist.length, 1);
  assert.equal(hist[0]!.severity, 'high');
  assert.match(hist[0]!.title, /no longer in the tree/);
});
