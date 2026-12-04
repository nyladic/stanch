import test from 'node:test';
import { STRIPE_LIVE_HISTORY } from './fake-secrets.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { scanFx, fxFilled, checks, find, type Raw } from './helpers.js';

test('service role in a browser-reachable file is critical, traced through imports', () => {
  const r = scanFx(fxFilled('secrets-pos'));
  const hits = find(r, 'secrets.service_role_browser');
  const files = hits.map((f) => f.file).sort();
  assert.deepEqual(files, ['app/dash/Panel.tsx', 'lib/shared.ts']);
  for (const h of hits) assert.equal(h.severity, 'critical');
  assert.equal(hits.filter((h) => h.file === 'app/dash/Panel.tsx').length, 1, 'env name and jwt in one file merge');
});
test('known key patterns, webhook secret, sb_secret and private key block', () => {
  const r = scanFx(fxFilled('secrets-pos'));
  const live = find(r, 'secrets.key_pattern', 'lib/pay.js');
  assert.ok(live.some((f) => /stripe/i.test(f.title) && f.severity === 'critical'));
  assert.ok(live.some((f) => /aws/i.test(f.title)));
  assert.equal(find(r, 'secrets.webhook_secret', 'app/api/hook/route.ts')[0]!.severity, 'high');
  assert.ok(find(r, 'secrets.key_pattern', 'lib/sb.ts').length === 1);
  const pem = find(r, 'secrets.key_pattern', 'lib/keys.pem.ts');
  assert.equal(pem.length, 1);
  assert.ok(!JSON.stringify(r.scan).includes('MIIEzzzz'));
});
test('negative: server-only service key, anon jwt, example env do not fire', () => {
  const r = scanFx(fxFilled('secrets-neg'));
  assert.deepEqual(checks(r, 'secrets.'), []);
});
test('vite: only files reached from the entry are browser files', () => {
  const r = scanFx(fxFilled('secrets-vite'));
  assert.deepEqual(find(r, 'secrets.service_role_browser').map((f) => f.file), ['src/api.ts']);
  assert.equal(find(r, 'secrets.service_role_browser', 'src/orphan.ts').length, 0);
  assert.ok(find(r, 'secrets.key_pattern', 'src/orphan.ts').length === 1);
  assert.deepEqual(r.map.clientFiles.sort(), ['src/api.ts', 'src/main.tsx']);
});
test('test keys are low, and a live key keeps its severity even in a test path', () => {
  const r = scanFx(fxFilled('secrets-test'));
  const all = checks(r, 'secrets.');
  assert.ok(all.length >= 3);
  const live = all.find((f) => f.file === 'tests/sample.js' && /live/i.test(f.title));
  assert.equal(live!.severity, 'critical', 'the key kind decides, not the folder');
  assert.ok(all.filter((f) => f.file === 'app/page.tsx').every((f) => f.severity === 'low'));
});
test('git history: removed live key is high, names the commit, no duplicate of tree keys', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-hist-'));
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')));
  const g = (...a: Raw[]) => execFileSync('git', ['-c', 'core.fsmonitor=false', '-c', 'user.name=t', '-c', 'user.email=t@example.com', ...a], { cwd: dir, env, stdio: 'pipe' }).toString();
  g('init', '-q');
  fs.writeFileSync(path.join(dir, '.env'), `STRIPE=${STRIPE_LIVE_HISTORY}\n`);
  g('add', '-f', '.'); g('commit', '-qm', 'add env');
  const sha = g('rev-parse', 'HEAD').trim();
  fs.rmSync(path.join(dir, '.env')); fs.writeFileSync(path.join(dir, 'a.js'), 'x');
  g('add', '-A'); g('commit', '-qm', 'rm env');
  const r = scanFx(dir, { history: true });
  const h = find(r, 'secrets.key_in_history');
  assert.equal(h.length, 1);
  assert.equal(h[0]!.severity, 'high');
  assert.ok(h[0]!.title.includes(sha.slice(0, 7)));
  assert.ok(!JSON.stringify(r.scan).includes(STRIPE_LIVE_HISTORY));
  assert.equal(r.scan.tools['git'], 'ran');
});
