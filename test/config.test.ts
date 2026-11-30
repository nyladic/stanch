import test from 'node:test';
import assert from 'node:assert/strict';
import { scanFx, checks, find } from './helpers.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scan } from '../src/scan.js';
import { fx } from './helpers.js';

test('any origin with credentials is medium; reflected origin on user data is high', () => {
  const r = scanFx('config-pos');
  const c = find(r, 'config.cors_credentials');
  const by = Object.fromEntries(c.map((f) => [f.file, f.severity]));
  assert.deepEqual(by, { 'api.ts': 'medium', 'reflect.ts': 'high', 'server.js': 'medium' });
});
test('negative: wildcard without credentials, credentials with a fixed origin', () => {
  assert.deepEqual(checks(scanFx('config-neg'), 'config.'), []);
});
test('npm audit: snapshot is used, no lockfile is noted, live failure is partial', () => {
  const snap = JSON.stringify({ vulnerabilities: { 'left-pad': { name: 'left-pad', severity: 'high', isDirect: true, range: '<2', via: [{ source: 1, name: 'left-pad', title: 'Bad thing', url: 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc', severity: 'high' }] } } });
  const p = path.join(os.tmpdir(), `audit-snap-${process.pid}.json`); fs.writeFileSync(p, snap);
  const r = scan(fx('config-lock'), { history: false, auditSnapshot: p });
  const d = find(r, 'config.dependency_advisory');
  assert.equal(d.length, 1); assert.equal(d[0]!.resource, 'left-pad'); assert.equal(d[0]!.severity, 'high');
  assert.ok(d[0]!.evidence.includes('GHSA-aaaa-bbbb-cccc'));
  assert.equal(r.scan.tools['npmAudit'], 'snapshot');
  assert.equal(r.scan.status, 'done');
  const n = scan(fx('config-nolock'), { history: false });
  assert.match(n.scan.tools['npmAudit']!, /^skipped/);
  const f = scan(fx('config-lock'), { history: false, npmBin: '/nonexistent/npm' });
  assert.equal(f.scan.status, 'partial');
  assert.match(f.scan.tools['npmAudit']!, /^failed/);
  assert.ok(f.scan.errors.length >= 1);
});
