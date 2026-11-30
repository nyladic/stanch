import test from 'node:test';
import assert from 'node:assert/strict';
import { scanFx, checks, find } from './helpers.js';

test('service-role route without identity check is a likely hint', () => {
  const r = scanFx('auth-pos');
  const hits = find(r, 'auth.service_role_no_identity');
  assert.deepEqual(hits.map((f) => f.resource).sort(), ['/api/direct', '/api/things']);
  for (const h of hits) { assert.equal(h.confidence, 'likely'); assert.equal(h.severity, 'critical'); }
});
test('client-side-only admin gate is a likely hint', () => {
  const r = scanFx('auth-pos');
  assert.deepEqual(find(r, 'auth.client_admin_gate').map((f) => f.file), ['app/panel/page.tsx']);
});
test('user_metadata trusted for a role in code', () => {
  assert.deepEqual(find(scanFx('auth-pos'), 'db.user_metadata_trust').map((f) => f.file), ['app/trust/route.ts']);
});
test('negative: wrapper that calls getUser, inline getUser, webhook, no service role, server-gated admin', () => {
  assert.deepEqual(checks(scanFx('auth-neg'), 'auth.'), []);
});
