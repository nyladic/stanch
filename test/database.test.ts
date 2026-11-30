import test from 'node:test';
import assert from 'node:assert/strict';
import { scanFx, checks, find } from './helpers.js';

test('db-pos: missing RLS is certain; name hints are likely and medium', () => {
  const r = scanFx('db-pos');
  const miss = find(r, 'db.rls_missing');
  assert.deepEqual(miss.map((f) => f.resource), ['public.notes']);
  assert.equal(miss[0]!.confidence, 'certain');
  assert.equal(miss[0]!.severity, 'critical');
  assert.equal(miss[0]!.file, 'supabase/migrations/0001.sql');
  assert.equal(miss[0]!.line, 1);
  const pt = find(r, 'db.policy_true_hint');
  assert.deepEqual(pt.map((f) => f.resource), ['public.messages']);
  assert.equal(pt[0]!.confidence, 'likely'); assert.equal(pt[0]!.severity, 'medium');
  const b = find(r, 'db.bucket_public_hint').map((f) => f.resource).sort();
  assert.deepEqual(b, ['invoices', 'kyc-docs']);
  assert.ok(find(r, 'db.bucket_public_hint').every((f) => f.confidence === 'likely' && f.severity === 'medium'));
  const up = find(r, 'db.update_no_check');
  assert.deepEqual(up.map((f) => f.resource), ['public.profiles']);
});
test('db-neg: countries lookup, avatars bucket, with check, column grant, other schemas', () => {
  const r = scanFx('db-neg');
  assert.deepEqual(checks(r, 'db.').map((f) => `${f.check}:${f.resource}`), ['db.rls_missing:public.private_stuff']);
});
test('db-neg2: service_role-only policy is fine, create order does not matter', () => {
  assert.deepEqual(checks(scanFx('db-neg2'), 'db.'), []);
});
test('replay: later disable, drop policy, alter policy change the result', () => {
  const r = scanFx('db-replay');
  const got = checks(r, 'db.').map((f) => `${f.check}:${f.resource}`).sort();
  assert.deepEqual(got, ['db.policy_true_hint:public.orders', 'db.rls_missing:public.notes'].sort());
  // o1 was altered away, o2 (insert with check true) remains: still two distinct policies tracked by name
  assert.equal(find(r, 'db.policy_true_hint')[0]!.evidence.includes('with check (true)'), true);
});
test('two different problems three lines apart stay two findings', () => {
  const r = scanFx('db-replay');
  // orders policy o2 and carts table are near each other in the first migration
  const lines = checks(r, 'db.').map((f) => f.line);
  assert.equal(new Set(checks(r, 'db.').map((f) => f.id)).size, checks(r, 'db.').length);
  assert.ok(lines.length >= 2);
});
test('db-adv: security definer, views, storage.objects, user_metadata', () => {
  const r = scanFx('db-adv');
  assert.deepEqual(find(r, 'db.security_definer').map((f) => f.resource), ['public.risky']);
  assert.deepEqual(find(r, 'db.view_no_invoker').map((f) => f.resource), ['public.item_view']);
  assert.deepEqual(find(r, 'db.storage_objects_policy').map((f) => f.resource), ['storage.objects/any upload']);
  assert.equal(find(r, 'db.user_metadata_trust').length >= 1, true);
});
