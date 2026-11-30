import test from 'node:test';
import assert from 'node:assert/strict';
import { scanFx, checks, find } from './helpers.js';

test('unresolved links are low review items', () => {
  const r = scanFx('flows-pos');
  const l = find(r, 'flows.link_unresolved');
  assert.deepEqual(l.map((f) => f.resource).sort(), ['/gone', '/settings/billing', '/terms']);
  for (const f of l) { assert.equal(f.severity, 'low'); assert.equal(f.confidence, 'likely'); }
});
test('swallowed payment catch next to a paid status write', () => {
  const r = scanFx('flows-pos');
  const s = find(r, 'flows.payment_catch_swallowed');
  assert.deepEqual(s.map((f) => `${f.file}:${f.line}`).sort(), ['app/api/pay/route.ts:3', 'app/api/pay2/route.ts:4']);
});
test('negative: existing routes, dynamic, catch-all, groups, public, external, template links, handled catches', () => {
  assert.deepEqual(checks(scanFx('flows-neg'), 'flows.'), []);
});
test('basePath, i18n, rewrites, redirects and public files resolve', () => {
  const r = scanFx('flows-links');
  assert.deepEqual(find(r, 'flows.link_unresolved').map((f) => f.resource), ['/missing']);
});
