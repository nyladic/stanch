import test from 'node:test';
import assert from 'node:assert/strict';
import { scanFx } from './helpers.js';

test('map: routes, tables, env, client files, stack', () => {
  const { map } = scanFx('map-app');
  const routes = map.routes.map((r) => `${r.kind}:${r.path}`).sort();
  assert.deepEqual(routes, ['api:/api/items', 'api:/api/old', 'page:/', 'page:/items/:id', 'page:/legacy']);
  assert.deepEqual(map.routes.find((r) => r.path === '/api/items')!.methods, ['GET', 'POST']);
  assert.deepEqual(map.tables.map((t) => [t.name, t.rls]), [['public.items', true]]);
  assert.equal(map.migrations[0]!.file, 'supabase/migrations/0001.sql');
  const env = Object.fromEntries(map.env.map((e) => [e.name, e]));
  assert.ok(env['NEXT_PUBLIC_URL']!.uses.some((u) => u.file === 'app/page.tsx' && u.line === 2));
  assert.ok(env['SECRET_THING']!.uses.some((u) => u.file === 'app/api/items/route.ts'));
  assert.ok(env['SECRET_THING']!.declared);
  assert.deepEqual(map.clientFiles, ['app/page.tsx', 'pages/legacy.tsx']);
  assert.equal(map.stack.name, 'next+supabase');
  assert.equal(map.stack.supported, true);
});
test('claims: promise-like sentences from README and landing page, with file and line', () => {
  const { map } = scanFx('claims');
  const texts = map.claims.map((c) => c.text);
  assert.ok(texts.some((t) => /never store your card details/i.test(t)));
  assert.ok(texts.some((t) => /End-to-end encrypted/i.test(t)));
  assert.ok(texts.some((t) => /Rate limited/i.test(t)));
  assert.ok(texts.some((t) => t.includes('99.9% uptime')));
  assert.ok(!texts.some((t) => /Built with love|Click here/.test(t)));
  const c = map.claims.find((x) => x.text.includes('card details'));
  assert.equal(c!.file, 'README.md'); assert.equal(c!.line, 3);
  assert.match(c!.claim_id, /^C-\d{3}$/);
});
