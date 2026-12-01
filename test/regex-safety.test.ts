import test from 'node:test';
import assert from 'node:assert/strict';
import { buildContext, hasUseClient } from '../src/context.js';
import { replay } from '../src/checks/sql-replay.js';
import { escapeRegExp, identifierPattern } from '../src/text.js';
import { repo } from './helpers.js';

const FAST = { timeout: 2000 };

test('hasUseClient stays fast on comment runs built to make a regex backtrack', FAST, () => {
  assert.equal(hasUseClient(`/*${'*//*'.repeat(40)}x`), false);
  assert.equal(hasUseClient(`${'// a\n'.repeat(20000)}'use client'`), true);
});

test('hasUseClient finds the directive only before any code', () => {
  assert.ok(hasUseClient("'use client'\nexport {}"));
  assert.ok(hasUseClient('  "use client";'));
  assert.ok(hasUseClient("/* licence */\n// note\n'use client'"));
  assert.ok(hasUseClient("/*/ odd */ 'use client'"));
  assert.ok(!hasUseClient("import x from 'y'\n'use client'"));
  assert.ok(!hasUseClient("/* never closed 'use client'"));
  assert.ok(!hasUseClient("// no newline 'use client'"));
});

const policyRoles = (sql: string): string[] | undefined => {
  const dir = repo({ 'supabase/migrations/001.sql': `create table public.t (id int);\n${sql}\n` });
  return [...(replay(buildContext(dir)).tables.get('public.t')?.policies.values() ?? [])][0]?.roles;
};

test('policy roles stay fast on a long run of quotes', FAST, () => {
  policyRoles(`create policy p on public.t for select to ${'"'.repeat(40)}!;`);
});

test('policy roles are read the same as before', () => {
  assert.deepEqual(policyRoles('create policy p on public.t for select to authenticated, anon using (true);'), ['authenticated', 'anon']);
  assert.deepEqual(policyRoles('create policy p on public.t for select to "Admins" with check (true);'), ['"admins"']);
  assert.deepEqual(policyRoles('create policy p on public.t for select to public;'), ['public']);
});

test('escapeRegExp makes every special character literal', () => {
  const nasty = 'a.b*c+d?e^f$g{h}i(j)k|l[m]n\\o/p';
  assert.ok(new RegExp(`^${escapeRegExp(nasty)}$`).test(nasty));
  assert.ok(!new RegExp(escapeRegExp('a.b')).test('axb'));
});

test('identifierPattern matches the whole name only, even with $ or a backslash', () => {
  assert.ok(identifierPattern('$db').test('await $db.query()'));
  assert.ok(!identifierPattern('db').test('mydb.query()'));
  assert.ok(!identifierPattern('a.b').test('axb'));
  assert.ok(identifierPattern('a\\b').test('x = a\\b'));
});
