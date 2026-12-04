import test from 'node:test';
import assert from 'node:assert/strict';
import { buildContext, hasUseClient } from '../src/context.js';
import { replay } from '../src/checks/sql-replay.js';
import { escapeRegExp, identifierPattern } from '../src/text.js';
import { repo } from './helpers.js';
import { sweepSecrets, isPlaceholderValue } from '../src/secret.js';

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

// ---- URL userinfo masking: any scheme length, linear time

const maskedUserinfo = (url: string): boolean => sweepSecrets(url).includes('[userinfo masked]');
const OLD_USERINFO = /\b([a-z][a-z0-9+.-]*:\/\/)([^\s\/?#"'`<>]+)@/gi;

test('a URL with a long valid scheme still has its password masked', () => {
  const scheme = `a${'b'.repeat(59)}`;
  assert.equal(scheme.length, 60);
  const out = sweepSecrets(`url = ${scheme}://user:hunter2hunter2@host/db`);
  assert.ok(!out.includes('hunter2hunter2'), out);
  assert.ok(out.includes(`${scheme}://[userinfo masked]@host`), out);
  assert.ok(maskedUserinfo('postgres://u:pw12345678@h/db') && maskedUserinfo('git+ssh://u:pw12345678@h/r'));
});

test('userinfo masking finds the same URLs as the old unbounded pattern', () => {
  const next = ((seed: number) => () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 2 ** 32; })(5);
  const tokens = ['a://u:p@', 'x://q@', '9a://v:w@', 'a', 'B', '9', '+', '.', '-', '_', '://', ':', '/', '@', 'u:p', ' ', 'x@', 'http', '?', '"', 'z'];
  let hits = 0;
  for (let i = 0; i < 30000; i++) {
    const text = Array.from({ length: Math.floor(next() * 12) }, () => tokens[Math.floor(next() * tokens.length)]).join('');
    const want = [...text.matchAll(OLD_USERINFO)].map((m) => `${m.index}:${m[0]}`);
    if (want.length > 0) hits++;
    const masked = sweepSecrets(text);
    // every old match whose password is not a placeholder must be masked; compare through the masked text
    const expected = text.replace(OLD_USERINFO, (m: string, scheme: string, info: string) => {
      const pw = info.includes(':') ? info.slice(info.indexOf(':') + 1) : info;
      return isPlaceholderValue(pw) || info === '[userinfo masked]' ? m : `${scheme}[userinfo masked]@`;
    });
    if (!/(?:password|secret|token|key|pass|pwd)/i.test(text)) assert.equal(masked.split('[userinfo masked]').length, expected.split('[userinfo masked]').length, JSON.stringify(text));
  }
  assert.ok(hits > 500, `matches in the corpus: ${hits}`);
});
