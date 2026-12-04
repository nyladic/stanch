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

// ---- a rewrite source is repo content: its custom parameter pattern must not become a backtracking regex

test('a rewrite source with a stacked repeat is read as a plain parameter and stays fast', FAST, async () => {
  const { convertSource } = await import('../src/checks/flows.js');
  const re = convertSource('/x/:id([a-z]+[a-z]+[a-z]+[a-z]+[a-z]+[a-z]+)');
  assert.ok(re);
  const t = process.hrtime.bigint();
  assert.equal(re.test(`/x/${'a'.repeat(60)}/!`), false);
  assert.ok(Number(process.hrtime.bigint() - t) / 1e6 < 50);
  assert.ok(re.test('/x/abc'), 'the plain parameter still matches an ordinary value');
});

test('a rewrite source keeps the meaning of a simple custom parameter pattern', async () => {
  const { convertSource } = await import('../src/checks/flows.js');
  const digits = convertSource('/p/:id(\\d+)');
  assert.ok(digits?.test('/p/42') && !digits.test('/p/ab'));
  // The group follows the `:name` parameter, which is how the table has always read it.
  const either = convertSource('/p/:kind(a|b)');
  assert.ok(either?.test('/p/xa') && !either.test('/p/xc'));
  const year = convertSource('/y/:n([0-9]{4})');
  assert.ok(year?.test('/y/x2026') && !year.test('/y/x26'));
});

test('a rewrite source with an unclosed group ends instead of looping', FAST, async () => {
  const { convertSource } = await import('../src/checks/flows.js');
  const re = convertSource('/a/(b');
  assert.ok(re === null || re.test('/a/(b'));
});

// ---- glob and route-pattern regexes are built from repo folder names and config

test('a run of ** globs and a run of catch-all segments stay fast', FAST, async () => {
  const { globRe } = await import('../src/fix/scope.js');
  const { patternRegex } = await import('../src/context.js');
  const ms = (fn: () => void): number => { const t = process.hrtime.bigint(); fn(); return Number(process.hrtime.bigint() - t) / 1e6; };
  const glob = globRe('**/**/**/**/**/**/**/x');
  assert.ok(ms(() => { assert.equal(glob.test(`${'a/'.repeat(300)}y`), false); }) < 50);
  const route = patternRegex('/*a/*b/*c/*d/*e/*f');
  assert.ok(ms(() => { assert.equal(route.test(`/${'a/'.repeat(300)}/`), false); }) < 50);
});

test('globRe and patternRegex keep their meaning for ordinary patterns', async () => {
  const { globRe } = await import('../src/fix/scope.js');
  const { patternRegex } = await import('../src/context.js');
  const cases: [string, string, boolean][] = [
    ['**/migrations/**', 'a/b/migrations/001.sql', true], ['**/migrations/**', 'migrations/x', true], ['**/migrations/**', 'a/migrate/x', false],
    ['**/**/x', 'x', true], ['**/**/x', 'a/b/x', true], ['**/**/x', 'a/b/y', false], ['src/**', 'src/a/b', true], ['src/***', 'src/a/b', true],
    ['*.ts', 'a.ts', true], ['*.ts', 'a/b.ts', false], ['a?c', 'abc', true], ['a?c', 'a/c', false], ['A.TS', 'a.ts', true],
  ];
  for (const [glob, rel, want] of cases) assert.equal(globRe(glob).test(rel), want, `${glob} on ${rel}`);
  const route: [string, string, boolean][] = [
    ['/blog/*slug', '/blog/a/b/c', true], ['/blog/*slug', '/blog', false], ['/docs/*p?', '/docs', true], ['/docs/*p?', '/docs/a/b', true],
    ['/u/:id', '/u/7', true], ['/u/:id', '/u/7/x', false], ['/', '/', true], ['/a/:b/*c', '/a/1/2/3', true],
  ];
  for (const [pattern, url, want] of route) assert.equal(patternRegex(pattern).test(url), want, `${pattern} on ${url}`);
});
