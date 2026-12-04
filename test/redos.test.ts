import test from 'node:test';
import assert from 'node:assert/strict';
import { growth } from './growth.js';
import { springFileAuth, aspNetFileAuth, findEntryPoints } from '../src/entrypoints.js';

// The two file-wide auth rules used to be single regexes with overlapping quantifiers. They are kept here word for word as the
// reference for "the same matches", and the adversarial inputs below time the real code, never the reference.
const SPRING_REF = /@(?:PreAuthorize|Secured|RolesAllowed)[^\n]*\n(?:@\w+[^\n]*\n)*\s*(?:public\s+|open\s+)?class\b/;
const ASPNET_REF = /\[Authorize[^\]]*\]\s*(?:\[[^\]]+\]\s*)*(?:public\s+)?(?:sealed\s+)?class\b/;

const file = (rel: string, text: string) => ({ rel, text, lines: text.split('\n') });

const slowIn = (name: string, make: (n: number) => string, work: (input: string) => unknown, n?: number): string[] => {
  const g = growth(make, work, n);
  return g.slow ? [`${name}: ${g.small.toFixed(1)} ms -> ${g.big.toFixed(0)} ms (x${g.ratio.toFixed(0)})`] : [];
};

test('redos: a Spring file of stacked annotation lines does not grow faster than linearly', () => {
  // CodeQL js/redos: starts with "@Secured\n@" and then many "00\n@" repetitions; the old regex took exponential time.
  const make = (n: number): string => `import org.springframework.web.bind.annotation.GetMapping;\n@GetMapping("/x")\n@Secured\n${'@00\n'.repeat(n / 4)}x`;
  assert.deepEqual(slowIn('entry points', make, (t) => findEntryPoints([file('A.java', t)])), []);
});

test('redos: long adversarial inputs grow linearly for both file-wide rules', () => {
  const cases: [string, (n: number) => string, (t: string) => boolean][] = [
    ['spring', (n) => `@Secured\n${'@00\n'.repeat(n / 4)}x`, springFileAuth],
    ['spring many heads', (n) => `${'@Secured\n'.repeat(n / 9)}x`, springFileAuth],
    ['aspnet', (n) => '[Authorize]'.repeat(n / 11), aspNetFileAuth],
    ['aspnet spaced', (n) => `[Authorize]${' [a]'.repeat(n / 4)}x`, aspNetFileAuth],
  ];
  const slow = cases.flatMap(([name, make, fn]) => slowIn(name, make, (t) => { assert.equal(fn(t), false, name); }));
  assert.deepEqual(slow, []);
});

test('redos: the growth check does catch the old regexes (it is not a test that passes on anything)', () => {
  // Quadratic shapes that are still cheap enough to run: the old ASP.NET rule and the old "\\s*-?\\s*" form.
  const old = slowIn('old aspnet', (n) => '[Authorize]'.repeat(n / 11), (t) => ASPNET_REF.test(t), 10_000);
  assert.equal(old.length, 1, 'the old ASP.NET regex must be flagged');
  const spaces = slowIn('old target rule', (n) => ' '.repeat(n), (t) => /^\s*-?\s*target:\s*(\d+)/.test(t));
  assert.equal(spaces.length, 1, 'the old adjacent \\s* form must be flagged');
  assert.deepEqual(slowIn('new target rule', (n) => ' '.repeat(n), (t) => /^\s*(?:-\s*)?target:\s*(\d+)/.test(t)), []);
});

// Small deterministic generator (no Math.random) so a failure repeats.
const rng = (seed: number) => () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 2 ** 32; };
function corpus(tokens: readonly string[], count: number, seed: number): string[] {
  const next = rng(seed);
  return Array.from({ length: count }, () => Array.from({ length: Math.floor(next() * 14) }, () => tokens[Math.floor(next() * tokens.length)]).join(''));
}

test('redos: the Spring rule matches exactly what the old regex matched', () => {
  const tokens = ['@Secured', '@PreAuthorize("x")', '@RolesAllowed', '@Foo', '@0', '@', '\n', '\n', ' ', '\t', '\r\n', 'class', 'public ', 'open ', 'x', 'public', ' Foo {'];
  let hits = 0;
  for (const text of corpus(tokens, 40000, 7)) {
    const want = SPRING_REF.test(text);
    if (want) hits++;
    assert.equal(springFileAuth(text), want, JSON.stringify(text));
  }
  assert.ok(hits > 500, `the corpus must contain matches (${hits})`);
});

test('redos: the ASP.NET rule matches exactly what the old regex matched', () => {
  const tokens = ['[Authorize', '[Authorize]', '[Authorize(Roles = "a")]', '[Foo]', '[', ']', ' ', '\n', '\t', 'public ', 'sealed ', 'class', 'x', 'public', '[Http'];
  let hits = 0;
  for (const text of corpus(tokens, 40000, 11)) {
    const want = ASPNET_REF.test(text);
    if (want) hits++;
    assert.equal(aspNetFileAuth(text), want, JSON.stringify(text));
  }
  assert.ok(hits > 500, `the corpus must contain matches (${hits})`);
});

test('redos: named examples keep their meaning', () => {
  assert.equal(springFileAuth('@PreAuthorize("x")\n@Foo(1)\npublic class A {}'), true);
  assert.equal(springFileAuth('@Secured\n  open class A'), true);
  assert.equal(springFileAuth('@Secured\n@Foo\nclass A'), true);
  assert.equal(springFileAuth('@Secured\nvoid f() {}\nclass A'), false);
  assert.equal(aspNetFileAuth('[Authorize]\n[ApiController]\npublic sealed class A'), true);
  assert.equal(aspNetFileAuth('[Authorize] public void M()'), false);
});

test('redos: an unterminated attribute run is read once, not once per attribute', () => {
  assert.deepEqual(slowIn('unterminated', (n) => `[HttpGet]\n${'[Authorize'.repeat(n / 10)}`, (t) => { assert.equal(aspNetFileAuth(t), false); findEntryPoints([file('A.cs', t)]); }), []);
  assert.equal(aspNetFileAuth('[Authorize] [Foo'), false);
  assert.equal(aspNetFileAuth('[Authorize\n[Authorize]\nclass A'), true);
});
