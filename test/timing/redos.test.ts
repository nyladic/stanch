import test from 'node:test';
import assert from 'node:assert/strict';
import { growth, timeOnce, best, verdict } from './growth.js';
import { springFileAuth, aspNetFileAuth, findEntryPoints } from '../../src/entrypoints.js';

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

test('redos: an unterminated attribute run is read once, not once per attribute', () => {
  assert.deepEqual(slowIn('unterminated', (n) => `[HttpGet]\n${'[Authorize'.repeat(n / 10)}`, (t) => { assert.equal(aspNetFileAuth(t), false); findEntryPoints([file('A.cs', t)]); }), []);
  assert.equal(aspNetFileAuth('[Authorize] [Foo'), false);
  assert.equal(aspNetFileAuth('[Authorize\n[Authorize]\nclass A'), true);
});

test('a hang is cut off at the cap and reported, not waited for', () => {
  // An exponential regex on 45 characters runs for hours. With a 300 ms cap it must come back as Infinity in well under 5 s.
  const started = Date.now();
  const exponential = /^(a+)+$/;
  assert.equal(timeOnce(() => exponential.test(`${'a'.repeat(45)}!`), 300), Infinity);
  assert.equal(best(() => exponential.test(`${'a'.repeat(45)}!`), 300), Infinity);
  assert.ok(Date.now() - started < 5000, `took ${Date.now() - started} ms`);
  assert.ok(verdict(1, Infinity).slow, 'an Infinity timing is a slow verdict');
  assert.ok(Number.isFinite(timeOnce(() => 1)), 'a normal call still returns its time');
});
