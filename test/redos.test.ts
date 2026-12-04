import test from 'node:test';
import assert from 'node:assert/strict';
import { springFileAuth, aspNetFileAuth, findEntryPoints } from '../src/entrypoints.js';

// The two file-wide auth rules used to be single regexes with overlapping quantifiers. They are kept here word for word as the
// reference for "the same matches", and the adversarial inputs below time the real code, never the reference.
const SPRING_REF = /@(?:PreAuthorize|Secured|RolesAllowed)[^\n]*\n(?:@\w+[^\n]*\n)*\s*(?:public\s+|open\s+)?class\b/;
const ASPNET_REF = /\[Authorize[^\]]*\]\s*(?:\[[^\]]+\]\s*)*(?:public\s+)?(?:sealed\s+)?class\b/;

const ms = (fn: () => void): number => { const t = process.hrtime.bigint(); fn(); return Number(process.hrtime.bigint() - t) / 1e6; };
const file = (rel: string, text: string) => ({ rel, text, lines: text.split('\n') });

test('redos: a Spring file of stacked annotation lines is read in well under 50 ms', () => {
  // CodeQL js/redos: starts with "@Secured\n@" and then many "00\n@" repetitions; the old regex took exponential time.
  const text = `import org.springframework.web.bind.annotation.GetMapping;\n@GetMapping("/x")\n@Secured\n${'@00\n'.repeat(27)}x`;
  const took = ms(() => { findEntryPoints([file('A.java', text)]); });
  assert.ok(took < 50, `took ${took} ms`);
});

test('redos: long adversarial inputs stay linear for both file-wide rules', () => {
  const spring = `@Secured\n${'@00\n'.repeat(20000)}x`;
  const springMany = '@Secured\n'.repeat(20000) + 'x';
  const aspnet = '[Authorize]'.repeat(8000);
  const aspnetSpaced = `[Authorize]${' [a]'.repeat(16000)}x`;
  for (const [name, fn, input] of [['spring', springFileAuth, spring], ['spring many heads', springFileAuth, springMany], ['aspnet', aspNetFileAuth, aspnet], ['aspnet spaced', aspNetFileAuth, aspnetSpaced]] as const) {
    const took = ms(() => { assert.equal(fn(input), false, name); });
    assert.ok(took < 50, `${name} took ${took} ms`);
  }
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
  const text = `[HttpGet]\n${'[Authorize'.repeat(10000)}`;
  const took = ms(() => { assert.equal(aspNetFileAuth(text), false); findEntryPoints([file('A.cs', text)]); });
  assert.ok(took < 50, `took ${took} ms`);
  assert.equal(aspNetFileAuth('[Authorize] [Foo'), false);
  assert.equal(aspNetFileAuth('[Authorize\n[Authorize]\nclass A'), true);
});
