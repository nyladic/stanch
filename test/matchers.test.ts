import test from 'node:test';
import assert from 'node:assert/strict';
import { growth } from './growth.js';
import { globMatcher, routeMatcher, rewriteMatcher } from '../src/matchers.js';

// The patterns below used to be compiled into regexes. These reference builders are those regexes, kept word for word, so the
// matchers are checked against what the old code accepted. They only ever see short inputs.
const REGEX_SPECIAL = /[.*+?^${}()|[\]\\/]/g;
function oldGlob(glob: string): RegExp {
  let pattern = '';
  for (let index = 0; index < glob.length; index++) {
    const char = glob.charAt(index);
    if (char === '*' && glob.charAt(index + 1) === '*') {
      if (glob.charAt(index + 2) === '/') { pattern += '(?:.*/)?'; index += 2; } else { pattern += '.*'; index += 1; }
    } else if (char === '*') pattern += '[^/]*';
    else if (char === '?') pattern += '[^/]';
    else pattern += char.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${pattern}$`, 'i');
}
function oldRoute(pattern: string): RegExp {
  if (pattern === '/') return /^\/$/;
  let re = '';
  let catchAll = false;
  for (const seg of pattern.split('/').filter(Boolean)) {
    const star = seg.startsWith('*') && !catchAll;
    if (star) catchAll = true;
    if (star && seg.endsWith('?')) re += '(?:/.+)?';
    else if (star) re += '/.+';
    else if (seg.startsWith('*')) re += seg.endsWith('?') ? '(?:/[^/]+)?' : '/[^/]+';
    else if (seg.startsWith(':')) re += '/[^/]+';
    else re += '/' + seg.replace(REGEX_SPECIAL, '\\$&');
  }
  return new RegExp(`^${re || '/'}/?$`);
}
function oldRewrite(source: string): RegExp {
  let pattern = '';
  let i = 0;
  while (i < source.length) {
    const param = /^:\w+([*+?])?/.exec(source.slice(i));
    if (param) {
      const modifier = param[1];
      if (modifier) pattern = pattern.replace(/\/$/, '');
      pattern += modifier === '*' ? '(?:/.*)?' : modifier === '+' ? '(?:/.+)' : modifier === '?' ? '(?:/[^/]+)?' : '[^/]+';
      i += param[0].length;
      continue;
    }
    pattern += source.charAt(i).replace(/[.*+?^${}|[\]\\]/g, '\\$&');
    i++;
  }
  return new RegExp(`^${pattern}/?$`);
}

const rng = (seed: number) => () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 2 ** 32; };
function corpus(tokens: readonly string[], count: number, seed: number, max: number): string[] {
  const next = rng(seed);
  return Array.from({ length: count }, () => Array.from({ length: Math.floor(next() * max) }, () => tokens[Math.floor(next() * tokens.length)]).join(''));
}

test('glob matcher agrees with the old glob regex on a corpus', () => {
  const globs = corpus(['*', '**', '**/', '/', 'a', 'b', 'A', '?', '.', 'x', '***', 'i', '\u0130', '\u212a', 'k', '\u00df', 's'], 1500, 3, 7);
  const paths = corpus(['a', 'b', 'A', '/', '.', 'x', '\n', 'i', 'I', '\u0130', '\u212a', 'K', '\u00df', 'S'], 80, 5, 7);
  let hits = 0;
  for (const g of globs) {
    const re = oldGlob(g);
    const m = globMatcher(g);
    for (const p of paths) { const want = re.test(p); if (want) hits++; assert.equal(m(p), want, `${JSON.stringify(g)} on ${JSON.stringify(p)}`); }
  }
  assert.ok(hits > 1000, `matches in the corpus: ${hits}`);
});

test('route matcher agrees with the old route regex on a corpus', () => {
  const next = rng(9);
  const segs = ['a', 'b', ':id', '*rest', '*rest?', '*more', 'c.d'];
  const patterns = ['/', ...Array.from({ length: 400 }, () => `/${Array.from({ length: 1 + Math.floor(next() * 4) }, () => segs[Math.floor(next() * segs.length)]).join('/')}`)];
  const urls = ['/', '//', '/a', '/b', '/a/b', '/a/a', '/a/b/c', '/x/y/z', '/a/', '/c.d', '/cxd', '/a/b/c/d', '/a/b/a/b/a', '', '/a\n/b', ...corpus(['/a', '/b', '/x', '/'], 40, 4, 6)];
  let hits = 0;
  for (const p of patterns) {
    const re = oldRoute(p);
    const m = routeMatcher(p);
    for (const u of urls) { const want = re.test(u); if (want) hits++; assert.equal(m(u), want, `${p} on ${JSON.stringify(u)}`); }
  }
  assert.ok(hits > 1000, `matches in the corpus: ${hits}`);
});

test('rewrite matcher agrees with the old regex when the source has no group', () => {
  const sources = corpus(['/a', '/b', ':p', ':p*', ':p+', ':p?', '/', 'x', '.', '*'], 800, 12, 6);
  const urls = ['/', '/a', '/b', '/a/b', '/a/b/c', '/x', '/a/x', '/ax', '/a.', '/a/', '/b/a/b', '', '/a/b/c/d/e', ...corpus(['/a', '/b', '/x', '/', '.', 'a'], 30, 8, 6)];
  let hits = 0;
  for (const s of sources) {
    const re = oldRewrite(s);
    const m = rewriteMatcher(s);
    for (const u of urls) { const want = re.test(u); if (want) hits++; assert.equal(m(u), want, `${s} on ${JSON.stringify(u)}`); }
  }
  assert.ok(hits > 800, `matches in the corpus: ${hits}`);
});

test('a rewrite group is one plain parameter, never a pattern', () => {
  // A group that follows a parameter belongs to it. A lone group is one segment. A group that mentions . or / may span folders.
  const digits = rewriteMatcher('/p/:id(\\d+)');
  assert.ok(digits('/p/42') && digits('/p/a') && !digits('/p'));
  assert.ok(rewriteMatcher('/(en|fr)/about')('/en/about'));
  assert.ok(rewriteMatcher('/x/:path(.*)')('/x/a/b/c'));
  assert.ok(rewriteMatcher('/a/(b')('/a/(b'), 'an unclosed ( is a literal');
  assert.ok(!rewriteMatcher('/a/(b)')('/c/x'));
});

test('every matcher grows linearly on adversarial text (50,000 against 5,000 characters)', () => {
  const makers: [string, (n: number) => string][] = [
    ['a/ then y', (n) => `${'a/'.repeat(n / 2)}y`], ['a/ then /', (n) => `${'a/'.repeat(n / 2)}/`], ['a', (n) => 'a'.repeat(n)], ['/', (n) => '/'.repeat(n)],
    ['/a then newline', (n) => `${'/a'.repeat(n / 2)}\n`], ['ab then !', (n) => `${'ab'.repeat(n / 2)}!`], ['a. then b', (n) => `${'a.'.repeat(n / 2)}b`],
  ];
  const globs = ['**/**/**/**/**/**/x', '*a*a*a*a*a*a*b', '**/*a/**/*a/**/*b', '**a**a**a**a**b', 'a?a?a?a?a?a?b', '**/*.test.*', '**/migrations/**', '*a**a*a**a*b', '?'.repeat(60)];
  const routes = ['/*a/*b/*c/*d/*e/*f', '/*a?/*b?/*c?/*d?/*e?/*f?/Z', '/a/:b/:c/:d/:e/*f', '/:a/:b/:c/:d/:e/:f/Z', '/'];
  const rewrites = ['/x/(a+)(a+)(a+)(a+)(a+)(a+)Z', '/:a*/:b*/:c*/:d*/:e*/Z', '/:a+/:b+/:c+/:d+/Z', '/:a?/:b?/:c?/:d?/:e?/Z', '/a/((a+)+)$', '/(.*)(.*)(.*)(.*)Z', '/:a(.*)/:b(.*)/Z'];
  const slow: string[] = [];
  const check = (name: string, m: (t: string) => boolean, make: (n: number) => string, label: string): void => {
    const g = growth(make, m);
    if (g.slow) slow.push(`${name} on ${label}: ${g.small.toFixed(1)} ms -> ${g.big.toFixed(0)} ms (x${g.ratio.toFixed(0)})`);
  };
  for (const [label, make] of makers) {
    for (const g of globs) check(`glob ${g}`, globMatcher(g), make, label);
    for (const r of routes) check(`route ${r}`, routeMatcher(r), make, label);
    for (const w of rewrites) check(`rewrite ${w}`, rewriteMatcher(w), make, label);
  }
  assert.deepEqual(slow, []);
});

test('named examples keep their meaning', () => {
  assert.ok(globMatcher('**/migrations/**')('a/b/migrations/001.sql'));
  assert.ok(globMatcher('**/migrations/**')('migrations/x'));
  assert.ok(!globMatcher('**/migrations/**')('a/migrate/x'));
  assert.ok(globMatcher('*.ts')('A.TS') && !globMatcher('*.ts')('a/b.ts'));
  assert.ok(routeMatcher('/blog/*slug')('/blog/a/b/c') && !routeMatcher('/blog/*slug')('/blog'));
  assert.ok(routeMatcher('/docs/*p?')('/docs') && routeMatcher('/docs/*p?')('/docs/a/b'));
  assert.ok(routeMatcher('/u/:id')('/u/7/') && !routeMatcher('/u/:id')('/u/7/x'));
  assert.ok(!routeMatcher('/*a/*b')('/only'), 'a second catch-all reads as a plain segment');
});
