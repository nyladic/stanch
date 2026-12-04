import test from 'node:test';
import assert from 'node:assert/strict';
import { growth } from './growth.js';
import { globMatcher, routeMatcher, rewriteMatcher } from '../../src/matchers.js';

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

