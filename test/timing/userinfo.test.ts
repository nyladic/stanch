import test from 'node:test';
import assert from 'node:assert/strict';
import { sweepSecrets } from '../../src/secret.js';
import { growth } from './growth.js';

test('userinfo masking grows linearly on scheme-shaped adversarial text', () => {
  const makers: ((n: number) => string)[] = [(n) => 'process.env.'.repeat(n / 12), (n) => 'a://'.repeat(n / 4), (n) => `${'a'.repeat(n)}://x`, (n) => `${'a.'.repeat(n / 2)}://${'u:'.repeat(n / 4)}`, (n) => 'a://u:'.repeat(n / 6), (n) => `a://${'@'.repeat(n)}`];
  const slow = makers.flatMap((make, i) => { const g = growth(make, (t) => sweepSecrets(t)); return g.slow ? [`maker ${i}: ${g.small.toFixed(1)} -> ${g.big.toFixed(0)} ms`] : []; });
  assert.deepEqual(slow, []);
});
