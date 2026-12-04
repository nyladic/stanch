import test from 'node:test';
import assert from 'node:assert/strict';
import { judge, HANG_CAP_MS } from './timing/growth.js';

// judge() decides from numbers it is handed, so these tests are exact and do not depend on the machine.

test('judge: a ratio over the limit that does not repeat is noise and passes', () => {
  const pairs = [{ small: 25, big: 900 }, { small: 25, big: 240 }];
  let calls = 0;
  const g = judge(() => pairs[Math.min(calls++, pairs.length - 1)] ?? { small: 1, big: 1 });
  assert.equal(g.slow, false);
  assert.equal(calls, 2, 'one suspicious pair, then one re-measurement that clears it');
});

test('judge: growth that repeats on every re-measurement fails after three confirmations', () => {
  let calls = 0;
  const g = judge(() => { calls++; return { small: 25, big: 2500 }; });
  assert.equal(g.slow, true);
  assert.equal(calls, 4, 'the first pair and three confirmations');
});

test('judge: a small run that is too short is measured again ten times larger before anything is judged', () => {
  const sizes: number[] = [];
  const g = judge((size) => { sizes.push(size); return { small: size < 500_000 ? 2 : 40, big: size < 500_000 ? 90 : 4000 }; }, 5000);
  assert.deepEqual(sizes.slice(0, 3), [5000, 50_000, 500_000]);
  assert.equal(g.slow, true);
  assert.equal(g.small, 40);
});

test('judge: a linear pair and a fast pair pass at once', () => {
  assert.equal(judge(() => ({ small: 30, big: 300 })).slow, false);
  assert.equal(judge(() => ({ small: 0.1, big: 15 })).slow, false, 'under the 20 ms floor, growth does not matter');
});

test('judge: a run past the hang cap fails without confirmation', () => {
  let calls = 0;
  const g = judge(() => { calls++; return { small: 1, big: Infinity }; });
  assert.equal(g.slow, true);
  assert.equal(calls, 1);
  assert.equal(judge(() => ({ small: 1, big: HANG_CAP_MS + 1 })).slow, true);
});

test('judge: a hung small run fails too, even when the big run looks fine', () => {
  let calls = 0;
  const g = judge(() => { calls++; return { small: Infinity, big: 30 }; });
  assert.equal(g.slow, true);
  assert.equal(calls, 1, 'no confirmation for a hang');
  assert.equal(judge(() => ({ small: HANG_CAP_MS + 1, big: 30 })).slow, true);
});
