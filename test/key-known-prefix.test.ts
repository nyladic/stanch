import test from 'node:test';
import assert from 'node:assert/strict';
import { keyStructure } from '../src/key-structure.js';

// A key with a known provider prefix, the provider's length and alphabet, and no made-up word or run keeps its severity whatever its entropy.
const ROWS: { name: string; type: string; value: string; ok: boolean }[] = [
  { name: 'aws id, two letters only (entropy 1)', type: 'aws_access_key', value: 'AKIA' + 'QQQQQQQRRRRRRRQQ', ok: true },
  { name: 'aws id, random-looking', type: 'aws_access_key', value: 'AKIA' + 'K3JQ7ZPW2XN5BM4D', ok: true },
  { name: 'stripe live, two letters alternating (entropy 1)', type: 'stripe_live_secret', value: 'sk_live_' + 'ab'.repeat(12), ok: true },
  { name: 'aws documentation example (placeholder word)', type: 'aws_access_key', value: 'AKIAIOSFODNN7EXAMPLE', ok: false },
  { name: 'aws id with a repeated character run', type: 'aws_access_key', value: 'AKIA' + 'AAAAAAAAAAAAAAAA', ok: false },
  { name: 'aws id too short', type: 'aws_access_key', value: 'AKIA' + 'K3JQ7ZPW', ok: false },
  { name: 'aws id outside the alphabet', type: 'aws_access_key', value: 'AKIA' + 'k3jq7zpw2xn5bm4d', ok: false },
  { name: 'stripe live with a sequential run', type: 'stripe_live_secret', value: 'sk_live_' + 'abcdefghijklmnopqrstuvwxyz', ok: false },
];
for (const row of ROWS) test(`key structure, known prefix: ${row.name}`, () => { assert.equal(keyStructure(row.type, row.value).ok, row.ok); });
