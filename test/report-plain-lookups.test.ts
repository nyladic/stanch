import test from 'node:test';
import assert from 'node:assert/strict';
import { mergeFindings } from '../src/report/index.js';
import { plainFor, labelFor } from '../src/report/plain.js';
import { open as openStore } from '../src/store/index.js';
import { hashFiles } from '../src/recheck.js';
import { ownGet } from '../src/text.js';
import { f, repo, tmpProject, type Raw } from './helpers.js';

// A finding's text comes from the scanned repository, so any word can appear in it.
const WORDS = ['constructor', 'prototype', 'hasOwnProperty', 'toString', 'valueOf', '__proto__', '__defineGetter__', 'isPrototypeOf'];
const ai = (id: string, o: Raw): Raw => f({ id, check: `ai.general.${id.toLowerCase()}`, sources: ['ai:general'], confidence: 'likely', class: 'config', file: 'src/app.ts', ...o });

for (const word of WORDS) {
  test(`the word ${word} in a finding does not crash the merge and changes no grouping`, () => {
    const a = ai('G-1', { line: 10, resource: word, title: `The ${word} handler trusts the request body` });
    const b = ai('G-2', { line: 11, resource: word, title: `The ${word} handler trusts the request header` });
    const plainA = ai('G-1', { line: 10, resource: 'zzzqq', title: 'The zzzqq handler trusts the request body' });
    const plainB = ai('G-2', { line: 11, resource: 'zzzqq', title: 'The zzzqq handler trusts the request header' });
    const merged = mergeFindings([a, b]);
    const plain = mergeFindings([plainA, plainB]);
    assert.equal(merged.length, plain.length, 'an ordinary word groups these two findings the same way');
    assert.equal(merged.reduce((n, g) => n + 1 + (g.merged_from?.length ?? 0), 0), 2, 'no finding is lost');
  });
}

test('a check, a class and a label named after an Object.prototype member get the fallback, not a function', () => {
  for (const word of WORDS) {
    const g = ai('G-1', { check: word, class: 'config', title: 'x' });
    const plain = plainFor(g) as Raw;
    assert.equal(typeof plain.head, 'string', `${word} gave a head that is not text`);
    assert.equal(labelFor(word), null, `${word} gave a label`);
  }
});

test('a finding id or a file named after an Object.prototype member is unknown to the store and a plain path to hashes', () => {
  const dir = tmpProject({});
  const store = openStore(dir);
  try {
    for (const word of WORDS) {
      assert.equal(store.get(word), null);
      assert.throws(() => store.setStatus(word, 'fixed'), /no finding/);
    }
  } finally { store.close(); }
  const root = repo(Object.fromEntries([['constructor', 'a'], ['__proto__', 'b'], ['toString', 'c']]));
  const hashes = hashFiles(root, ['constructor', '__proto__', 'toString']);
  assert.deepEqual(Object.keys(hashes).sort(), ['__proto__', 'constructor', 'toString']);
  assert.equal(typeof ownGet(hashes, 'constructor'), 'string');
  assert.equal(typeof ownGet(hashes, '__proto__'), 'string');
});
