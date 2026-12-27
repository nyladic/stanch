import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const prompt = fs.readFileSync('agents/logic.md', 'utf8');
const block = (): string => /\nFixed checklist[^\n]*\n([\s\S]*?)\n\n/.exec(prompt)?.[1] ?? '';

// Case table: item, the words that name it, the slug a finding uses, the question that makes it checkable.
const ITEMS: [string, RegExp, string, RegExp][] = [
  ['validated once, used twice', /validated once, used twice/i, 'ai.logic.validated_then_reused', /checked.*(re-read|used again)[^\n]*unchecked/i],
  ['an empty filter means all', /an empty filter means all/i, 'ai.logic.empty_filter_widens', /empty (list|array)[^\n]*(missing|undefined)[^\n]*every row/i],
  ['read then write', /read then write/i, 'ai.logic.read_then_write_stale', /stale value/i],
];

test('logic checklist: the prompt has a "Fixed checklist" block with exactly three numbered items', () => {
  const b = block();
  assert.ok(b, 'a block headed "Fixed checklist" exists');
  assert.equal(b.split('\n').filter((l) => /^\d+\. /.test(l)).length, 3);
});

for (const [name, words, slug, question] of ITEMS) {
  test(`logic checklist: item "${name}" is named, has its slug and a checkable question`, () => {
    const line = block().split('\n').find((l) => words.test(l)) ?? '';
    assert.ok(line, 'the item line exists');
    assert.ok(line.includes(slug), 'the item names its slug');
    assert.match(line, question);
  });
}

test('logic checklist: it adds no AI call, no new pass and no extra turns', () => {
  assert.doesNotMatch(block(), /spawn|subagent|another pass|second pass|new pass/i);
  assert.match(prompt, /maxTurns: 50\n/);
  assert.match(prompt, /Rules:\n1\. Report only findings you can tie to a file and line you read/);
});

test('logic checklist: a checklist hit still needs file, line and a concrete scenario', () => {
  assert.match(block(), /file and line/i);
  assert.match(block(), /scenario/i);
});

test('logic checklist: docs and changelog name it', () => {
  assert.match(fs.readFileSync('docs/reference.md', 'utf8'), /validated once, used twice/);
  assert.match(fs.readFileSync('CHANGELOG.md', 'utf8').split('## [0.5.0]')[0]!, /validated once, used twice/);
});
