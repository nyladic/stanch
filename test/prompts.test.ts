import test from 'node:test';
import { ROOT, type Raw } from './helpers.js';
import { pathToFileURL } from 'node:url';
import path from 'node:path';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const root = pathToFileURL(ROOT + path.sep);
const rd = (p: Raw) => fs.readFileSync(new URL(p, root), 'utf8');
const EXAMPLE = '{"claim_id":"C-003","outcome":"broken","evidence":[{"file":"app/page.tsx","line":8}],"note":"short"}';

for (const pass of ['access', 'money-data', 'flows', 'claims']) {
  test(`agents/${pass}.md gives the exact claims entry and its rules`, () => {
    const t = rd(`agents/${pass}.md`);
    assert.ok(t.includes(EXAMPLE), 'filled example');
    assert.match(t, /exactly one of `kept`, `broken`, `cannot_tell`, lowercase, with nothing added/);
    assert.match(t, /`claim_id` is the id from map\.json claims/);
    assert.ok(!/kept \(safe\)|broken \(unsafe\)/.test(t), 'no decorated outcomes');
  });
}
for (const pass of ['access', 'flows']) {
  test(`agents/${pass}.md says to write an empty claims list unless it judges a map claim`, () => {
    assert.match(rd(`agents/${pass}.md`), /"claims": \[\]` unless you judge a map claim/);
  });
}
test('money-data lists Q1 to Q9 with ids and uses Q ids as claim_id', () => {
  const t = rd('agents/money-data.md');
  for (let i = 1; i <= 9; i++) assert.match(t, new RegExp(`^Q${i} `, 'm'));
  assert.match(t, /Q1 to Q9/);
});
test('SKILL.md repeats the claims schema for the orchestrator', () => {
  const t = rd('skills/check/SKILL.md');
  assert.ok(t.includes(EXAMPLE));
  assert.match(t, /kept, broken, cannot_tell/);
});

test('claims and access prompts state the new obligations', async () => {
  const fs = await import('node:fs');
  const c = fs.readFileSync(path.join(ROOT, 'agents/claims.md'), 'utf8');
  const a = fs.readFileSync(path.join(ROOT, 'agents/access.md'), 'utf8');
  for (const w of [/Exactly one outcome entry/, /no_scanner_found/, /unverifiable promise/i, /make it true/]) assert.match(c, w);
  assert.match(a, /why_not_public/);
});

for (const pass of ['access', 'money-data', 'flows', 'logic', 'general']) {
  test(`F4 agents/${pass}.md says production-guarded code is not a production risk`, () => {
    const t = rd(`agents/${pass}.md`);
    assert.match(t, /Safe by design: code that checks the environment and refuses or does nothing in production is not a production risk/);
    assert.match(t, /Report it only when the guard itself is wrong/);
    assert.match(t, /hardcoded password in a seed or demo script, at its normal severity/);
    assert.doesNotMatch(t, /exits when the environment is production|at most low, and only when the guard/, 'a guarded seed password is never downgraded');
    assert.match(t, /Code that can run in production with no guard is still a finding/);
  });
}
