import test from 'node:test';
import assert from 'node:assert/strict';
import { originRead } from '../src/checks/cors.js';

// The regex this walk replaced, word for word. It only ever sees short inputs here.
const OLD = /\b(\w+)\s*(?::=|=)[^\n]*?(?:[Hh]eaders?(?:\.[Gg]et)?\(\s*|\.GetHeader\(\s*|headers?\[\s*)['"][Oo]rigin['"]|\b(\w+)\s*(?::=|=)[^\n]*\.headers\.origin\b/;

const rng = (seed: number) => () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 2 ** 32; };

test('the origin read is found exactly where the old regex found it, with the same name and the same removed span', () => {
  const tokens = ['a', 'o', 'x = ', 'y := ', '=', ' ', ' ', '.', '(', ')', '[', ']', 'headers', 'Headers', 'header', 'Header', '.get(', '.Get(', '.GetHeader(', '"origin"', "'Origin'", '"Origin"', 'req.headers.origin', '.headers.origin', 'headers.origin', 'z', ';', 'if '];
  const next = rng(21);
  let hits = 0;
  for (let i = 0; i < 60000; i++) {
    const text = Array.from({ length: Math.floor(next() * 14) }, () => tokens[Math.floor(next() * tokens.length)]).join('');
    const old = OLD.exec(text);
    const now = originRead(text);
    if (old) hits++;
    assert.equal(now?.name, old ? (old[1] ?? old[2]) : undefined, JSON.stringify(text));
    if (old) assert.deepEqual([now?.start, now?.end], [old.index, old.index + old[0].length], JSON.stringify(text));
  }
  assert.ok(hits > 1000, `matches in the corpus: ${hits}`);
});

test('named examples', () => {
  assert.equal(originRead('const o = req.headers.origin;')?.name, 'o');
  assert.equal(originRead('origin := r.Header.Get("Origin")')?.name, 'origin');
  assert.equal(originRead('o = request.headers["origin"]')?.name, 'o');
  assert.equal(originRead('x = 1'), undefined);
  assert.equal(originRead('headers.get("origin")'), undefined);
});
