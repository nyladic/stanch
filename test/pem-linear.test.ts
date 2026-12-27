import test from 'node:test';
import assert from 'node:assert/strict';
import * as keyStructure from '../src/key-structure.js';
import { scan } from '../src/scan.js';
import { repo } from './helpers.js';

// pemScan reports its own work (characters it moved over, line counting and end searches together), so the bound is a count, not a clock.
interface PemScan { structures: Map<number, { ok: boolean; why: string }>; truncated: boolean; work: number }
const pemScan = (keyStructure as Record<string, unknown>)['pemScan'] as (text: string) => PemScan;
const BEGIN = '-----BEGIN PRIVATE KEY-----\n';
const END = '-----END PRIVATE KEY-----\n';
const MAX_BEGINS = 200;

test('pem scan: work is linear in the text for BEGIN lines with no END, with one END at the end, and with a block per line', () => {
  for (const build of [(n: number) => BEGIN.repeat(n), (n: number) => BEGIN.repeat(n) + END, (n: number) => `${BEGIN}${'A'.repeat(70)}\n${END}`.repeat(n)]) {
    for (const n of [50, 100, MAX_BEGINS]) {
      const text = build(n);
      const r = pemScan(text);
      assert.equal(r.truncated, false, `${n} blocks are under the cap`);
      assert.ok(r.work <= 5 * text.length, `work ${r.work} for ${text.length} characters`);
    }
  }
});

test('pem scan: offsets stay right across blocks', () => {
  const text = `x\n\n${BEGIN}${'A'.repeat(72)}\n${END}y\n${BEGIN}`;
  const r = pemScan(text);
  const first = text.indexOf(BEGIN);
  const second = text.indexOf(BEGIN, first + 1);
  assert.deepEqual([...r.structures.keys()], [first, second]); // keyed by offset, not line
  assert.equal(r.structures.get(first)?.ok, true);
  assert.equal(r.structures.get(second)?.ok, false);
});

test('pem scan: over the cap the file is reported as not fully checked, and the unchecked blocks are not judged', () => {
  const n = MAX_BEGINS * 20;
  const text = BEGIN.repeat(n);
  const r = pemScan(text);
  assert.equal(r.truncated, true);
  assert.ok(r.structures.size <= MAX_BEGINS);
  assert.ok(r.work <= 5 * text.length);
});

test('pem scan: a file over the cap puts a not-checked line in the scan, with the path as a field', { skip: process.platform === 'win32' && 'Windows does not allow a colon in a file name' }, () => {
  const res = scan(repo({ 'README.md': '# x\n', 'src/keys: odd.txt': BEGIN.repeat(MAX_BEGINS + 5) }), { audit: false, history: false });
  const note = res.scan.notRun.find((n) => n.check === 'secrets.key_pattern');
  assert.ok(note, JSON.stringify(res.scan.notRun));
  assert.match(note.why, /not fully checked/);
  assert.equal((note as { file?: string }).file, 'src/keys: odd.txt');
  assert.ok(!res.scan.checked.includes('secrets.key_pattern'), 'a check that did not finish is not listed as run');
});

// A body line of 50,000 spaces once took about 8 seconds: the spaced-join pattern backtracked over every run of spaces.
test('pem scan: a body line of 50,000 spaces is judged at once, not in quadratic time', () => {
  const text = `-----BEGIN PRIVATE KEY-----\n${' '.repeat(50_000)}x\n-----END PRIVATE KEY-----\n`;
  const began = process.hrtime.bigint();
  const r = keyStructure.pemScan(text);
  const ms = Number(process.hrtime.bigint() - began) / 1e6;
  assert.equal(r.structures.size, 1);
  assert.ok(ms < 1000, `took ${ms} ms`);
});

test('pem scan: a body joined with " + " in source still reads as one body', () => {
  const line = 'A'.repeat(32);
  const text = `-----BEGIN PRIVATE KEY-----\n"${line}" + "${line}"\n-----END PRIVATE KEY-----\n`;
  const [only] = [...keyStructure.pemScan(text).structures.values()];
  assert.equal(only?.ok, true, only?.why);
});
