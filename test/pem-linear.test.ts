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

test('pem scan: line numbers stay right under incremental counting', () => {
  const r = pemScan(`x\n\n${BEGIN}${'A'.repeat(70)}\n${END}y\n${BEGIN}`);
  assert.deepEqual([...r.structures.keys()], [3, 7]);
  assert.equal(r.structures.get(3)?.ok, true);
  assert.equal(r.structures.get(7)?.ok, false);
});

test('pem scan: over the cap the file is reported as not fully checked, and the unchecked blocks are not judged', () => {
  const n = MAX_BEGINS * 20;
  const text = BEGIN.repeat(n);
  const r = pemScan(text);
  assert.equal(r.truncated, true);
  assert.ok(r.structures.size <= MAX_BEGINS);
  assert.ok(r.work <= 5 * text.length);
});

test('pem scan: a file over the cap puts a not-checked line in the scan, with the path as a field', () => {
  const res = scan(repo({ 'README.md': '# x\n', 'src/keys: odd.txt': BEGIN.repeat(MAX_BEGINS + 5) }), { audit: false, history: false });
  const note = res.scan.notRun.find((n) => n.check === 'secrets.key_pattern');
  assert.ok(note, JSON.stringify(res.scan.notRun));
  assert.match(note.why, /not fully checked/);
  assert.equal((note as { file?: string }).file, 'src/keys: odd.txt');
  assert.ok(!res.scan.checked.includes('secrets.key_pattern'), 'a check that did not finish is not listed as run');
});
