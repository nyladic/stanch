import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { mergeFindings } from '../src/report/merge.js';
import { open, canonicalBase } from '../src/store/index.js';
import { f, type Raw } from './helpers.js';
import { tempDir } from './helpers.js';

// Spec section 11. Properties of mergeFindings, proved over fixtures, not cases: permutation invariance, idempotence, id stability.
const clone = (list: Raw[]): Raw[] => list.map((x) => JSON.parse(JSON.stringify(x)));
const run = (list: Raw[]): Raw[] => mergeFindings(clone(list) as never) as Raw[];
const bytes = (list: Raw[]): string => JSON.stringify(run(list));
const keysOf = (list: Raw[]): string[] => run(list).map((e) => `${canonicalBase(e, e.check_version || undefined)}|${e.file}`).sort();

function* permutations<T>(items: T[]): Generator<T[]> {
  if (items.length <= 1) { yield items; return; }
  for (let i = 0; i < items.length; i++) for (const rest of permutations([...items.slice(0, i), ...items.slice(i + 1)])) yield [items[i]!, ...rest];
}
function seeded(seed: number): () => number {
  let s = seed >>> 0;
  return () => { s = (s + 0x6d2b79f5) >>> 0; let t = s; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}
function shuffles(list: Raw[], count: number, seed: number): Raw[][] {
  const rand = seeded(seed);
  return Array.from({ length: count }, () => { const out = [...list]; for (let i = out.length - 1; i > 0; i--) { const j = Math.floor(rand() * (i + 1)); [out[i], out[j]] = [out[j]!, out[i]!]; } return out; });
}
const orders = (list: Raw[], randomCount = 200): Raw[][] => (list.length <= 6 ? [...permutations(list)] : shuffles(list, randomCount, 1234));

const ai = (o: Raw): Raw => f({ id: 'A-1', sources: ['ai:access'], class: 'secrets', confidence: 'likely', fix: 'fix', ...o });
const card = (id: string, line: number, check: string, resource: string): Raw => ai({ id, line, check, resource, file: 'app/pay.ts', title: `Card number is stored ${id}`, evidence: `line ${line}` });

const FIXTURES: Record<string, Raw[]> = {
  'round 11: card findings at lines 1, 5 and 9 chain through a bridge': [card('A-1', 1, 'ai.x.a', 'r1'), card('A-2', 5, 'ai.y.b', 'r2'), card('A-3', 9, 'ai.z.c', 'r3')],
  'round 11: absent and empty check_version on otherwise identical copies': [
    ai({ id: 'A-1', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 3, evidence: 'same', anchor: 'k' }),
    ai({ id: 'A-1', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 3, evidence: 'same', anchor: 'k', check_version: '' }),
    ai({ id: 'A-1', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 3, evidence: 'same', anchor: 'k', check_version: '2' })],
  'scan and two AI copies, a repeat naming the scan by same_as': [
    f({ id: 'S-1', sources: ['scan:db.rls_missing'], evidence: 'create table public.orders' }),
    ai({ id: 'M-9', check: 'ai.money.dup', resource: 'POST /pay', class: 'flows', file: 'm.sql', line: 11, title: 'Orders can be read by anyone', sources: ['ai:money-data'], evidence: 'zzz' }),
    ai({ id: 'L-8', check: 'ai.logic.other', resource: 'other', class: 'logic', file: 'm.sql', line: 80, severity: 'high', same_as: 'M-9', sources: ['ai:logic'], evidence: 'aaa' })],
  'tied members: equal severity and phrasing, different anchors and unicode': [
    ai({ id: 'CL-1', class: 'claims', claim_id: 'cl1', anchor: 'é', evidence: 'same', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 3, severity: 'low' }),
    ai({ id: 'CL-1', class: 'claims', claim_id: 'cl1', anchor: 'é', evidence: 'same', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 3, severity: 'low' }),
    ai({ id: 'A-5', evidence: 'x', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 3, severity: 'low' })],
  'stored copies S-999 and S-1000 with a stronger unstored lead': [
    ai({ id: 'A-1', sid: 'S-1000', anchor: 'b', check: 'ai.x.a', resource: 'one', file: 'b.ts', line: 5, class: 'database', severity: 'critical', evidence: 'e1' }),
    ai({ id: 'A-2', sid: 'S-999', anchor: 'a', check: 'ai.x.a', resource: 'one', file: 'a.ts', line: 6, class: 'database', severity: 'low', evidence: 'e2' }),
    ai({ id: 'A-3', check: 'ai.x.a', resource: 'one', file: 'c.ts', line: 7, class: 'database', severity: 'high', evidence: 'e3', title: 'Lead title' })],
  'ties that differ only in why (round 12)': [
    ai({ id: 'A-1', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 3, evidence: 'same', why: 'one' }),
    ai({ id: 'A-1', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 3, evidence: 'same', why: 'two' })],
  'a lead with empty evidence beside a lower copy with evidence (round 12)': [
    ai({ id: 'A-1', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 3, severity: 'high', evidence: '', title: 'Lead' }),
    ai({ id: 'A-2', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 4, severity: 'low', evidence: 'other', title: 'Low' })],
  'a stored copy with an empty anchor beside a stronger duplicate (round 12)': [
    ai({ id: 'A-1', sid: 'S-001', anchor: '', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 3, severity: 'low', evidence: 'e1' }),
    ai({ id: 'A-2', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 4, severity: 'critical', evidence: 'e2' })],
  'sort-injection and no-page-size stay two (run12 java)': [
    ai({ id: 'A-1', class: 'database', check: 'ai.access.sql_injection_sort', resource: 'GET /api/bookings?sort=', file: 'B.java', line: 39, severity: 'critical', title: 'Booking list builds SQL from the sort parameter' }),
    ai({ id: 'L-1', class: 'logic', check: 'ai.logic.unbounded_query', resource: 'GET /api/bookings', file: 'B.java', line: 38, severity: 'low', title: 'Booking list and search have no page size', sources: ['ai:logic'] })],
};

for (const [name, list] of Object.entries(FIXTURES)) {
  test(`permutation invariance: ${name}`, () => {
    const want = bytes(list); const wantKeys = keysOf(list).join('\n');
    for (const order of orders(list)) {
      assert.equal(bytes(order), want, `report findings differ for order ${order.map((x) => x.id).join(',')}`);
      assert.equal(keysOf(order).join('\n'), wantKeys);
    }
  });
  test(`idempotence: ${name}`, () => {
    const once = run(list);
    assert.equal(JSON.stringify(run(once)), JSON.stringify(once));
  });
  test(`id stability across a second run in another order: ${name}`, () => {
    const dir = tempDir('prop');
    const s = open(dir);
    const sync = (list2: Raw[]) => { const out = run(list2); const r = s.syncRun({ complete: true, exists: () => true }, out as never, { files: out.map((e) => e.file) }); return r; };
    const first = sync(list);
    const last = orders(list, 5).at(-1)!;
    const second = sync(last);
    assert.deepEqual(second.ids, first.ids);
    assert.equal(second.added.length, 0);
    s.close();
  });
}

// The saved bench runs are extra fixtures (read only). Skipped when they are not on this machine.
const BENCH = path.join(os.homedir(), 'work', 'stanch-bench');
for (const run_ of ['run11', 'run12']) {
  const root = path.join(BENCH, run_);
  const apps = fs.existsSync(root) ? fs.readdirSync(root).filter((d) => fs.existsSync(path.join(root, d, '.stanch'))) : [];
  for (const app of apps) {
    const dir = path.join(root, app, '.stanch');
    const list: Raw[] = [];
    for (const file of fs.readdirSync(dir).filter((n) => /^ai-.*\.json$/.test(n)).sort()) {
      const env = JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8'));
      for (const g of (env.findings ?? []) as Raw[]) list.push(f({ ...g, sources: g.sources ?? [`ai:${env.pass}`] }));
    }
    if (!list.length) continue;
    test(`bench ${run_}/${app} (${list.length} findings): invariance, idempotence`, () => {
      const want = bytes(list);
      for (const order of shuffles(list, 25, 99)) assert.equal(bytes(order), want);
      const once = run(list);
      assert.equal(JSON.stringify(run(once)), JSON.stringify(once));
    });
  }
}

// Generated sets: small value pools make links, ties and empty fields collide often. Every set must satisfy every property.
test('generated sets: permutation invariance and idempotence', () => {
  const rand = seeded(2026);
  const pick = <T>(xs: T[]): T => xs[Math.floor(rand() * xs.length)] as T;
  for (let n = 0; n < 1500; n++) {
    const list: Raw[] = Array.from({ length: 2 + Math.floor(rand() * 6) }, (_, i) => {
      const scan = rand() < 0.2;
      const o: Raw = { id: pick(['A-1', 'A-2', 'S-1', 'M-9']), check: pick(['ai.x.a', 'ai.x.a', 'ai.y.b']), resource: pick(['one', 'one', 'two']), file: pick(['m.sql', 'm.sql', 'n.sql']),
        line: pick([3, 4, 5, 9, 20]), severity: pick(['low', 'medium', 'high', 'critical']), evidence: pick(['', 'e1', 'e2', 'e1']), title: pick(['Card stored', 'Card number kept', 'Other thing']),
        why: pick(['', 'w1', 'w2']), class: pick(['secrets', 'secrets', 'logic']), sources: [scan ? 'scan:x.y' : pick(['ai:access', 'ai:logic'])] };
      if (rand() < 0.3) o.anchor = pick(['', 'k1', 'k2']);
      if (rand() < 0.2) { o.sid = pick(['S-999', 'S-1000', 'S-002']); o.anchor ??= pick(['', 'k1']); }
      if (rand() < 0.15) o.check_version = pick(['', '2']);
      if (rand() < 0.15) { o.class = 'claims'; o.claim_id = pick(['cl1', 'cl2']); o.anchor ??= pick(['', 'q1']); }
      if (rand() < 0.15) o.same_as = pick(['A-1', 'A-2', 'M-9']);
      return ai({ ...o, id: o.id + (i % 2 ? '' : '') });
    });
    const want = bytes(list);
    for (const order of shuffles(list, 8, n)) assert.equal(bytes(order), want, JSON.stringify(list));
    // Idempotence by construction: an entry carrying merged_from is expanded back into its original members first, so merging a merged list changes nothing.
    const once = run(list);
    assert.equal(JSON.stringify(run(once)), JSON.stringify(once), JSON.stringify(list));
  }
});

test('a stored copy with an empty anchor still gives the entry its sid, whatever the other copy', () => {
  const stored = ai({ id: 'A-1', sid: 'S-001', anchor: '', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 3, severity: 'low', evidence: 'e1' });
  const strong = ai({ id: 'A-2', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 4, severity: 'critical', evidence: 'e2', title: 'Strong' });
  for (const order of [[stored, strong], [strong, stored]]) {
    const e = run(order)[0]!;
    assert.deepEqual([e.id, e.sid, e.anchor, e.title], ['A-1', 'S-001', 'e1', 'Strong']);
  }
});

// Round 13 counterexamples on raw findings.
test('a claims copy gives the entry its identity whether its anchor is absent or empty', () => {
  const hi = ai({ id: 'HI', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 4, severity: 'critical', class: 'database', evidence: 'e2' });
  for (const anchor of [undefined, '']) {
    const cl = ai({ id: 'CL', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 3, severity: 'low', class: 'claims', claim_id: 'cl1', evidence: 'e1', ...(anchor === undefined ? {} : { anchor }) });
    for (const order of [[cl, hi], [hi, cl]]) assert.equal(run(order)[0]!.id, 'CL', `anchor ${String(anchor)}`);
  }
});
test('among equal-severity leads the first in canonical order leads, not the shorter title', () => {
  const a1 = ai({ id: 'A', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 1, severity: 'high', title: 'Longer title', evidence: 'ea' });
  const b1 = ai({ id: 'B', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 2, severity: 'high', title: 'Short', evidence: 'eb' });
  for (const order of [[a1, b1], [b1, a1]]) assert.deepEqual([run(order)[0]!.id, run(order)[0]!.title], ['A', 'Longer title']);
});
test('every other member is listed once in merged_from, even when it shares id, check, file and line', () => {
  const x = ai({ id: 'A', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 1, severity: 'high', title: 'First', sources: ['ai:access'] });
  const y = ai({ id: 'A', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 1, severity: 'low', title: 'Second', sources: ['ai:logic'] });
  const e = run([x, y])[0]!;
  assert.equal((e.merged_from ?? []).length, 1);
});

// Round 14 decisions: an empty anchor is an absent anchor, and generated ids stay unique.
test('an empty anchor and an absent anchor give the same anchor and store key, for a claims copy and a plain finding', () => {
  const hi = ai({ id: 'HI', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 4, severity: 'critical', class: 'database', evidence: 'e2' });
  const key = (e: Raw): string => `${canonicalBase(e, e.check_version || undefined)}|${e.anchor}`;
  const build = (cls: string, anchor: string | undefined): Raw => ai({ id: 'CL', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 3, severity: 'low', class: cls, ...(cls === 'claims' ? { claim_id: 'cl1' } : {}), evidence: 'quoted line', ...(anchor === undefined ? {} : { anchor }) });
  for (const cls of ['claims', 'logic']) {
    const absent = run([build(cls, undefined), hi])[0]!;
    const empty = run([build(cls, ''), hi])[0]!;
    assert.equal(empty.anchor, absent.anchor, cls);
    assert.equal(key(empty), key(absent), cls);
  }
});
test('ids are unique after merging, and a suffix skips ids already taken', () => {
  const mk = (id: string, resource: string): Raw => ai({ id, check: `ai.x.${resource}`, resource, file: `${resource}.sql`, line: 1, title: `Unrelated ${resource}`, evidence: resource });
  const out = run([mk('A', 'one'), mk('A', 'two'), mk('A-2', 'three')]);
  const ids = out.map((e) => e.id);
  assert.equal(new Set(ids).size, ids.length, ids.join(','));
  assert.deepEqual([...ids].sort(), ['A', 'A-2', 'A-3']);
});
test('round 15: a suffix never takes an id a settled group chose (claims copy supplies A-2)', () => {
  const mk = (id: string, resource: string): Raw => ai({ id, check: `ai.x.${resource}`, resource, file: `${resource}.sql`, line: 1, title: `Unrelated ${resource}`, evidence: resource });
  const list = [
    mk('A', 'one'), mk('A', 'two'),
    f({ id: 'X', check: 'ai.x.three', resource: 'three', class: 'claims', file: 'three.sql', line: 1, title: 'Three', evidence: 'three' }),
    ai({ id: 'A-2', check: 'ai.x.three', resource: 'three', class: 'claims', claim_id: 'cl1', file: 'three.sql', line: 1, title: 'Three', evidence: 'three', severity: 'low' }),
  ];
  for (const order of orders(list)) {
    const ids = run(order).map((e) => e.id);
    assert.equal(new Set(ids).size, ids.length, ids.join(','));
    assert.equal(ids.length, 3);
  }
  assert.equal(bytes(list), bytes([...list].reverse()));
});
test('round 15: a lower duplicate never changes the store key of a lead with empty evidence', () => {
  const lead = ai({ id: 'A-1', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 4, severity: 'high', evidence: '' });
  const dup = ai({ id: 'A-2', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 4, severity: 'low', evidence: 'other' });
  const alone = run([lead]);
  const both = run([lead, dup]);
  assert.equal(both.length, 1);
  assert.equal(both[0]!.anchor, '');
  assert.equal(canonicalBase(both[0]), canonicalBase(alone[0]));
  assert.equal(canonicalBase({ check: 'c', resource: 'r', anchor: '', evidences: ['x'] }), canonicalBase({ check: 'c', resource: 'r', anchor: '' }));
});
test('whole-branch round 1: a stored lead with empty evidence keeps its store key and anchor when a higher duplicate is merged in', () => {
  const stored = ai({ id: 'A-1', sid: 'S-1', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 4, severity: 'low', evidence: '' });
  const dup = ai({ id: 'A-2', check: 'ai.x.a', resource: 'one', file: 'm.sql', line: 4, severity: 'high', evidence: 'other' });
  const alone = run([stored])[0]!;
  const both = run([stored, dup]);
  assert.equal(both.length, 1);
  assert.equal(both[0]!.anchor, '');
  assert.equal(canonicalBase(both[0]), canonicalBase(alone));
  assert.equal(JSON.stringify(run(both).map((e) => e.anchor)), JSON.stringify(both.map((e) => e.anchor)));
});
test('round 3: canonicalBase gives an absent and an empty anchor the same key', () => {
  const base = { check: 'ai.x', resource: 'one', evidence: 'e1' };
  assert.equal(canonicalBase({ ...base, anchor: '' }), canonicalBase(base));
});

test('round 7: merging a merged list never links a member through the sources another member added', () => {
  const C = ai({ id: 'C', check: 'auth.x', resource: 'two', class: 'auth', file: 'a.ts', line: 2, title: 'password issue', severity: 'low', sources: ['scan:x'] });
  const A = ai({ id: 'A', check: 'ai.x.b', resource: 'two', class: 'auth', file: 'a.ts', line: 3, title: 'token issue', severity: 'low', sources: ['scan:x'] });
  const B = ai({ id: 'B', check: 'auth.x', resource: 'two', class: 'auth', file: 'b.ts', line: 3, title: 'other', severity: 'low', sources: ['ai:logic'] });
  const once = run([C, A, B]);
  assert.equal(once.length, 2);
  assert.equal(JSON.stringify(run(once)), JSON.stringify(once));
});
