import test from 'node:test';
import assert from 'node:assert/strict';
import { mergeFindings } from '../src/report/merge.js';
import { f } from './helpers.js';

// Shapes from a real bench run (a PHP app, one pay endpoint): a logic pass raised a repeat with same_as naming a
// money-data finding, and the passes are read in the order access, claims, flows, general, logic, money-data, so the
// repeat came before the finding it names. A general finding on the same line then pulled the named finding into its
// own entry, and the repeat stayed alone.
const FILE = 'app/Http/Controllers/PaymentController.php';
const money = f({ id: 'M-003', check: 'ai.money-data.duplicate_charge', resource: 'POST /invoices/{id}/pay', class: 'flows', severity: 'medium', file: FILE, line: 14, title: 'Already-paid invoices can be charged again', evidence: 'no status check', sources: ['ai:money-data'] });
const general = f({ id: 'G-005', check: 'ai.general.payer-cannot-pay', resource: 'POST /api/invoices/{id}/pay', class: 'flows', severity: 'medium', file: FILE, line: 14, title: 'Only the freelancer who issued an invoice can pay it', evidence: 'pay route sits inside the auth group', sources: ['ai:general'] });
const logic = f({ id: 'L-008', check: 'ai.logic.status_reset', resource: 'PaymentController.pay', class: 'logic', severity: 'high', file: FILE, line: 14, title: 'Already-paid invoices can be charged again', evidence: 'no Idempotency-Key header', sources: ['ai:logic'], same_as: 'M-003' });
const idsOf = (entries: { id: string; merged_from?: { id: string }[] }[]): string[][] => entries.map((e) => [e.id, ...(e.merged_from ?? []).map((c) => c.id)].sort());

test('same_as binds in every input order, not only when the named finding came first', () => {
  for (const order of [[logic, general, money], [money, general, logic], [general, logic, money], [logic, money, general]]) {
    const out = mergeFindings(order.map((g) => ({ ...g, sources: [...g.sources] })));
    const entryWithLogic = idsOf(out).find((ids) => ids.includes('L-008'));
    assert.ok(entryWithLogic?.includes('M-003'), `L-008 sits with M-003 in order ${order.map((g) => g.id).join(',')}: ${JSON.stringify(idsOf(out))}`);
  }
});

test('a same_as link to another file still binds nothing', () => {
  const elsewhere = { ...logic, file: 'app/Other.php', line: 90 };
  const out = mergeFindings([{ ...elsewhere, sources: ['ai:logic'] }, { ...money, sources: ['ai:money-data'] }]);
  assert.equal(out.length, 2);
});

test('two unrelated findings with no link stay two', () => {
  const a = f({ id: 'A-001', check: 'ai.access.a', resource: 'r1', class: 'auth', file: 'x.php', line: 1, sources: ['ai:access'], title: 'Alpha thing wrong' });
  const b = f({ id: 'G-001', check: 'ai.general.b', resource: 'r2', class: 'config', file: 'x.php', line: 90, sources: ['ai:general'], title: 'Beta other issue' });
  assert.equal(mergeFindings([a, b]).length, 2);
});

test('a joined entry unions sources, evidence and the highest severity, and a scan entry keeps its title', () => {
  const scanned = f({ id: 'S-001', check: 'config.debug', resource: 'POST /pay', class: 'flows', severity: 'low', file: FILE, line: 14, title: 'Duplicate charges on the pay route', evidence: 'scan text', sources: ['scan:config.debug'] });
  const repeat = f({ id: 'L-001', check: 'ai.logic.other', resource: 'other', class: 'logic', severity: 'critical', file: FILE, line: 80, title: 'Far away repeat', evidence: 'logic text', sources: ['ai:logic'], same_as: 'M-009' });
  const named = f({ id: 'M-009', check: 'ai.money-data.named', resource: 'POST /named', class: 'flows', severity: 'medium', file: FILE, line: 14, title: 'Duplicate charges can happen on retry', evidence: 'money text', sources: ['ai:money-data'] });
  const out = mergeFindings([repeat, scanned, named].map((g) => ({ ...g, sources: [...g.sources] })));
  assert.equal(out.length, 1, JSON.stringify(idsOf(out)));
  const [one] = out;
  assert.equal(one?.title, 'Duplicate charges on the pay route');
  assert.equal(one?.severity, 'critical');
  assert.deepEqual([...(one?.sources ?? [])].sort(), ['ai:logic', 'ai:money-data', 'scan:config.debug']);
});

test('the same input order gives the same entry and the same ids every time', () => {
  const run = () => idsOf(mergeFindings([logic, general, money].map((g) => ({ ...g, sources: [...g.sources] }))));
  assert.deepEqual(run(), run());
});
