import test from 'node:test';
import assert from 'node:assert/strict';
import { buildReport } from '../src/report/index.js';

import { f, scanEnv, aiEnv, allAi, tmpProject, repo, type Raw } from './helpers.js';
import { scan } from '../src/scan.js';

const M = (claims: Raw) => ({ stanch: '0.1', claims });
const C = (id: Raw, text: Raw, file = 'README.md', line = 3) => ({ claim_id: id, text, file, line });
const out = (id: Raw, outcome: Raw, extra = {}) => ({ claim_id: id, outcome, evidence: [], ...extra });
const proj = (map: Raw, claims: Raw, findings: Raw[] = [], more = {}) => tmpProject({
  'scan.json': scanEnv([]), 'map.json': map, ...allAi({ claims: aiEnv('claims', findings, { claims }) }), ...more,
});
const claimF = (o: Raw) => f({ id: 'A-9', class: 'claims', check: 'ai.claims.x', resource: 'README.md', sources: ['ai:claims'], file: 'README.md', line: 3, ...o });

test('claims coverage: a map claim with no outcome is an unfinished claims pass', () => {
  const r = buildReport(proj(M([C('C-001', 'We never store card details.'), C('C-002', 'Rate limited API.')]), [out('C-001', 'kept')]));
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, /AI pass claims did not finish.*C-002/s);
});
test('claims coverage: two outcomes for one claim is unfinished', () => {
  const r = buildReport(proj(M([C('C-001', 'Rate limited API.')]), [out('C-001', 'kept'), out('C-001', 'broken')]));
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, /C-001.*more than one/s);
});
test('claims coverage: complete outcomes finish, map claim text shows in the report', () => {
  const r = buildReport(proj(M([C('C-001', 'Rate limited API.')]), [out('C-001', 'kept')]));
  assert.equal(r.verdict, 'go');
  assert.match(r.markdown, /1 other promise or question checked and kept/);
  assert.ok(!r.markdown.includes('C-001'));
});
test('a broken claim without a finding gets a claims finding at the claim file and line', () => {
  const r = buildReport(proj(M([C('C-001', 'Up to 5 team members on every plan.', 'app/pricing/page.tsx', 12)]),
    [out('C-001', 'broken', { evidence: [{ file: 'lib/plans.ts', line: 4 }], note: 'limit is 50' })]));
  const g = r.findings.find((x) => x.class === 'claims');
  assert.ok(g);
  assert.equal(g.file, 'app/pricing/page.tsx'); assert.equal(g.line, 12);
  assert.equal(g.severity, 'medium');
  assert.match(g.evidence, /lib\/plans\.ts:4/);
  assert.match(g.fix, /make it true/i); assert.match(g.fix, /change the wording/i);
});
test('a broken security promise is high and blocks', () => {
  const r = buildReport(proj(M([C('C-001', 'All your data is encrypted at rest.')]), [out('C-001', 'broken', { evidence: [{ file: 'a.ts', line: 1 }] })]));
  assert.equal(r.findings.find((x) => x.class === 'claims')!.severity, 'high');
  assert.equal(r.verdict, 'not yet');
});
test('a broken claim that already has a finding with its claim_id is not duplicated', () => {
  const r = buildReport(proj(M([C('C-001', 'Rate limited API.')]), [out('C-001', 'broken')], [claimF({ claim_id: 'C-001', severity: 'medium' })]));
  assert.equal(r.findings.filter((x) => x.class === 'claims').length, 1);
});
test('cannot_tell on security, compliance and reliability promises is an unverifiable-promise finding', () => {
  const texts = ['We are SOC 2 compliant.', 'HIPAA compliant storage.', '99.9% uptime SLA.', 'Every upload is virus scanned.', 'Data is encrypted in transit.', 'Daily backups.', 'Rate limits protect every endpoint.', 'ISO 27001 certified.'];
  const map = M(texts.map((t, i) => C(`C-00${i + 1}`, t, 'app/page.tsx', i + 1)));
  const r = buildReport(proj(map, texts.map((_, i) => out(`C-00${i + 1}`, 'cannot_tell'))));
  const gs = r.findings.filter((x) => x.class === 'claims');
  assert.equal(gs.length, texts.length);
  for (const g of gs) { assert.ok(['low', 'medium'].includes(g.severity)); assert.match(g.title, /unverifiable promise/i); assert.match(g.fix, /remove/i); assert.match(g.fix, /prove/i); }
  assert.deepEqual(gs.map((g) => g.line).sort((a, b) => a - b), [1, 2, 3, 4, 5, 6, 7, 8]);
  assert.equal(r.verdict, 'go');
});
test('cannot_tell on an ordinary claim and kept on a security claim raise nothing', () => {
  const r = buildReport(proj(M([C('C-001', 'Our team is friendly and fast.'), C('C-002', 'Data is encrypted at rest.')]), [out('C-001', 'cannot_tell'), out('C-002', 'kept')]));
  assert.equal(r.findings.length, 0);
});

// ---- extraction and cross-check
const claimsOf = (files: Raw) => scan(repo(files), { audit: false, history: false });
test('extraction: limits, scanning, compliance, uptime from pricing, FAQ, landing and README', () => {
  const r = claimsOf({
    'package.json': '{"dependencies":{"next":"14.0.0"}}',
    'README.md': '# App\n\nBacked by daily backups of every database.\n',
    'app/page.tsx': 'export default function P(){return <p>We are SOC 2 Type II certified.</p>}\n',
    'app/pricing/page.tsx': 'export default function P(){\n return <ul>\n  <li>Up to 5 team members</li>\n  <li>3 free projects</li>\n </ul>\n}\n',
    'app/faq/page.tsx': "const faqs = [\n  { q: 'Is it safe?', a: 'Every upload is virus scanned before it is stored.' },\n  { q: 'Uptime?', a: 'We guarantee 99.9% uptime.' },\n];\nexport default function F(){return null}\n",
  });
  const t = r.map.claims.map((c) => `${c.file}:${c.line} ${c.text}`).join('\n');
  for (const re of [/pricing\/page\.tsx:3 .*Up to 5 team members/, /pricing\/page\.tsx:4 .*3 free projects/, /faq\/page\.tsx:2 .*virus scanned/, /faq\/page\.tsx:3 .*99\.9% uptime/, /app\/page\.tsx:1 .*SOC 2/, /README\.md:3 .*backups/]) assert.match(t, re);
});
test('cross-check: scanning claim with no scanner is a signal, with a scanner it is not', () => {
  const base = { 'package.json': '{"dependencies":{"next":"14.0.0"}}', 'README.md': 'Every upload is virus scanned.\n' };
  const none = claimsOf({ ...base, 'app/api/up/route.ts': 'export async function POST(){ return new Response("ok") }\n' });
  assert.equal(none.map.claims[0]!['signal'], 'no_scanner_found');
  assert.equal(none.map.claims[0]!.category, 'scanning');
  const some = claimsOf({ ...base, 'app/api/up/route.ts': "import NodeClam from 'clamscan';\nexport async function POST(){ await new NodeClam().init() }\n" });
  assert.equal(some.map.claims[0]!['signal'], undefined);
});
test('cross-check: a numeric limit with no matching constant is a signal', () => {
  const base = { 'package.json': '{"dependencies":{"next":"14.0.0"}}', 'README.md': 'Up to 5 team members per workspace.\n' };
  assert.equal(claimsOf({ ...base, 'lib/x.ts': 'export const a = 1;\n' }).map.claims[0]!['signal'], 'limit_not_found');
  assert.equal(claimsOf({ ...base, 'lib/x.ts': 'export const MAX_MEMBERS = 5;\n' }).map.claims[0]!['signal'], undefined);
});
