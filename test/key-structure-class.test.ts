import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { pemScan } from '../src/key-structure.js';
import { scan } from '../src/scan.js';
import { buildReport } from '../src/report/index.js';
import { scanEnv, allAi, tmpProject, repo, type Raw } from './helpers.js';

// Secret-shaped text is built from parts at run time, never written as a literal.
const BEGIN = '-----BEGIN ' + 'PRIVATE KEY-----';
const END = '-----END ' + 'PRIVATE KEY-----';
const G4 = 'QUJD'; // valid base64 group
const block = (body: string): string => `${BEGIN}\n${body}\n${END}\n`;
const okOf = (body: string): boolean => [...pemScan(block(body)).structures.values()][0]!.ok;
const REAL_STRIPE = 'sk_live_' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4';
const FAKE_WORD = 'sk_live_' + 'FAKEFAKEFAKEFAKEFAKEFAKE';

// The base64 table (RFC 4648 section 4: the 64-character alphabet, groups of 4, padding "=" only at the very end and only to reach a multiple of 4).
const BODIES: [string, string, boolean][] = [
  ['64 valid characters on one line', G4.repeat(16), true],
  ['64 characters wrapped on two lines', `${G4.repeat(8)}\n${G4.repeat(8)}`, true],
  ['valid with one padding character at the end', `${G4.repeat(15)}QUI=`, true],
  ['valid with two padding characters at the end', `${G4.repeat(15)}QQ==`.replace(/^(.*)QQ==$/, '$1QQ=='), true],
  ['65 characters', `${G4.repeat(16)}A`, false],
  ['66 characters, no padding', `${G4.repeat(16)}AA`, false],
  ['67 characters, no padding', `${G4.repeat(16)}AAA`, false],
  ['padding before more data on the same line', `${G4.repeat(15)}QQ==${G4}`, false],
  ['padding at the end of a first line, then more lines', `${G4.repeat(15)}QQ==\n${G4.repeat(4)}`, false],
  ['three padding characters', `${G4.repeat(15)}Q===`, false],
  ['a character outside the alphabet', `${G4.repeat(15)}QU-C`, false],
  ['url-safe alphabet is not PEM base64', `${G4.repeat(15)}QU_C`, false],
];
for (const [name, body, want] of BODIES) test(`finding 16: private key body table: ${name}`, () => { assert.equal(okOf(body), want); });

test('finding 17: two blocks on one source line are judged one by one and keyed by their offset', () => {
  const good = `${BEGIN}\\n${G4.repeat(16)}\\n${END}`;
  const bad = `${BEGIN}\\nshort\\n${END}`;
  const text = `const a = "${good}", b = "${bad}";\n`;
  const { structures } = pemScan(text);
  const first = text.indexOf('-----BEGIN ');
  const second = text.indexOf('-----BEGIN ', first + 1);
  assert.deepEqual([...structures.keys()], [first, second]);
  assert.equal(structures.get(first)!.ok, true);
  assert.equal(structures.get(second)!.ok, false);
});

test('finding 17: in a scan, a valid block on a line is not downgraded by an invalid block on the same line', () => {
  const good = `${BEGIN}\\n${G4.repeat(16)}\\n${END}`;
  const bad = `${BEGIN}\\nshort\\n${END}`;
  const r = scan(repo({ 'src/keys.ts': `const a = "${good}", b = "${bad}";\n` }), { audit: false, history: false });
  const hits = r.scan.findings.filter((g: Raw) => g.check === 'secrets.key_pattern');
  assert.ok(hits.some((g: Raw) => g.severity === 'critical'), JSON.stringify(hits.map((g: Raw) => [g.severity, g.title])));
});

test('finding 18: a real-structure key in an example file keeps its severity and gains the example note', () => {
  const r = scan(repo({ '.env.example': `STRIPE_KEY=${REAL_STRIPE}\n`, 'src/a.ts': 'export const a = 1;\n' }), { audit: false, history: false });
  const g = r.scan.findings.find((x: Raw) => x.file === '.env.example' && /Stripe|stripe/.test(x.title));
  assert.ok(g, JSON.stringify(r.scan.findings.map((x: Raw) => [x.file, x.title])));
  assert.equal(g.severity, 'critical');
  assert.match(g.title, /found in an example file/);
});

test('finding 18: the docs and the code say the same about example files', () => {
  const docs = fs.readFileSync('docs/reference.md', 'utf8');
  assert.match(docs, /an example file/);
  assert.doesNotMatch(docs, /example file[^.]*(?:stays|stay|is|are) low/i);
});

test('finding 19: an invalid-structure key has its own headline and no rotate advice, in markdown and html', () => {
  const res = scan(repo({ 'src/a.ts': `const k = '${FAKE_WORD}';\n` }), { audit: false, history: false });
  assert.ok(res.scan.findings.some((g: Raw) => /invalid key structure/.test(g.title)), 'the structure finding exists');
  const dir = tmpProject({ 'scan.json': scanEnv(res.scan.findings, { notRun: res.scan.notRun, checked: res.scan.checked }), ...allAi() });
  buildReport(dir);
  for (const name of ['report.md', 'report.html']) {
    const text = fs.readFileSync(path.join(dir, '.stanch', name), 'utf8');
    assert.match(text, /not a valid key/, name);
    assert.doesNotMatch(text, /A live secret key is written into your code/, name);
    assert.doesNotMatch(text, /Rotate this key|Rotate each key|rotate it first|Keys to rotate|Rotate the key|A live secret key/i, name); // the general help line about "a key to rotate" is not advice about this finding
  }
});
