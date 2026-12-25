import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { scan } from '../src/scan.js';
import { repo, type Raw } from './helpers.js';

// Secret-shaped text is built from parts at run time, never written as a literal.
const REAL_STRIPE = 'sk_live_' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4';
const FAKE_WORD = 'sk_live_' + 'FAKEFAKEFAKEFAKEFAKEFAKE';
const LOW_ENTROPY = 'sk_live_' + 'a'.repeat(30);
const SHORT_STRIPE = 'sk_live_' + 'a1B2c3D4e5F6';
const ALPHABET = 'sk_live_' + 'abcdefghijklmnopqrstuvwxyz';
const AWS_REAL = 'AKIA' + 'QPLMZ3X7WK2R5BTV';
const AWS_DOC = 'AKIA' + 'IOSFODNN7EXAMPLE';
const AWS_BAD_CHARS = 'AKIA' + 'QPLMZ8X9WK0R1BTV';
const OPENAI_REAL = 'sk-' + 'proj-' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8';
const OPENAI_FAKE = 'sk-' + 'proj-' + 'a'.repeat(40);
const TEST_MODE = 'sk_test_' + 'a1B2c3D4e5F6g7H8i9J0k1L2';

const run = (files: Record<string, string>) => scan(repo({ 'README.md': '# x\n', ...files }), { audit: false, history: false });
const keyHits = (r: ReturnType<typeof run>) => r.scan.findings.filter((g) => g.check === 'secrets.key_pattern' && g.noted !== true);

interface Row { name: string; file: string; text: string; severity: string; confidence: string; title: RegExp[]; notTitle?: RegExp[] }
const LOW = /low confidence/;
const STRUCT = /invalid key structure/;
const TESTFILE = /test or fixture file/;
const DOCFILE = /documentation file/;

// The case table: input class, literal expected result.
const ROWS: Row[] = [
  { name: 'real key in source', file: 'src/pay.ts', text: `const k = '${REAL_STRIPE}';\n`, severity: 'critical', confidence: 'certain', title: [], notTitle: [LOW] },
  { name: 'real-shaped key in a test file', file: 'tests/pay.test.ts', text: `const k = '${REAL_STRIPE}';\n`, severity: 'medium', confidence: 'likely', title: [LOW, TESTFILE], notTitle: [STRUCT] },
  { name: 'real-shaped key in a fixture folder', file: 'tests/fixtures/keys.ts', text: `export const k = '${REAL_STRIPE}';\n`, severity: 'medium', confidence: 'likely', title: [LOW, TESTFILE] },
  { name: 'fake key (word fake) in a test file', file: 'tests/mask.test.ts', text: `const k = '${FAKE_WORD}';\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT, TESTFILE] },
  { name: 'fake key (word fake) in source', file: 'src/a.ts', text: `const k = '${FAKE_WORD}';\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT], notTitle: [TESTFILE] },
  { name: 'one repeated character in source', file: 'src/a.ts', text: `const k = '${LOW_ENTROPY}';\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT] },
  { name: 'too short Stripe body in source', file: 'src/a.ts', text: `const k = '${SHORT_STRIPE}';\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT] },
  { name: 'alphabet run in source', file: 'src/a.ts', text: `const k = '${ALPHABET}';\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT] },
  { name: 'key-like string in docs, valid structure', file: 'docs/setup.md', text: `Set the key to ${REAL_STRIPE} first.\n`, severity: 'medium', confidence: 'likely', title: [LOW, DOCFILE] },
  { name: 'AWS id, valid structure, in source', file: 'src/aws.ts', text: `const id = '${AWS_REAL}';\n`, severity: 'critical', confidence: 'certain', title: [], notTitle: [LOW] },
  { name: 'AWS id with digits outside base32', file: 'src/aws.ts', text: `const id = '${AWS_BAD_CHARS}';\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT] },
  { name: 'OpenAI key, valid structure, in source', file: 'src/ai.ts', text: `const k = '${OPENAI_REAL}';\n`, severity: 'high', confidence: 'certain', title: [], notTitle: [LOW] },
  { name: 'OpenAI key, one repeated character', file: 'src/ai.ts', text: `const k = '${OPENAI_FAKE}';\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT] },
];

for (const row of ROWS) {
  test(`secrets structure table: ${row.name}`, () => {
    const hits = keyHits(run({ [row.file]: row.text }));
    assert.equal(hits.length, 1);
    const g = hits[0]!;
    assert.equal(g.severity, row.severity);
    assert.equal(g.confidence, row.confidence);
    for (const re of row.title) assert.match(g.title, re);
    for (const re of row.notTitle ?? []) assert.doesNotMatch(g.title, re);
  });
}

test('secrets structure table: the AWS documentation example id is a placeholder and is not reported', () => {
  assert.deepEqual(keyHits(run({ 'src/aws.ts': `const id = '${AWS_DOC}';\n` })), []);
});

test('secrets structure table: a test-mode key in a test file is still only noted, never counted', () => {
  const r = run({ 'tests/pay.test.ts': `const k = '${TEST_MODE}';\n` });
  assert.deepEqual(keyHits(r), []);
  assert.equal(r.scan.findings.filter((g) => g.noted === true).length, 1);
});

test('secrets structure: no key in a test, fixture or doc file is ever critical, whatever its kind', () => {
  const files: Record<string, string> = {};
  for (const dir of ['tests', 'test', 'spec', 'fixtures', 'examples', '__mocks__', 'e2e']) files[`${dir}/k.ts`] = `const a = '${REAL_STRIPE}';\nconst b = '${AWS_REAL}';\nconst c = '${OPENAI_REAL}';\n`;
  files['tests/test_mask.py'] = `K = '${REAL_STRIPE}'\n`;
  files['docs/a.md'] = `${REAL_STRIPE}\n${AWS_REAL}\n`;
  const r = run(files);
  const hits = r.scan.findings.filter((g) => g.check.startsWith('secrets.') && g.noted !== true);
  assert.ok(hits.length >= 9);
  for (const g of hits) assert.notEqual(g.severity, 'critical', `${g.file} ${g.title}`);
  for (const g of hits) assert.equal(g.confidence, 'likely', g.file);
});

test('secrets structure: the reason is in the title and the key value is in no output', () => {
  const out = JSON.stringify(run({ 'tests/a.test.ts': `const k = '${FAKE_WORD}';\n`, 'src/b.ts': `const k = '${REAL_STRIPE}';\n` }).scan);
  assert.ok(!out.includes(FAKE_WORD.slice(8)));
  assert.ok(!out.includes(REAL_STRIPE.slice(8)));
});

function historyRun(file: string, text: string): Raw[] {
  const dir = repo({ 'README.md': '# x\n', [file]: text }, { git: true });
  const git = (...a: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@users.noreply.github.com', ...a], { cwd: dir, stdio: 'ignore' });
  git('rm', '-q', '--cached', file); fs.rmSync(path.join(dir, file)); git('commit', '-q', '-m', 'remove');
  return scan(dir, { audit: false, history: true }).scan.findings.filter((g) => g.check === 'secrets.key_in_history');
}

test('secrets structure table: history, valid key removed from source stays high and certain', () => {
  const h = historyRun('src/old.ts', `const k = '${REAL_STRIPE}';\n`);
  assert.equal(h.length, 1);
  assert.equal(h[0].severity, 'high');
  assert.equal(h[0].confidence, 'certain');
});

test('secrets structure table: history, valid key removed from a test file is medium and likely', () => {
  const h = historyRun('tests/old.test.ts', `const k = '${REAL_STRIPE}';\n`);
  assert.equal(h.length, 1);
  assert.equal(h[0].severity, 'medium');
  assert.equal(h[0].confidence, 'likely');
  assert.match(h[0].title, LOW);
});

test('secrets structure table: history, invalid key removed from source is low and likely', () => {
  const h = historyRun('src/old.ts', `const k = '${FAKE_WORD}';\n`);
  assert.equal(h.length, 1);
  assert.equal(h[0].severity, 'low');
  assert.equal(h[0].confidence, 'likely');
  assert.match(h[0].title, STRUCT);
});

test('secrets structure: docs say how a key is judged', () => {
  const ref = fs.readFileSync('docs/reference.md', 'utf8');
  assert.match(ref, /key structure/i);
  assert.match(ref, /test or fixture file/i);
  assert.match(fs.readFileSync('CHANGELOG.md', 'utf8').split('## [0.5.0]')[0]!, /key structure/i);
});
