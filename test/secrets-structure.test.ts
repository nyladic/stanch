import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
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
const FOUND_TEST = /found in a test or fixture file/;
const FOUND_DOC = /found in a documentation file/;
const STRUCT = /invalid key structure/;
const TESTFILE = /test or fixture file/;

// The case table: input class, literal expected result.
const ROWS: Row[] = [
  { name: 'real key in source', file: 'src/pay.ts', text: `const k = '${REAL_STRIPE}';\n`, severity: 'critical', confidence: 'certain', title: [], notTitle: [LOW] },
  { name: 'valid key in a test file stays critical, with a note', file: 'tests/pay.test.ts', text: `const k = '${REAL_STRIPE}';\n`, severity: 'critical', confidence: 'certain', title: [FOUND_TEST], notTitle: [STRUCT, LOW] },
  { name: 'valid key in a fixture folder stays critical, with a note', file: 'tests/fixtures/keys.ts', text: `export const k = '${REAL_STRIPE}';\n`, severity: 'critical', confidence: 'certain', title: [FOUND_TEST], notTitle: [LOW] },
  { name: 'fake key (word fake) in a test file', file: 'tests/mask.test.ts', text: `const k = '${FAKE_WORD}';\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT, TESTFILE] },
  { name: 'fake key (word fake) in source', file: 'src/a.ts', text: `const k = '${FAKE_WORD}';\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT], notTitle: [TESTFILE] },
  { name: 'one repeated character in source', file: 'src/a.ts', text: `const k = '${LOW_ENTROPY}';\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT] },
  { name: 'too short Stripe body in source', file: 'src/a.ts', text: `const k = '${SHORT_STRIPE}';\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT] },
  { name: 'alphabet run in source', file: 'src/a.ts', text: `const k = '${ALPHABET}';\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT] },
  { name: 'key-like string in docs, valid structure, stays critical with a note', file: 'docs/setup.md', text: `Set the key to ${REAL_STRIPE} first.\n`, severity: 'critical', confidence: 'certain', title: [FOUND_DOC], notTitle: [LOW] },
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

test('secrets structure: a valid key in a test, fixture or doc file is never lowered by its place, only noted', () => {
  const files: Record<string, string> = {};
  for (const dir of ['tests', 'test', 'spec', 'fixtures', '__mocks__', 'e2e']) files[`${dir}/k.ts`] = `const a = '${REAL_STRIPE}';\nconst b = '${AWS_REAL}';\n`;
  files['tests/test_mask.py'] = `K = '${REAL_STRIPE}'\n`;
  files['docs/a.md'] = `${REAL_STRIPE}\n${AWS_REAL}\n`;
  const hits = run(files).scan.findings.filter((g) => g.check === 'secrets.key_pattern' && g.noted !== true);
  assert.ok(hits.length >= 13);
  for (const g of hits) {
    assert.equal(g.severity, 'critical', `${g.file} ${g.title}`);
    assert.equal(g.confidence, 'certain', g.file);
    assert.match(g.title, /found in a (test or fixture|documentation) file/, g.file);
  }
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

test('secrets structure table: history, valid key removed from a test file stays high and likely, with a note', () => {
  const h = historyRun('tests/old.test.ts', `const k = '${REAL_STRIPE}';\n`);
  assert.equal(h.length, 1);
  assert.equal(h[0].severity, 'high');
  assert.equal(h[0].confidence, 'likely');
  assert.match(h[0].title, FOUND_TEST);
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
  assert.match(ref, /found in a test or fixture file/i);
  assert.match(ref, /private key block/i);
  assert.match(fs.readFileSync('CHANGELOG.md', 'utf8').split('## [0.5.0]')[0]!, /key structure/i);
});

// ---- PEM private key blocks: the structure is the body between BEGIN and a matching END
// Prior art: the gitleaks private-key rule asks for at least 64 characters of body and the closing KEY----- line:
// https://github.com/gitleaks/gitleaks/blob/master/cmd/generate/config/rules/privatekey.go
const dashes = '-----';
const head = (label = ''): string => `${dashes}BEGIN ${label}PRIVATE KEY${dashes}`;
const foot = (label = ''): string => `${dashes}END ${label}PRIVATE KEY${dashes}`;
const wrap = (b64: string): string => (b64.match(/.{1,64}/g) ?? []).join('\n');
// A long fixed base64 body with no key material: the bytes are the word abcdefgh repeated.
const FIXED_BODY = wrap(Buffer.alloc(300, 'abcdefgh').toString('base64'));
const escaped = (text: string): string => text.split('\n').join('\\n');
const PASTE_CUT = `${head()}\\nMIIEabc then the paste was cut`;
const hasOpenssl = spawnSync('openssl', ['version']).status === 0;
const generated = (args: string[]): string => execFileSync('openssl', ['genpkey', ...args], { stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim();
const pemHits = (file: string, text: string) => keyHits(run({ [file]: text })).filter((g) => g.resource === 'private_key');
const BLOCK = `${head()}\n${FIXED_BODY}\n${foot()}\n`;

const PEM_ROWS: Row[] = [
  { name: 'dogfood string 1: header, escaped newline, cut paste, in a test file', file: 'tests/test_one_filter.py', text: `PASTE = "${PASTE_CUT}"\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT, TESTFILE] },
  { name: 'dogfood string 1 in source', file: 'src/filter.py', text: `PASTE = "${PASTE_CUT}"\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT] },
  { name: 'dogfood string 2: RSA header, body MIIEabc and qwerty, no END, in a test file', file: 'tests/test_one_filter.py', text: `K = """${head('RSA ')}\nMIIEabc\nqwerty\n"""\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT, TESTFILE] },
  { name: 'dogfood string 2 with an END line, body too short, in source', file: 'src/k.py', text: `K = """${head('RSA ')}\nMIIEabc\nqwerty\n${foot('RSA ')}"""\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT] },
  { name: 'long base64 body but no END line (truncated)', file: 'src/k.py', text: `${head()}\n${FIXED_BODY}\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT] },
  { name: 'END line present but the body is words, not base64', file: 'src/k.py', text: `${head()}\n${'this is not a key just some words in a paste '.repeat(4)}\n${foot()}\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT] },
  { name: 'END label does not match the BEGIN label', file: 'src/k.py', text: `${head('RSA ')}\n${FIXED_BODY}\n${foot()}\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT] },
  { name: 'header and END with nothing between them', file: 'src/k.py', text: `${head()}\n${foot()}\n`, severity: 'low', confidence: 'likely', title: [LOW, STRUCT] },
  { name: 'fixed long base64 body with a matching END, in source', file: 'src/k.py', text: BLOCK, severity: 'critical', confidence: 'certain', title: [], notTitle: [LOW, STRUCT] },
  { name: 'fixed long base64 body with a matching END, in a test file, stays critical with a note', file: 'tests/k.py', text: BLOCK, severity: 'critical', confidence: 'certain', title: [FOUND_TEST], notTitle: [LOW, STRUCT] },
  { name: 'fixed body with an RSA label and matching END', file: 'src/k.py', text: `${head('RSA ')}\n${FIXED_BODY}\n${foot('RSA ')}\n`, severity: 'critical', confidence: 'certain', title: [], notTitle: [LOW] },
  { name: 'valid block inside a quoted string with escaped newlines', file: 'src/k.py', text: `K = "${escaped(BLOCK)}"\n`, severity: 'critical', confidence: 'certain', title: [], notTitle: [LOW] },
  { name: 'shortest real body: 64 base64 characters made of plus signs', file: 'src/k.py', text: `${head()}\n${Buffer.alloc(48, 0xfb).toString('base64')}\n${foot()}\n`, severity: 'critical', confidence: 'certain', title: [], notTitle: [LOW] },
  { name: 'body joined from quoted pieces with plus signs', file: 'src/k.py', text: `K = "${head()}\\n" + "${FIXED_BODY.split('\n').slice(0, 3).join('\\n')}\\n" + "${foot()}"\n`, severity: 'critical', confidence: 'certain', title: [], notTitle: [LOW] },
  { name: 'encrypted block with Proc-Type and DEK-Info lines and a long body', file: 'src/k.py', text: `${head('RSA ')}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n${FIXED_BODY}\n${foot('RSA ')}\n`, severity: 'critical', confidence: 'certain', title: [], notTitle: [LOW] },
];
for (const row of PEM_ROWS) {
  test(`secrets structure PEM table: ${row.name}`, () => {
    const hits = pemHits(row.file, row.text);
    assert.equal(hits.length, 1, JSON.stringify(hits.map((g) => g.title)));
    assert.equal(hits[0]!.severity, row.severity);
    assert.equal(hits[0]!.confidence, row.confidence);
    for (const re of row.title) assert.match(hits[0]!.title, re);
    for (const re of row.notTitle ?? []) assert.doesNotMatch(hits[0]!.title, re);
  });
}

const OPENSSL = { skip: !hasOpenssl && 'openssl is not installed' };
test('secrets structure PEM table: a PEM made by openssl (ed25519) in source is critical, certain', OPENSSL, () => {
  const g = pemHits('src/k.py', `K = """${generated(['-algorithm', 'ed25519'])}\n"""\n`);
  assert.equal(g.length, 1);
  assert.equal(g[0]!.severity, 'critical');
  assert.equal(g[0]!.confidence, 'certain');
  assert.doesNotMatch(g[0]!.title, LOW);
});
test('secrets structure PEM table: a PEM made by openssl (RSA 2048) in a test file stays critical with a note', OPENSSL, () => {
  const g = pemHits('tests/test_keys.py', `K = """${generated(['-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048'])}\n"""\n`);
  assert.equal(g.length, 1);
  assert.equal(g[0]!.severity, 'critical');
  assert.match(g[0]!.title, FOUND_TEST);
});
test('secrets structure PEM table: two blocks in one file are judged one by one', () => {
  const text = `A = """${BLOCK}"""\nB = "${PASTE_CUT}"\n`;
  assert.deepEqual(pemHits('src/two.py', text).map((g) => g.severity).sort(), ['critical', 'low']);
});
test('secrets structure PEM: no body line of the key reaches the output', () => {
  const out = JSON.stringify(run({ 'src/k.py': BLOCK }).scan);
  assert.ok(!out.includes(FIXED_BODY.split('\n')[1]!.slice(0, 32)));
});
