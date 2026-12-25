import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { maskSecrets } from '../src/secret.js';
import { redactDeep } from '../src/redact.js';
import { buildReport } from '../src/report/index.js';
import { tmpProject, scanEnv, allAi, f, type Raw } from './helpers.js';

// Masking is for secret text. A file name that contains a credential word ("Auth" in AuthController.php) is not a credential
// key, so the line number after it is not a secret value. The case table: rendered field text, literal expected text.
const ROWS: { name: string; text: string; want: string }[] = [
  { name: 'file and line (the dogfood report)', text: 'app/Http/Controllers/AuthController.php:47', want: 'app/Http/Controllers/AuthController.php:47' },
  { name: 'file, line and column', text: 'AuthController.php:47:9', want: 'AuthController.php:47:9' },
  { name: 'file and line inside a sentence', text: 'It is at src/auth.ts:12, where Stanch saw it', want: 'It is at src/auth.ts:12, where Stanch saw it' },
  { name: 'file, space, line', text: 'at AuthController.php: 47', want: 'at AuthController.php: 47' },
  { name: 'secret-named file, yaml', text: 'config/secrets.yml:3', want: 'config/secrets.yml:3' },
  { name: 'token file, line', text: 'lib/token.rb:88', want: 'lib/token.rb:88' },
  { name: 'finding id', text: 'S-001 and S-013', want: 'S-001 and S-013' },
  { name: 'severity', text: 'severity: critical', want: 'severity: critical' },
  { name: 'a real credential key still masks', text: 'password: 47', want: 'password: [secret, 2 chars]' },
  { name: 'a real credential value after a file name still masks', text: 'AuthController.php: password=hunter2', want: 'AuthController.php: [secret, 16 chars]' },
  { name: 'file-named key, bare token (kubernetes secret key)', text: 'auth.json: eyJhbGciOiJIUzI1NiJ9', want: 'auth.json: eyJh[masked]' },
  { name: 'file-named key, equals sign', text: 'password.txt=Sup3rSecretValue99', want: 'password.txt=Sup3[masked]' },
  { name: 'file-named key, quoted value', text: 'secret.env: "hunter2hunter2"', want: 'secret.env: "[secret, 14 chars]"' },
  { name: 'file-named key and value both quoted (json)', text: '"credentials.json": "abcdEFGH1234567890zz"', want: '"credentials.json": "abcd[masked]"' },
  { name: 'plural credential key, not a file name', text: 'credentials: abcdEFGH1234567890zz', want: 'credentials: abcd[masked]' },
  { name: 'line reference at the end of a sentence', text: 'Add a rate limit in AuthController.php:47.', want: 'Add a rate limit in AuthController.php:47.' },
  { name: 'digits then letters is not a line reference', text: 'AuthController.php:47abc', want: 'AuthController.php:[secret, 5 chars]' },
  { name: 'line and column', text: 'AuthController.php:47:9', want: 'AuthController.php:47:9' },
  { name: 'line with a trailing colon, then the message', text: 'AuthController.php:47: error', want: 'AuthController.php:47: error' },
  { name: 'dotted credential key still masks', text: 'app.auth.token: 12', want: 'app.auth.token: [secret, 2 chars]' },
];
for (const row of ROWS) test(`masking leaves non-secret fields alone: ${row.name}`, () => { assert.equal(maskSecrets(row.text), row.want); });

const FINDING = f({ id: 'S-001', check: 'auth.client_admin_gate', class: 'auth', severity: 'high', file: 'app/Http/Controllers/AuthController.php', line: 47, title: 'Login has no limit', evidence: 'AuthController.php:47 handles login', fix: 'Add a rate limit in AuthController.php:47.' });

test('masking leaves non-secret fields alone: json output (every field of a finding)', () => {
  const out = redactDeep(FINDING) as Raw;
  for (const key of ['id', 'severity', 'file', 'line', 'check', 'title']) assert.equal(out[key], FINDING[key], key);
  assert.equal(out.evidence, 'AuthController.php:47 handles login');
  assert.equal(out.fix, 'Add a rate limit in AuthController.php:47.');
  assert.equal(maskSecrets(JSON.stringify(FINDING)), JSON.stringify(FINDING));
});

test('masking leaves non-secret fields alone: markdown and html reports', () => {
  const dir = tmpProject({ 'scan.json': scanEnv([FINDING]), ...allAi() });
  buildReport(dir);
  for (const name of ['report.md', 'report.html']) {
    const text = fs.readFileSync(path.join(dir, '.stanch', name), 'utf8');
    assert.doesNotMatch(text, /\[secret, \d+ chars\]/, name);
    assert.match(text, /app\/Http\/Controllers\/AuthController\.php:47/, name);
    assert.match(text, /S-001/, name);
  }
});
