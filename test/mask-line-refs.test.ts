import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { maskSecrets, isFileName } from '../src/secret.js';
import { buildReport } from '../src/report/index.js';
import { tmpProject, scanEnv, allAi, f } from './helpers.js';

// The case table: a line reference after a file name is not a secret, whatever punctuation a diagnostic puts after it. Real values still mask.
const ROWS: { name: string; text: string; want: string }[] = [
  { name: 'line then colon and message', text: 'AuthController.php:47: error', want: 'AuthController.php:47: error' },
  { name: 'line, column, colon and message', text: 'auth.ts:47:3: message', want: 'auth.ts:47:3: message' },
  { name: 'line then exclamation mark is a value, not a location', text: 'auth.ts:47!', want: 'auth.ts:[secret, 3 chars]' },
  { name: 'line then question mark is a value, not a location', text: 'auth.ts:47?', want: 'auth.ts:[secret, 3 chars]' },
  { name: 'line then comma', text: 'see auth.ts:47, then', want: 'see auth.ts:47, then' },
  { name: 'line at the end of the text', text: 'auth.ts:47', want: 'auth.ts:47' },
  { name: 'shell script name', text: 'auth.sh:12: unexpected token', want: 'auth.sh:12: unexpected token' },
  { name: 'compound env file name', text: 'secret.env.local:47', want: 'secret.env.local:47' },
  { name: 'compound env file name with a space', text: 'secret.env.local: 47', want: 'secret.env.local: 47' },
  { name: 'digits then letters is not a line reference', text: 'auth.ts:47abc', want: 'auth.ts:[secret, 5 chars]' },
  { name: 'digits then a word after the colon is not a line reference', text: 'auth.ts:47:x', want: 'auth.ts:[secret, 4 chars]' },
  { name: 'a real value after a compound file name still masks', text: 'secret.env.local: hunter2hunter2', want: 'secret.env.local: [secret, 14 chars]' },
  { name: 'a real value after a shell script name still masks', text: 'auth.sh=Sup3rSecretValue99', want: 'auth.sh=Sup3[masked]' },
  { name: 'an extension in the middle with a non-suffix tail is not a file name', text: 'config.json.token: 12', want: 'config.json.token: [secret, 2 chars]' },
  { name: 'dotted key with no extension in it', text: 'my.auth.local: 12', want: 'my.auth.local: [secret, 2 chars]' },
  { name: 'dotted credential key', text: 'app.auth.token: 12', want: 'app.auth.token: [secret, 2 chars]' },
  { name: 'credential key with a number', text: 'password: 47', want: 'password: [secret, 2 chars]' },
];
for (const row of ROWS) test(`finding 20 and 21: line references: ${row.name}`, () => { assert.equal(maskSecrets(row.text), row.want); });

// Round 2, finding 1: only bare location syntax after a colon is exempt. A quoted value or an = assignment always masks, whatever punctuation it holds.
const ASSIGNED: { name: string; text: string; want: string }[] = [
  { name: 'double-quoted with equals and punctuation', text: 'password.txt="932710!"', want: 'password.txt="[secret, 7 chars]"' },
  { name: 'double-quoted with equals, digits only', text: 'password.txt="932710"', want: 'password.txt="[secret, 6 chars]"' },
  { name: 'single-quoted with equals', text: "password.txt='47'", want: "password.txt='[secret, 2 chars]'" },
  { name: 'quoted after a colon and a space', text: 'password.txt: "932710"', want: 'password.txt: "[secret, 6 chars]"' },
  { name: 'quoted after a colon with no space', text: 'auth.ts:"47"', want: 'auth.ts:"[secret, 2 chars]"' },
  { name: 'bare equals, digits only', text: 'auth.ts=47', want: 'auth.ts=[secret, 2 chars]' },
  { name: 'bare equals with punctuation', text: 'password.txt=932710!', want: 'password.txt=[secret, 7 chars]' },
  { name: 'bare equals with a space after it', text: 'password.txt= 932710!', want: 'password.txt= [secret, 7 chars]' },
  { name: 'bare colon with punctuation that is no location', text: 'password.txt:932710!', want: 'password.txt:[secret, 7 chars]' },
  { name: 'json pair, quoted key and value', text: '{"password.txt": "932710!"}', want: '{"password.txt": "[secret, 7 chars]"}' },
];
for (const row of ASSIGNED) test(`round 2 finding 1: assignments always mask: ${row.name}`, () => { assert.equal(maskSecrets(row.text), row.want); });

const LEAKS = ['932710!', '932710', '932710?', '932710.'];
for (const value of LEAKS) {
  for (const shape of ['password.txt="V"', "password.txt='V'", 'password.txt=V', 'password.txt: "V"', '{"password.txt": "V"}', 'password.txt:V']) {
    if (shape === 'password.txt:V' && !/[!?]/.test(value)) continue; // digits after a bare colon are a line reference by design
    const text = shape.replace('V', value);
    test(`round 2 finding 1: the value never survives: ${text}`, () => { assert.ok(!maskSecrets(text).includes('932710'), text); });
  }
}

test('round 2 finding 1: a finding that quotes an assignment shows no value in the report or the json', () => {
  const finding = f({ id: 'S-002', check: 'secrets.generic', class: 'secrets', severity: 'high', file: 'config/app.ini', line: 3, title: 'A password is written in a file', evidence: 'password.txt="932710!" is set in config/app.ini', fix: 'Move password.txt="932710!" out of the file.' });
  const dir = tmpProject({ 'scan.json': scanEnv([finding]), ...allAi() });
  buildReport(dir);
  for (const name of ['report.md', 'report.html', 'report.json']) {
    const file = path.join(dir, '.stanch', name);
    if (fs.existsSync(file)) assert.ok(!fs.readFileSync(file, 'utf8').includes('932710'), name);
  }
});

const NAMES: [string, boolean][] = [['auth.sh', true], ['secret.env.local', true], ['.env.production', true], ['AuthController.php', true], ['auth.json', true], ['auth', false], ['app.auth.token', false], ['my.auth.local', false], ['config.json.token', false]];
for (const [name, want] of NAMES) test(`file name test: ${name} is ${want ? '' : 'not '}a file name`, () => { assert.equal(isFileName(name), want); });
