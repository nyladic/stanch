import test from 'node:test';
import assert from 'node:assert/strict';
import { maskSecrets, isFileName } from '../src/secret.js';

// The case table: a line reference after a file name is not a secret, whatever punctuation a diagnostic puts after it. Real values still mask.
const ROWS: { name: string; text: string; want: string }[] = [
  { name: 'line then colon and message', text: 'AuthController.php:47: error', want: 'AuthController.php:47: error' },
  { name: 'line, column, colon and message', text: 'auth.ts:47:3: message', want: 'auth.ts:47:3: message' },
  { name: 'line then exclamation mark', text: 'auth.ts:47!', want: 'auth.ts:47!' },
  { name: 'line then question mark', text: 'auth.ts:47?', want: 'auth.ts:47?' },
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

const NAMES: [string, boolean][] = [['auth.sh', true], ['secret.env.local', true], ['.env.production', true], ['AuthController.php', true], ['auth.json', true], ['auth', false], ['app.auth.token', false], ['my.auth.local', false], ['config.json.token', false]];
for (const [name, want] of NAMES) test(`file name test: ${name} is ${want ? '' : 'not '}a file name`, () => { assert.equal(isFileName(name), want); });
