import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fxFilled, scanFx, repo } from './helpers.js';
import { historyAdditions } from '../src/git.js';
import { buildContext } from '../src/context.js';

const TEXT_FILE = /\.(ts|tsx|js|jsx|mjs|json|sql|md|toml|ya?ml|env[\w.]*|txt|html|css)$|^\.[\w.]+$/;

function convertToCrlf(dir: string): void {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) { convertToCrlf(full); continue; }
    if (!TEXT_FILE.test(entry.name)) continue;
    fs.writeFileSync(full, fs.readFileSync(full, 'utf8').replace(/\r?\n/g, '\r\n'));
  }
}

const summary = (dir: string): string[] => scanFx(dir).scan.findings.map((finding) => JSON.stringify({ ...finding, id: '' })).sort();

for (const fixture of ['secrets-pos', 'secrets-neg', 'db-pos', 'db-neg', 'db-adv', 'flows-pos', 'flows-neg', 'auth-pos', 'auth-neg', 'config-pos', 'config-neg', 'claims', 'map-app']) {
  test(`a project with Windows line endings gives the same findings as with Unix ones (${fixture})`, () => {
    const unix = fxFilled(fixture);
    const windows = fxFilled(fixture);
    convertToCrlf(windows);
    assert.deepEqual(summary(windows), summary(unix));
  });
}

test('history additions from a CRLF file carry no carriage return', () => {
  const dir = repo({ 'a.js': 'const a = 1;\r\nconst b = 2;\r\n' }, { git: true });
  const added = historyAdditions(dir).adds.map((add) => add.text);
  assert.deepEqual(added, ['const a = 1;', 'const b = 2;']);
});

test('source text and lines read from a CRLF file hold no carriage return', () => {
  const dir = repo({ 'package.json': '{}', 'src/a.ts': 'const a = 1;\r\nconst b = 2;\r\n', 'supabase/migrations/001.sql': 'create table public.t (id int);\r\n' });
  const files = buildContext(dir).files;
  assert.ok(files.length >= 3);
  for (const file of files) {
    assert.ok(!file.text.includes('\r'), `${file.rel} text`);
    assert.ok(file.lines.every((line) => !line.includes('\r')), `${file.rel} lines`);
  }
});
