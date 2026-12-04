import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { ROOT } from './helpers.js';
import { f, scanEnv, allAi, tmpProject } from './helpers.js';
import { buildReport } from '../src/report/index.js';
import { stanchVersion } from '../src/version.js';

interface Sync { disagreements: (root: string) => string[]; sync: (root: string) => string[]; sourceVersion: (root: string) => string }
const load = async (): Promise<Sync> => (await import(pathToFileURL(path.join(ROOT, 'scripts', 'sync-version.mjs')).href)) as Sync;
const PLACES = ['package.json', 'package-lock.json', '.claude-plugin/plugin.json', '.claude-plugin/marketplace.json', 'README.md', 'CHANGELOG.md'];

/** A throwaway copy of just the files that name the version. */
function copy(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-ver-'));
  for (const rel of PLACES) { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.copyFileSync(path.join(ROOT, rel), path.join(dir, rel)); }
  return dir;
}

test('every place that names the version agrees with package.json', async () => {
  const { disagreements } = await load();
  assert.deepEqual(disagreements(ROOT), []);
});

test('a planted mismatch in plugin.json, the lock file, the README or the changelog is reported by name', async () => {
  const { disagreements } = await load();
  const dir = copy();
  assert.deepEqual(disagreements(dir), [], 'the copy starts consistent');
  const edit = (rel: string, from: RegExp, to: string) => { const p = path.join(dir, rel); fs.writeFileSync(p, fs.readFileSync(p, 'utf8').replace(from, to)); };
  edit('.claude-plugin/plugin.json', /"version": "[^"]+"/, '"version": "9.9.9"');
  edit('README.md', /badge\/version-[\d.]+-/, 'badge/version-9.9.8-');
  edit('package-lock.json', /("packages": \{\s*"": \{[^}]*?"version": ")[^"]+/, '$19.9.7');
  const bad = disagreements(dir).join('\n');
  assert.match(bad, /plugin\.json: has 9\.9\.9/);
  assert.match(bad, /README\.md#badge: has 9\.9\.8/);
  assert.match(bad, /package-lock\.json#packages: has 9\.9\.7/);
  const pkg = path.join(dir, 'package.json');
  fs.writeFileSync(pkg, fs.readFileSync(pkg, 'utf8').replace(/"version": "[^"]+"/, '"version": "9.9.6"'));
  assert.match(disagreements(dir).join('\n'), /CHANGELOG\.md: no dated heading for 9\.9\.6/);
});

test('the sync script writes package.json\'s version everywhere and changes nothing else', async () => {
  const { disagreements, sync } = await load();
  const dir = copy();
  const pkg = path.join(dir, 'package.json');
  fs.writeFileSync(pkg, fs.readFileSync(pkg, 'utf8').replace(/"version": "[^"]+"/, '"version": "7.8.9"'));
  const before = Object.fromEntries(PLACES.map((r) => [r, fs.readFileSync(path.join(dir, r), 'utf8')]));
  const changed = sync(dir).sort();
  assert.deepEqual(changed, ['.claude-plugin/plugin.json', 'README.md', 'package-lock.json']);
  assert.deepEqual(disagreements(dir), ['CHANGELOG.md: no dated heading for 7.8.9'], 'only the hand-written changelog is left to the release step');
  for (const r of changed) {
    const was = before[r]!.split('\n'); const now = fs.readFileSync(path.join(dir, r), 'utf8').split('\n');
    assert.equal(now.length, was.length);
    assert.ok(now.filter((l, i) => l !== was[i]).length <= 2, `${r} changed only its version lines`);
  }
  assert.deepEqual(sync(dir), [], 'a second run changes nothing');
});

test('the version the report prints comes from package.json, not from a constant', () => {
  const want = (JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')) as { version: string }).version;
  assert.equal(stanchVersion(), want);
  const dir = tmpProject({ 'scan.json': scanEnv([f({ id: 'T-1', severity: 'high', file: 'a.sql', line: 1 })]), ...allAi() });
  buildReport(dir);
  const md = fs.readFileSync(path.join(dir, '.stanch', 'report.md'), 'utf8');
  const html = fs.readFileSync(path.join(dir, '.stanch', 'report.html'), 'utf8');
  assert.match(md, new RegExp(`## About this run\\s+Stanch version ${want.replaceAll('.', '\\.')} ran this check\\.`));
  assert.ok(html.includes(`Stanch version ${want} ran this check.`));
});
