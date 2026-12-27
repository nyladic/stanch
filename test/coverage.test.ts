import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { scan, writeOutputs } from '../src/scan.js';
import { buildReport } from '../src/report/index.js';
import { CHECK_IDS } from '../src/config.js';
import { PLAIN } from '../src/report/plain.js';
import { ROOT, fxFilled, scanFx, repo, type Raw } from './helpers.js';

const read = (p: string): string => fs.readFileSync(path.join(ROOT, p), 'utf8');
const rows = (res: Raw): Raw[] => res.map.coverage?.languages ?? [];
const row = (res: Raw, name: string): Raw => {
  const hit = rows(res).find((r) => r.language === name);
  assert.ok(hit, `coverage row ${name}; got ${rows(res).map((r) => r.language).join(', ')}`);
  return hit;
};
const NAMES = ['JavaScript/TypeScript', 'Python', 'Go', 'Java', 'Kotlin', 'C#', 'PHP', 'Ruby', 'Rust', 'Swift', 'Dart', 'Elixir', 'Scala', 'C/C++'];

test('prompts: the five pass agents speak of any language and carry the mobile instruction', () => {
  for (const pass of ['access', 'money-data', 'flows', 'logic', 'general']) {
    const t = read(`agents/${pass}.md`);
    assert.match(t, /any language and framework/i, `${pass}: any language`);
    assert.match(t, /entryPoints/, `${pass}: entryPoints`);
    assert.match(t, /notRead/, `${pass}: notRead`);
    assert.ok(!/Next\.js only|only Next\.js/i.test(t), `${pass}: not Next.js only`);
  }
  assert.match(read('agents/access.md'), /ai\.access\.mobile_deeplink_no_auth/);
  assert.match(read('agents/access.md'), /mobile\.deepLinks/);
  assert.match(read('agents/money-data.md'), /ai\.money-data\.client_only_premium/);
  assert.match(read('agents/money-data.md'), /mobile\.premiumHints/);
  assert.match(read('agents/access.md'), /`auth: "none-seen"` is a lead, not a verdict|none-seen[^\n]*lead, not a verdict/);
  assert.match(read('skills/check/SKILL.md'), /any language/i);
});

test('coverage: map lists three levels per language present', () => {
  const res = scanFx('lang-all');
  assert.deepEqual(rows(res).map((r) => r.language).sort(), [...NAMES].sort());
  const py = row(res, 'Python');
  assert.equal(py.files, 1);
  assert.ok(py.ruleChecked.includes('secrets'));
  assert.equal(py.aiReviewed, 'yes');
  assert.deepEqual(py.deep, [], 'no Python framework route was seen in this fixture');
  assert.deepEqual(py.deepRules, ['FastAPI', 'Flask', 'Django']);
  assert.deepEqual(row(res, 'Dart').deepRules, []);
  const entries = scanFx('lang-entries');
  assert.deepEqual(row(entries, 'Python').deep, ['FastAPI', 'Flask', 'Django']);
  assert.deepEqual(row(entries, 'Go').deep, ['Go net/http', 'gin', 'echo', 'chi']);
  assert.deepEqual(row(entries, 'Elixir').deep, ['Phoenix']);
  assert.ok(row(entries, 'JavaScript/TypeScript').deep.includes('Express'));
  const flutter = scanFx(fxFilled('mobile-flutter'));
  assert.ok(row(flutter, 'Dart').ruleChecked.includes('mobile source checks'));
  assert.equal(rows(scanFx('lang-all')).some((r) => r.language === 'HTML'), false);
});

test('coverage: dependency files appear with their outcome in the language row', () => {
  const res = scan(repo({ 'main.go': 'package main\n', 'go.mod': 'module x\n', 'Package.resolved': '{}\n', 'App.swift': 'import Foundation\n' }), { audit: true, history: false, npmBin: '/nonexistent/npm', osvBin: '/nonexistent/osv', trivyBin: '/nonexistent/trivy' });
  assert.ok(row(res, 'Go').ruleChecked.some((x: string) => x.startsWith("go.mod: not checked")), JSON.stringify(row(res, 'Go').ruleChecked));
  assert.ok(row(res, 'Swift').ruleChecked.some((x: string) => x.startsWith("Package.resolved: not checked")), JSON.stringify(row(res, 'Swift').ruleChecked));
});

test('coverage: a manifest path that contains ": " keeps its row, the path is carried as a field, not read back from the text', { skip: process.platform === 'win32' && 'Windows does not allow a colon in a file name' }, () => {
  const rel = 'we: ird/composer.json';
  const res = scan(repo({ 'a.php': '<?php\n', [rel]: '{"require":{"a/b":"1"}}\n' }), { audit: true, history: false, npmBin: '/nonexistent/npm', osvBin: '/nonexistent/osv' });
  const note = res.scan.notRun.find((n) => n.check === 'config.dependency_advisory' && n.why.includes('there is no lockfile'));
  assert.equal((note as { file?: string } | undefined)?.file, rel);
  assert.ok(row(res, 'PHP').ruleChecked.some((x: string) => x.startsWith(`${rel}: `)), JSON.stringify(row(res, 'PHP').ruleChecked));
});

test('report: markdown and html show the coverage table and the files not read', () => {
  const dir = fxFilled('lang-all');
  writeOutputs(dir, scan(dir, { audit: false, history: false, light: true }));
  const { markdown, html } = buildReport(dir);
  assert.match(markdown, /## What was read, by language/);
  assert.match(markdown, /\| Language \| Files \| Rule-checked \| AI-reviewed \| Deep framework rules \|/);
  assert.match(markdown, /\| Python \| 1 \| [^|]*secrets[^|]* \| yes \|/);
  assert.match(markdown, /## Files not read/);
  assert.match(markdown, /`util\.go`: no entry point or risk word/);
  assert.match(markdown, /`add\.rs`: no entry point or risk word/);
  assert.match(html, /What was read, by language/);
  assert.match(html, /<table[^>]*>[\s\S]*Deep framework rules[\s\S]*<\/table>/);
  assert.ok(html.includes('util.go') && html.includes('Files not read'));
});

test('report: a long not-read list is cut with a count, never dropped', () => {
  const files: Record<string, string> = {};
  for (let i = 0; i < 60; i++) files[`pkg/f${String(i).padStart(2, '0')}.go`] = `package pkg\n\nfunc F${i}() int { return ${i} }\n`;
  const dir = repo(files);
  writeOutputs(dir, scan(dir, { audit: false, history: false, light: true }));
  const { markdown } = buildReport(dir);
  assert.match(markdown, /and 20 more/);
  assert.ok(markdown.includes('`pkg/f00.go`') && !markdown.includes('`pkg/f59.go`'));
});

test('docs: README, reference and CHANGELOG carry the three-level table and never claim all languages without it', () => {
  // The table moved from the README to docs/languages.md when the README was rewritten.
  const languages = read('docs/languages.md');
  assert.match(languages, /\| Language \| Full support \| Rule-checked \| AI-reviewed \| Deep framework rules \|/);
  for (const n of NAMES) assert.ok(languages.includes(n), `docs/languages.md names ${n}`);
  assert.match(languages, /does not claim to cover every language/i);
  for (const rel of ['README.md', 'docs/languages.md', 'docs/reference.md', 'docs/faq.md', 'CHANGELOG.md', 'skills/check/SKILL.md', ...['access', 'money-data', 'flows', 'logic', 'general', 'claims'].map((p) => `agents/${p}.md`)]) {
    for (const line of read(rel).split('\n')) if (/\ball (?:common |major )?(?:programming )?languages\b/i.test(line)) assert.match(line, /\b(?:not|never|no)\b/i, `${rel}: "${line.slice(0, 80)}"`);
  }
  const ref = read('docs/reference.md');
  assert.match(ref, /## Language coverage/);
  for (const id of ['secrets.mobile_bundled_key', 'config.mobile_token_storage', 'config.android_cleartext', 'config.ios_ats_exception', 'config.tls_bypass', 'config.android_debuggable', 'db.firebase_rules_open']) assert.ok(ref.includes(id), `reference names ${id}`);
  assert.match(ref, /go\.mod/); assert.match(ref, /Trivy/); assert.match(ref, /notRead/); assert.match(ref, /entryPoints/);
  const unreleased = read('CHANGELOG.md').split('## 0.2.1')[0]!;
  assert.match(unreleased, /language/i); assert.match(unreleased, /mobile/i); assert.match(unreleased, /Trivy/); assert.match(unreleased, /go\.mod/);
});

test('plugin.json hosts match the docs after the Trivy change', () => {
  const hosts: string[] = JSON.parse(read('.claude-plugin/plugin.json')).network.hosts;
  assert.deepEqual([...hosts].sort(), ['api.osv.dev', 'ghcr.io', 'mirror.gcr.io', 'registry.npmjs.org']);
  for (const h of hosts) { assert.ok(read('docs/reference.md').includes(h), `reference names ${h}`); assert.ok(read('README.md').includes(h), `README names ${h}`); }
});

test('checks: every new mobile check is registered and has plain wording', () => {
  for (const id of ['secrets.mobile_bundled_key', 'config.mobile_token_storage', 'config.android_cleartext', 'config.ios_ats_exception', 'config.tls_bypass', 'config.android_debuggable', 'db.firebase_rules_open']) {
    assert.ok(CHECK_IDS.includes(id), `${id} in CHECK_IDS`);
    assert.ok(PLAIN[id], `${id} has plain wording`);
  }
});

test('extra: Go, Python, Ruby, Java, Kotlin and C# test files are treated as tests', () => {
  const files: Record<string, string> = {
    'api/user_test.go': 'package api\n', 'tests/test_user.py': 'x = 1\n', 'app/user_test.py': 'x = 1\n', 'spec/user_spec.rb': 'x = 1\n', 'src/UserTest.java': 'class UserTest {}\n', 'src/UserTests.kt': 'class UserTests\n', 'src/UserTests.cs': 'class UserTests {}\n', 'src/Contest.java': 'class Contest {}\n', 'src/latest.go': 'package src\n',
  };
  const res = scan(repo(files), { audit: false, history: false, light: true });
  const notRead = new Map<string, string>((res.map.scopePlan.notRead ?? []).map((n: Raw) => [n.file, n.why]));
  for (const f of ['api/user_test.go', 'tests/test_user.py', 'app/user_test.py', 'spec/user_spec.rb', 'src/UserTest.java', 'src/UserTests.kt', 'src/UserTests.cs']) assert.equal(notRead.get(f), 'test file', f);
  for (const f of ['src/Contest.java', 'src/latest.go']) assert.match(notRead.get(f) ?? '', /no entry point or risk word/, f);
});
