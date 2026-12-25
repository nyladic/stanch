import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { scan } from '../src/scan.js';
import { buildReport } from '../src/report/index.js';
import { renderReport } from '../src/report/render.js';
import { renderHtml } from '../src/report/html.js';
import { scanEnv, allAi, tmpProject, repo, tempDir, type Raw } from './helpers.js';

// Loaded by a variable specifier, inside each test, so this file builds before the module exists and each test then fails as a test.
const TRUTH_MODULE = '../src/report/coverage-truth.js';
const checkState = async (id: string, t: Raw): Promise<string> => ((await import(TRUTH_MODULE)) as { checkState: (id: string, t: Raw) => string }).checkState(id, t);

const win = process.platform === 'win32' && 'fake tools are not run on Windows';
const LOCK_NOTE = /package\.json: advisories were not checked because there is no lockfile/;

/** A real scan of the files, its real findings, checked ids and notRun entries, written as the scan envelope and reported on. */
function reportOf(files: Record<string, string>, opts: Raw = {}): { md: string; html: string; verdict: string; res: Raw } {
  const res = scan(repo(files), { history: false, npmBin: '/nonexistent/npm', osvBin: '/nonexistent/osv', ...opts });
  const dir = tmpProject({ 'scan.json': scanEnv(res.scan.findings, { notRun: res.scan.notRun, checked: res.scan.checked, notApplicable: res.scan.notApplicable }), ...allAi() });
  const built = buildReport(dir);
  return { md: fs.readFileSync(path.join(dir, '.stanch', 'report.md'), 'utf8'), html: fs.readFileSync(path.join(dir, '.stanch', 'report.html'), 'utf8'), verdict: built.verdict, res };
}
const section = (md: string, head: string): string => (md.split(`## ${head}\n`)[1] ?? '').split('\n## ')[0] ?? '';
const SNAP = JSON.stringify({ vulnerabilities: {} });
const snapshotFile = (): string => { const p = path.join(tempDir('snap'), 'audit.json'); fs.writeFileSync(p, SNAP); return p; };

test('finding 1: a missing lockfile keeps the verdict inconclusive even when an audit snapshot was read', { skip: win }, () => {
  const r = reportOf({ 'package.json': '{"dependencies":{"a":"1"}}\n', 'a.js': 'x = 1\n' }, { auditSnapshot: snapshotFile() });
  assert.ok(r.res.scan.findings.some((g: Raw) => g.check === 'config.no_lockfile'), 'the finding is raised');
  assert.ok(r.res.scan.notRun.some((n: Raw) => LOCK_NOTE.test(n.why)), 'the not-run note is kept');
  assert.equal(r.verdict, 'inconclusive');
  assert.doesNotMatch(r.md, /Everything ran/);
});

test('finding 2: an advisory check that did not run never appears under What passed, in markdown and html', { skip: win }, () => {
  const r = reportOf({ 'package.json': '{"name":"a"}\n', 'a.js': 'x = 1\n' }, { audit: false });
  assert.ok(!r.res.scan.findings.some((g: Raw) => g.check === 'config.no_lockfile'));
  for (const text of [section(r.md, 'What passed'), r.html.slice(r.html.indexOf('What passed'), r.html.indexOf('Not checked'))]) {
    assert.doesNotMatch(text, /Known holes in dependencies/);
  }
});

test('finding 2: the lockfile check has its own display label, apart from the advisory check', async () => {
  const t = { checked: ['config.no_lockfile'], notRunChecks: ['config.dependency_advisory'], skippedPasses: [] as string[] };
  const md = renderReport({ findings: [], checked: ['config.no_lockfile'], scanDone: true, notRun: ['config.dependency_advisory: dependency advisories disabled (--no-audit)'], scanNotRun: [{ check: 'config.dependency_advisory', line: 'config.dependency_advisory: dependency advisories disabled (--no-audit)' }] } as Raw);
  assert.equal(await checkState('config.no_lockfile', t), 'ran');
  assert.equal(await checkState('config.dependency_advisory', t), 'not run');
  const passed = section(md, 'What passed');
  assert.match(passed, /Dependency lockfiles/);
  assert.doesNotMatch(passed, /Known holes in dependencies/);
});

test('finding 9: --no-audit still records the manifest-specific missing-lockfile note', { skip: win }, () => {
  const r = reportOf({ 'package.json': '{"dependencies":{"a":"1"}}\n', 'a.js': 'x = 1\n' }, { audit: false });
  assert.ok(r.res.scan.notRun.some((n: Raw) => n.check === 'config.dependency_advisory' && LOCK_NOTE.test(n.why)), JSON.stringify(r.res.scan.notRun));
  assert.equal(r.verdict, 'inconclusive');
});

test('finding 10: the Android wrapper note does not claim the application dependencies were checked', { skip: win }, () => {
  const files = { 'pubspec.yaml': 'name: a\ndependencies:\n  flutter:\n    sdk: flutter\n', 'android/app/build.gradle': 'apply plugin: "com.android.application"\n', 'lib/main.dart': 'void main() {}\n' };
  const res = scan(repo(files), { history: false, osvBin: '/nonexistent/osv', npmBin: '/nonexistent/npm' });
  const note = (res.scan.notApplicable ?? []).find((n: Raw) => n.check === 'dependency_advisory_by_hand');
  assert.ok(note, 'the wrapper note exists');
  assert.doesNotMatch(note.why, /which were\)|were checked|, which were/);
  assert.match(note.why, /only if/);
});

test('finding 22: the Not checked section and the incomplete summary name the missing lockfile, not only "scan coverage did not finish"', { skip: win }, () => {
  const r = reportOf({ 'package.json': '{"dependencies":{"a":"1"}}\n', 'a.js': 'x = 1\n' });
  assert.match(section(r.md, 'Not checked'), LOCK_NOTE);
  assert.match(section(r.md, 'This check is not complete'), LOCK_NOTE);
  assert.match(r.html, LOCK_NOTE);
  assert.doesNotMatch(section(r.md, 'Not checked'), /scan coverage did not finish/);
});

test('finding 23: a skipped AI pass never reads as Everything ran, in markdown and html', () => {
  const input: Raw = { findings: [], light: true, skipped: ['flows'], checked: ['secrets.key_pattern'], notRun: [] as string[], scanDone: true };
  for (const text of [renderReport(input), renderHtml(input)]) {
    assert.doesNotMatch(text, /Everything ran/);
    assert.match(text, /customer journeys[^.]*skipped by choice/);
  }
});

test('finding 24: a run with only manual-check items never prints Nothing was skipped', () => {
  const input: Raw = { findings: [], checked: ['secrets.key_pattern'], notRun: [] as string[], byHand: ['android/app/build.gradle: check this by hand'], scanDone: true };
  for (const text of [renderReport(input), renderHtml(input)]) {
    assert.doesNotMatch(text, /Nothing was skipped/);
    assert.match(text, /Only the items listed under Check by hand below were not checked/);
  }
});

// The case table for checkState, with literal answers.
const TRUTH = { checked: ['a.ran', 'AI pass access'], notRunChecks: ['a.notrun', 'a.both'], skippedPasses: ['flows'] };
const ROWS: [string, string][] = [
  ['a.ran', 'ran'], ['a.notrun', 'not run'], ['a.both', 'not run'], ['a.unknown', 'not run'], ['AI pass access', 'ran'], ['AI pass flows', 'skipped'], ['AI pass logic', 'not run'], ['', 'not run'],
];
for (const [id, want] of ROWS) test(`check state table: ${id || '(empty id)'} is ${want}`, async () => { assert.equal(await checkState(id, { ...TRUTH, checked: [...TRUTH.checked, 'a.both'] }), want); });
