import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { scan } from '../src/scan.js';
import { buildReport } from '../src/report/index.js';
import { scanEnv, allAi, tmpProject, repo, type Raw } from './helpers.js';

const win = process.platform === 'win32' && 'fake tools are not run on Windows';
const CHECK = 'config.dependency_advisory';
const NO_LOCK = 'dependency_advisory_no_lockfile';
const run = (files: Record<string, string>) => scan(repo(files), { audit: true, history: false, npmBin: '/nonexistent/npm', osvBin: '/nonexistent/osv' });
const noLock = (r: Raw): string[] => r.scan.notApplicable.filter((n: Raw) => n.check === NO_LOCK).map((n: Raw) => n.why);
const notRunAdvisory = (r: Raw): string[] => r.scan.notRun.filter((n: Raw) => n.check === CHECK && /no lockfile/.test(n.why)).map((n: Raw) => n.why);

interface Row { name: string; files: Record<string, string>; notes: RegExp[] }
// The case table: input class, literal expected result. `notes` are the no-lockfile lines expected, in order; [] means none.
const ROWS: Row[] = [
  { name: 'Python pyproject.toml, no lockfile', files: { 'pyproject.toml': '[project]\nname = "a"\n', 'a.py': 'x = 1\n' }, notes: [/^pyproject\.toml: advisories were not checked because there is no lockfile \(poetry\.lock, uv\.lock, pdm\.lock, pylock\.toml or requirements\.txt\)$/] },
  { name: 'Python setup.py only, no lockfile', files: { 'setup.py': 'from setuptools import setup\nsetup()\n', 'a.py': 'x = 1\n' }, notes: [/^setup\.py: advisories were not checked because there is no lockfile/] },
  { name: 'JavaScript package.json, no lockfile', files: { 'package.json': '{"name":"a"}\n', 'a.js': 'x = 1\n' }, notes: [/^package\.json: advisories were not checked because there is no lockfile \(package-lock\.json/] },
  { name: 'nested manifest, no lockfile anywhere', files: { 'svc/pyproject.toml': '[project]\n', 'a.py': 'x = 1\n' }, notes: [/^svc\/pyproject\.toml: advisories were not checked because there is no lockfile/] },
  { name: 'two manifests, no lockfile', files: { 'pyproject.toml': '[project]\n', 'package.json': '{}\n' }, notes: [/^package\.json: advisories/, /^pyproject\.toml: advisories/] },
  { name: 'lockfile present (poetry.lock)', files: { 'pyproject.toml': '[project]\n', 'poetry.lock': '# lock\n' }, notes: [] },
  { name: 'lockfile present but empty', files: { 'pyproject.toml': '[project]\n', 'uv.lock': '' }, notes: [] },
  { name: 'two lockfiles', files: { 'pyproject.toml': '[project]\n', 'poetry.lock': 'x\n', 'requirements.txt': 'flask==1.0\n' }, notes: [] },
  { name: 'lockfile in a parent folder covers a nested manifest', files: { 'poetry.lock': 'x\n', 'svc/pyproject.toml': '[project]\n' }, notes: [] },
  { name: 'no manifest and no lockfile at all', files: { 'README.md': '# a\n' }, notes: [] },
];

for (const row of ROWS) {
  test(`deps no-lockfile table: ${row.name}`, { skip: win }, () => {
    const r = run(row.files);
    const got = noLock(r);
    assert.equal(got.length, row.notes.length, got.join('\n'));
    row.notes.forEach((re, i) => { assert.match(got[i]!, re); });
    assert.deepEqual(notRunAdvisory(r), [], 'a missing lockfile is not a "did not run" gap');
    if (row.notes.length) assert.ok(!r.scan.checked.includes(CHECK), 'it must not read as a pass');
  });
}

test('deps no-lockfile: the report names it, in md and html, and it is neither a pass nor a gap', { skip: win }, () => {
  const notes = run({ 'pyproject.toml': '[project]\n', 'a.py': 'x = 1\n' }).scan.notApplicable.filter((n: Raw) => n.check === NO_LOCK);
  assert.equal(notes.length, 1);
  const dir = tmpProject({ 'scan.json': scanEnv([], { notApplicable: notes }), ...allAi() });
  const withNote = buildReport(dir);
  const base = tmpProject({ 'scan.json': scanEnv([], {}), ...allAi() });
  const none = buildReport(base);
  assert.equal(withNote.verdict, none.verdict, 'the line does not change the verdict');
  const md = fs.readFileSync(path.join(dir, '.stanch', 'report.md'), 'utf8');
  const html = fs.readFileSync(path.join(dir, '.stanch', 'report.html'), 'utf8');
  for (const text of [md, html]) {
    assert.match(text, /pyproject\.toml: advisories were not checked because there is no lockfile/);
    assert.doesNotMatch(text, /no coverage finished|scan coverage|dependency_advisory_no_lockfile/);
  }
  assert.doesNotMatch(md.split('## Technical details')[1] ?? '', /Everything ran/);
});

test('deps no-lockfile: the coverage row says not checked and why', { skip: win }, () => {
  const r = run({ 'pyproject.toml': '[project]\n', 'a.py': 'x = 1\n' });
  const py = (r.map as Raw).coverage?.languages?.find((l: Raw) => l.language === 'Python');
  assert.ok(py, 'a Python coverage row exists');
  assert.match(JSON.stringify(py), /pyproject\.toml: not checked \(no lockfile/);
});

test('deps no-lockfile: docs state it', () => {
  assert.match(fs.readFileSync('docs/reference.md', 'utf8'), /no lockfile/i);
  assert.match(fs.readFileSync('CHANGELOG.md', 'utf8').split('## [0.5.0]')[0]!, /lockfile/i);
});
