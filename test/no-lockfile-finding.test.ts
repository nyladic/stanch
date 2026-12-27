import test from 'node:test';
import assert from 'node:assert/strict';
import { scan } from '../src/scan.js';
import { buildReport } from '../src/report/index.js';
import { repo, scanEnv, allAi, tmpProject, type Raw } from './helpers.js';

const win = process.platform === 'win32' && 'fake tools are not run on Windows';
const run = (files: Record<string, string>, audit = true) => scan(repo(files), { audit, history: false, npmBin: '/nonexistent/npm', osvBin: '/nonexistent/osv' });
const found = (r: Raw): Raw[] => r.scan.findings.filter((x: Raw) => x.check === 'config.no_lockfile');
const noted = (r: Raw): number => r.scan.notRun.filter((n: Raw) => n.check === 'config.dependency_advisory' && /there is no lockfile/.test(n.why)).length;

// The case table. `want` is the manifests expected to carry a finding, in order. The notRun line must stay in every row that has a manifest with no lockfile.
const ROWS: { name: string; files: Record<string, string>; want: string[]; note: number }[] = [
  { name: 'composer.json with packages, no lockfile', files: { 'composer.json': '{"require":{"php":"^8.2","laravel/framework":"^11"}}\n', 'a.php': '<?php\n' }, want: ['composer.json'], note: 1 },
  { name: 'package.json with dependencies, no lockfile', files: { 'package.json': '{"dependencies":{"react":"18.0.0"}}\n', 'a.js': 'x = 1\n' }, want: ['package.json'], note: 1 },
  { name: 'package.json with only devDependencies, no lockfile', files: { 'package.json': '{"devDependencies":{"vite":"5.0.0"}}\n' }, want: ['package.json'], note: 1 },
  { name: 'package.json with no dependencies', files: { 'package.json': '{"name":"a"}\n' }, want: [], note: 1 },
  { name: 'composer.json that requires only php and extensions', files: { 'composer.json': '{"require":{"php":"^8.2","ext-json":"*"}}\n' }, want: [], note: 1 },
  { name: 'package.json that does not parse (fail closed)', files: { 'package.json': '{oops\n' }, want: ['package.json'], note: 1 },
  { name: 'Cargo.toml with a dependency', files: { 'Cargo.toml': '[package]\nname = "a"\n\n[dependencies]\nserde = "1"\n' }, want: ['Cargo.toml'], note: 1 },
  { name: 'Cargo.toml without dependencies', files: { 'Cargo.toml': '[package]\nname = "a"\n' }, want: [], note: 1 },
  { name: 'Gemfile with a gem', files: { Gemfile: "source 'https://rubygems.org'\ngem 'rails'\n" }, want: ['Gemfile'], note: 1 },
  { name: 'lockfile present', files: { 'composer.json': '{"require":{"a/b":"1"}}\n', 'composer.lock': '{}\n' }, want: [], note: 0 },
  { name: 'lockfile in a parent folder covers a nested manifest', files: { 'package-lock.json': '{}\n', 'svc/package.json': '{"dependencies":{"a":"1"}}\n' }, want: [], note: 0 },
  { name: 'nested manifest, no lockfile anywhere', files: { 'svc/composer.json': '{"require":{"a/b":"1"}}\n' }, want: ['svc/composer.json'], note: 1 },
  { name: 'vendored manifest is ignored', files: { 'vendor/x/composer.json': '{"require":{"a/b":"1"}}\n' }, want: [], note: 0 },
  { name: 'no manifest at all', files: { 'README.md': '# a\n' }, want: [], note: 0 },
];
for (const row of ROWS) {
  test(`no-lockfile finding table: ${row.name}`, { skip: win }, () => {
    const r = run(row.files);
    assert.deepEqual(found(r).map((x: Raw) => x.file), row.want);
    assert.equal(noted(r), row.note, 'the inconclusive note stays');
  });
}
test('no-lockfile finding: medium, certain, on line 1 of the manifest, with a fix that names the lockfile', { skip: win }, () => {
  const g = found(run({ 'composer.json': '{"require":{"a/b":"1"}}\n' }))[0]!;
  assert.equal(g.severity, 'medium');
  assert.equal(g.confidence, 'certain');
  assert.equal(g.line, 1);
  assert.match(g.title, /no lockfile/i);
  assert.match(g.fix, /composer\.lock/);
});
test('no-lockfile finding: it is reported with --no-audit too, and the verdict stays inconclusive-or-worse', { skip: win }, () => {
  const r = run({ 'package.json': '{"dependencies":{"a":"1"}}\n' }, false);
  assert.equal(found(r).length, 1);
  assert.equal(noted(r), 1, 'the manifest-specific note is kept with --no-audit');
  const dir = tmpProject({ 'scan.json': scanEnv(r.scan.findings, { notRun: r.scan.notRun, checked: r.scan.checked }), ...allAi() });
  assert.equal(buildReport(dir).verdict, 'inconclusive');
});
