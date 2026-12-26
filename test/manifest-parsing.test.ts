import test from 'node:test';
import assert from 'node:assert/strict';
import { scan } from '../src/scan.js';
import { repo, type Raw } from './helpers.js';

const win = process.platform === 'win32' && 'fake tools are not run on Windows';
const run = (files: Record<string, string>) => scan(repo(files), { audit: true, history: false, npmBin: '/nonexistent/npm', osvBin: '/nonexistent/osv' });
const found = (files: Record<string, string>): Raw[] => run(files).scan.findings.filter((x: Raw) => x.check === 'config.no_lockfile');

// The case table: each ecosystem's own rule for "this manifest lists packages". `lists` is whether config.no_lockfile is expected.
const ROWS: { name: string; files: Record<string, string>; lists: boolean }[] = [
  { name: 'npm: a dependency named php is an npm package, not a platform package', files: { 'package.json': '{"dependencies":{"php":"1.0.0"}}\n' }, lists: true },
  { name: 'npm: ext-json is an npm package name', files: { 'package.json': '{"dependencies":{"ext-json":"1"}}\n' }, lists: true },
  { name: 'npm: lib-x is an npm package name', files: { 'package.json': '{"devDependencies":{"lib-x":"1"}}\n' }, lists: true },
  { name: 'composer: php and ext-json only', files: { 'composer.json': '{"require":{"php":"^8.2","ext-json":"*"}}\n' }, lists: false },
  { name: 'composer: lib-curl, composer-plugin-api and hhvm only', files: { 'composer.json': '{"require":{"lib-curl":"*","composer-plugin-api":"^2","hhvm":"*"},"require-dev":{"composer-runtime-api":"^2"}}\n' }, lists: false },
  { name: 'composer: a real package next to php', files: { 'composer.json': '{"require":{"php":"^8.2","a/b":"1"}}\n' }, lists: true },
  { name: 'gem with parentheses and double quotes', files: { Gemfile: 'source "https://rubygems.org"\ngem("rake")\n' }, lists: true },
  { name: 'gem with parentheses and a space', files: { Gemfile: "gem ( 'rake', '~> 13' )\n" }, lists: true },
  { name: 'gem in a group block', files: { Gemfile: "group :test do\n  gem 'rspec'\nend\n" }, lists: true },
  { name: 'gemspec directive takes the dependencies from the gemspec', files: { Gemfile: 'source "https://rubygems.org"\ngemspec\n' }, lists: true },
  { name: 'a commented-out gem', files: { Gemfile: "source 'https://rubygems.org'\n# gem 'rails'\n" }, lists: false },
  { name: 'cargo: workspace dependencies', files: { 'Cargo.toml': '[workspace]\nmembers = ["a"]\n\n[workspace.dependencies]\nserde = "1"\n' }, lists: true },
  { name: 'cargo: target-specific table with quotes and dots', files: { 'Cargo.toml': '[package]\nname = "a"\n\n[target.\'cfg(unix)\'.dependencies]\nlibc = "0.2"\n' }, lists: true },
  { name: 'cargo: target dev-dependencies', files: { 'Cargo.toml': '[package]\nname = "a"\n\n[target.x86_64-pc-windows-gnu.dev-dependencies]\nwinapi = "0.3"\n' }, lists: true },
  { name: 'cargo: dependency as its own table', files: { 'Cargo.toml': '[package]\nname = "a"\n\n[dependencies.serde]\nversion = "1"\n' }, lists: true },
  { name: 'cargo: quoted package name', files: { 'Cargo.toml': '[package]\nname = "a"\n\n[dependencies]\n"serde" = "1"\n' }, lists: true },
  { name: 'cargo: inline dependencies table', files: { 'Cargo.toml': 'dependencies = { serde = "1" }\n\n[package]\nname = "a"\n' }, lists: true },
  { name: 'cargo: package metadata named dependencies is not a dependency table', files: { 'Cargo.toml': '[package]\nname = "a"\n\n[package.metadata.dependencies]\ndescription = "internal tooling"\n' }, lists: false },
  { name: 'cargo: table header with spaces', files: { 'Cargo.toml': '[package]\nname = "a"\n\n[ build-dependencies ]\ncc = "1"\n' }, lists: true },
  { name: 'cargo: an empty dependencies table', files: { 'Cargo.toml': '[package]\nname = "a"\n\n[dependencies]\n# none yet\n\n[features]\ndefault = []\n' }, lists: false },
  { name: 'cargo: a package key named like a dependency is not one', files: { 'Cargo.toml': '[package]\nname = "dependencies"\nversion = "0.1.0"\n' }, lists: false },
  { name: 'pyproject: tool settings only', files: { 'pyproject.toml': '[tool.black]\nline-length = 100\n\n[build-system]\nrequires = ["setuptools"]\n' }, lists: false },
  { name: 'pyproject: project dependencies', files: { 'pyproject.toml': '[project]\nname = "a"\ndependencies = ["flask>=2"]\n' }, lists: true },
  { name: 'pyproject: multi-line project dependencies', files: { 'pyproject.toml': '[project]\nname = "a"\ndependencies = [\n  "flask>=2",\n  "requests",\n]\n' }, lists: true },
  { name: 'pyproject: empty project dependencies', files: { 'pyproject.toml': '[project]\nname = "a"\ndependencies = []\n' }, lists: false },
  { name: 'pyproject: dynamic dependencies (fail closed)', files: { 'pyproject.toml': '[project]\nname = "a"\ndynamic = ["dependencies"]\n' }, lists: true },
  { name: 'pyproject: optional dependencies', files: { 'pyproject.toml': '[project]\nname = "a"\n\n[project.optional-dependencies]\ndev = ["pytest"]\n' }, lists: true },
  { name: 'pyproject: dependency groups', files: { 'pyproject.toml': '[dependency-groups]\ndev = ["pytest"]\n' }, lists: true },
  { name: 'pyproject: poetry with only python', files: { 'pyproject.toml': '[tool.poetry.dependencies]\npython = "^3.11"\n' }, lists: false },
  { name: 'pyproject: poetry with a package', files: { 'pyproject.toml': '[tool.poetry.dependencies]\npython = "^3.11"\nrequests = "^2"\n' }, lists: true },
  { name: 'pyproject: poetry group', files: { 'pyproject.toml': '[tool.poetry.group.dev.dependencies]\npytest = "^8"\n' }, lists: true },
  { name: 'setup.py without dependencies still counts, it is not read', files: { 'setup.py': 'from setuptools import setup\nsetup(name="a")\n' }, lists: true },
  { name: 'setup.py with install_requires', files: { 'setup.py': 'from setuptools import setup\nsetup(name="a", install_requires=["flask"])\n' }, lists: true },
  { name: 'setup.py with an empty install_requires still counts, it is not read', files: { 'setup.py': 'from setuptools import setup\nsetup(name="a", install_requires=[])\n' }, lists: true },
  { name: 'setup.py with install_requires read from a variable (fail closed)', files: { 'setup.py': 'from setuptools import setup\nsetup(name="a", install_requires=REQS)\n' }, lists: true },
  { name: 'Pipfile with packages', files: { Pipfile: '[packages]\nflask = "*"\n' }, lists: true },
  { name: 'Pipfile with no packages', files: { Pipfile: '[[source]]\nurl = "https://pypi.org/simple"\n\n[packages]\n\n[dev-packages]\n' }, lists: false },
];
for (const row of ROWS) {
  test(`manifest parsing table: ${row.name}`, { skip: win }, () => {
    assert.equal(found(row.files).length, row.lists ? 1 : 0);
  });
}

test('finding 7: npm-shrinkwrap.json alone is a recognised lockfile, so there is no finding and no note', { skip: win }, () => {
  const r = run({ 'package.json': '{"dependencies":{"a":"1"}}\n', 'npm-shrinkwrap.json': '{}\n' });
  assert.equal(r.scan.findings.filter((x: Raw) => x.check === 'config.no_lockfile').length, 0);
  assert.equal(r.scan.notRun.filter((n: Raw) => /there is no lockfile/.test(n.why)).length, 0);
});

// The remedy names the lockfile of the detected manager and never another manager's.
const REMEDY: { name: string; files: Record<string, string>; want: RegExp; not: RegExp }[] = [
  { name: 'npm by default', files: { 'package.json': '{"dependencies":{"a":"1"}}\n' }, want: /package-lock\.json/, not: /pnpm-lock|yarn\.lock|poetry\.lock/ },
  { name: 'pnpm by the packageManager field', files: { 'package.json': '{"packageManager":"pnpm@9.1.0","dependencies":{"a":"1"}}\n' }, want: /pnpm-lock\.yaml/, not: /package-lock\.json|yarn\.lock/ },
  { name: 'yarn by the packageManager field', files: { 'package.json': '{"packageManager":"yarn@4.0.0","dependencies":{"a":"1"}}\n' }, want: /yarn\.lock/, not: /package-lock\.json|pnpm-lock/ },
  { name: 'composer', files: { 'composer.json': '{"require":{"a/b":"1"}}\n' }, want: /composer\.lock/, not: /package-lock/ },
  { name: 'bundler', files: { Gemfile: "gem 'rails'\n" }, want: /Gemfile\.lock/, not: /package-lock/ },
  { name: 'cargo', files: { 'Cargo.toml': '[dependencies]\nserde = "1"\n' }, want: /Cargo\.lock/, not: /package-lock/ },
  { name: 'poetry', files: { 'pyproject.toml': '[tool.poetry.dependencies]\nrequests = "^2"\n' }, want: /poetry\.lock/, not: /uv\.lock|requirements\.txt/ },
  { name: 'uv', files: { 'pyproject.toml': '[project]\nname = "a"\ndependencies = ["flask"]\n\n[tool.uv]\nmanaged = true\n' }, want: /uv\.lock/, not: /poetry\.lock/ },
  { name: 'pdm', files: { 'pyproject.toml': '[project]\nname = "a"\ndependencies = ["flask"]\n\n[tool.pdm]\nversion = {source = "scm"}\n' }, want: /pdm\.lock/, not: /poetry\.lock/ },
  { name: 'setuptools with pip (finding 8)', files: { 'setup.py': 'from setuptools import setup\nsetup(name="a", install_requires=["flask"])\n' }, want: /requirements\.txt/, not: /poetry\.lock/ },
  { name: 'plain pyproject with pip', files: { 'pyproject.toml': '[project]\nname = "a"\ndependencies = ["flask"]\n' }, want: /requirements\.txt/, not: /poetry\.lock/ },
];
for (const row of REMEDY) {
  test(`remedy names the detected manager's lockfile: ${row.name}`, { skip: win }, () => {
    const g = found(row.files)[0];
    assert.ok(g, 'a finding exists');
    assert.match(g.fix, row.want);
    assert.doesNotMatch(g.fix, row.not);
  });
}
