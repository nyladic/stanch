import test from 'node:test';
import assert from 'node:assert/strict';
import { declaresDependencies } from '../src/checks/manifests.js';

// Round 2, findings 3, 4 and 6: one case table for the question "does this manifest declare dependencies" in every manifest kind.
// Each row is a manifest text and the literal answer from that ecosystem's own rules. Row groups: accepted, empty, dotted, nested, metadata, odd quoting.
type Row = [kind: string, group: string, name: string, file: string, text: string, want: boolean];
const ROWS: Row[] = [
  // npm
  ['npm', 'accepted', 'dependencies', 'package.json', '{"dependencies":{"a":"1"}}', true],
  ['npm', 'accepted', 'devDependencies only', 'package.json', '{"devDependencies":{"a":"1"}}', true],
  ['npm', 'accepted', 'peerDependencies only', 'package.json', '{"peerDependencies":{"a":"1"}}', true],
  ['npm', 'empty', 'empty sections', 'package.json', '{"dependencies":{},"devDependencies":{}}', false],
  ['npm', 'empty', 'no sections', 'package.json', '{"name":"a"}', false],
  ['npm', 'nested', 'dependencies inside another key is not a section', 'package.json', '{"x":{"dependencies":{"a":"1"}}}', false],
  ['npm', 'metadata', 'a config block named like a section', 'package.json', '{"config":{"devDependencies":{"a":"1"}}}', false],
  ['npm', 'odd quoting', 'unparsable text fails closed', 'package.json', '{"dependencies":{"a":"1"', true],
  ['npm', 'odd quoting', 'a list at the root fails closed', 'package.json', '[]', true],
  // Composer
  ['composer', 'accepted', 'a real package', 'composer.json', '{"require":{"a/b":"1"}}', true],
  ['composer', 'accepted', 'require-dev package', 'composer.json', '{"require-dev":{"a/b":"1"}}', true],
  ['composer', 'empty', 'platform packages only', 'composer.json', '{"require":{"php":"^8.2","ext-json":"*"}}', false],
  ['composer', 'empty', 'an empty list', 'composer.json', '{"require":[]}', false],
  ['composer', 'nested', 'require inside extra is not a section', 'composer.json', '{"extra":{"require":{"a/b":"1"}}}', false],
  ['composer', 'metadata', 'suggest and provide are not installed', 'composer.json', '{"suggest":{"a/b":"why"},"provide":{"c/d":"1"}}', false],
  ['composer', 'odd quoting', 'unparsable text fails closed', 'composer.json', '{', true],
  // Gemfile
  ['gemfile', 'accepted', 'gem with double quotes', 'Gemfile', 'gem "rake"\n', true],
  ['gemfile', 'accepted', 'gem with parentheses', 'Gemfile', "gem('rake')\n", true],
  ['gemfile', 'accepted', 'gemspec directive', 'Gemfile', 'gemspec\n', true],
  ['gemfile', 'empty', 'source only', 'Gemfile', 'source "https://rubygems.org"\n', false],
  ['gemfile', 'empty', 'a commented gem', 'Gemfile', "# gem 'rails'\n", false],
  ['gemfile', 'nested', 'a gem inside a group block', 'Gemfile', "group :test do\n  gem 'rspec'\nend\n", true],
  ['gemfile', 'metadata', 'a helper whose name starts with gem', 'Gemfile', "gem_helper 'x'\n", false],
  ['gemfile', 'odd quoting', 'a tab after gem', 'Gemfile', "gem\t'rake'\n", true],
  // Cargo
  ['cargo', 'accepted', 'dependencies table', 'Cargo.toml', '[dependencies]\nserde = "1"\n', true],
  ['cargo', 'accepted', 'dev-dependencies table', 'Cargo.toml', '[dev-dependencies]\ntempfile = "3"\n', true],
  ['cargo', 'accepted', 'workspace dependencies', 'Cargo.toml', '[workspace.dependencies]\nserde = "1"\n', true],
  ['cargo', 'accepted', 'target table', 'Cargo.toml', "[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n", true],
  ['cargo', 'accepted', 'a dependency as its own table', 'Cargo.toml', '[dependencies.serde]\nversion = "1"\n', true],
  ['cargo', 'accepted', 'a target dependency as its own table', 'Cargo.toml', "[target.'cfg(unix)'.dependencies.libc]\nversion = \"0.2\"\n", true],
  ['cargo', 'accepted', 'inline table before any header', 'Cargo.toml', 'dependencies = { serde = "1" }\n\n[package]\nname = "a"\n', true],
  ['cargo', 'empty', 'an empty table', 'Cargo.toml', '[dependencies]\n# none yet\n', false],
  ['cargo', 'empty', 'an empty inline table', 'Cargo.toml', 'dependencies = {}\n', false],
  ['cargo', 'dotted', 'dotted key in a table', 'Cargo.toml', '[dependencies]\nserde.version = "1"\n', true],
  ['cargo', 'dotted', 'dotted key from the root', 'Cargo.toml', 'dependencies.serde = "1"\n', true],
  ['cargo', 'dotted', 'dotted metadata key from the root is not a dependency', 'Cargo.toml', 'package.metadata.dependencies.x = "1"\n', false],
  ['cargo', 'nested', 'dependencies inside the package table', 'Cargo.toml', '[package]\nname = "a"\ndependencies = { serde = "1" }\n', false],
  ['cargo', 'metadata', 'package metadata named dependencies', 'Cargo.toml', '[package.metadata.dependencies]\ndescription = "internal tooling"\n', false],
  ['cargo', 'metadata', 'package metadata with a table below it', 'Cargo.toml', '[package.metadata.dependencies.foo]\nbar = "1"\n', false],
  ['cargo', 'metadata', 'workspace metadata named dependencies', 'Cargo.toml', '[workspace.metadata.dependencies]\nx = "1"\n', false],
  ['cargo', 'metadata', 'target metadata named dependencies', 'Cargo.toml', "[target.'cfg(unix)'.metadata.dependencies]\nx = \"1\"\n", false],
  ['cargo', 'metadata', 'a library named dependencies', 'Cargo.toml', '[lib]\nname = "dependencies"\n', false],
  ['cargo', 'metadata', 'a patch table is not a dependency list', 'Cargo.toml', '[patch.crates-io]\nserde = { git = "https://example.com/serde" }\n', false],
  ['cargo', 'odd quoting', 'quoted header', 'Cargo.toml', '["dependencies"]\n"serde" = "1"\n', true],
  ['cargo', 'odd quoting', 'spaces in the header', 'Cargo.toml', '[ build-dependencies ]\ncc = "1"\n', true],
  ['cargo', 'odd quoting', 'single-quoted key', 'Cargo.toml', "[dependencies]\n'serde' = \"1\"\n", true],
  // pyproject.toml
  ['pyproject', 'accepted', 'project dependencies', 'pyproject.toml', '[project]\ndependencies = ["flask"]\n', true],
  ['pyproject', 'accepted', 'optional dependencies table', 'pyproject.toml', '[project.optional-dependencies]\ndev = ["pytest"]\n', true],
  ['pyproject', 'accepted', 'dependency groups', 'pyproject.toml', '[dependency-groups]\ndev = ["pytest"]\n', true],
  ['pyproject', 'accepted', 'poetry group', 'pyproject.toml', '[tool.poetry.group.dev.dependencies]\npytest = "^8"\n', true],
  ['pyproject', 'accepted', 'uv dev dependencies', 'pyproject.toml', '[tool.uv]\ndev-dependencies = ["pytest"]\n', true],
  ['pyproject', 'accepted', 'pdm dev dependencies table', 'pyproject.toml', '[tool.pdm.dev-dependencies]\ntest = ["pytest"]\n', true],
  ['pyproject', 'accepted', 'dynamic dependencies fail closed', 'pyproject.toml', '[project]\ndynamic = ["dependencies"]\n', true],
  ['pyproject', 'empty', 'empty project dependencies', 'pyproject.toml', '[project]\ndependencies = []\n', false],
  ['pyproject', 'empty', 'a multi-line list with only a comment', 'pyproject.toml', '[project]\ndependencies = [\n  # none\n]\n', false],
  ['pyproject', 'empty', 'empty optional dependencies group', 'pyproject.toml', '[project.optional-dependencies]\ndev = []\n', false],
  ['pyproject', 'empty', 'poetry with only python', 'pyproject.toml', '[tool.poetry.dependencies]\npython = "^3.11"\n', false],
  ['pyproject', 'empty', 'uv dev dependencies empty', 'pyproject.toml', '[tool.uv]\ndev-dependencies = []\n', false],
  ['pyproject', 'empty', 'dynamic version only', 'pyproject.toml', '[project]\ndynamic = ["version"]\n', false],
  ['pyproject', 'dotted', 'optional-dependencies dotted key in [project]', 'pyproject.toml', '[project]\noptional-dependencies.dev = ["pytest"]\n', true],
  ['pyproject', 'dotted', 'empty dotted optional group', 'pyproject.toml', '[project]\noptional-dependencies.dev = []\n', false],
  ['pyproject', 'dotted', 'project.optional-dependencies from the root', 'pyproject.toml', 'project.optional-dependencies.dev = ["pytest"]\n', true],
  ['pyproject', 'dotted', 'project.dependencies from the root', 'pyproject.toml', 'project.dependencies = ["flask"]\n', true],
  ['pyproject', 'dotted', 'dependency-groups from the root', 'pyproject.toml', 'dependency-groups.dev = ["pytest"]\n', true],
  ['pyproject', 'dotted', 'poetry dependencies as dotted key', 'pyproject.toml', '[tool.poetry]\ndependencies.requests = "^2"\n', true],
  ['pyproject', 'nested', 'a poetry dependency written as its own table', 'pyproject.toml', '[tool.poetry.dependencies.requests]\nversion = "^2"\n', true],
  ['pyproject', 'nested', 'poetry inline dependencies with a package', 'pyproject.toml', '[tool.poetry]\ndependencies = { python = "^3.11", requests = "^2" }\n', true],
  ['pyproject', 'nested', 'poetry inline dependencies with only python', 'pyproject.toml', '[tool.poetry]\ndependencies = { python = "^3.11" }\n', false],
  ['pyproject', 'metadata', 'another tool with a dependencies key', 'pyproject.toml', '[tool.mytool]\ndependencies = ["a"]\n', false],
  ['pyproject', 'metadata', 'another tool with a dependencies table', 'pyproject.toml', '[tool.black.dependencies]\nx = 1\n', false],
  ['pyproject', 'metadata', 'build requirements are not project dependencies', 'pyproject.toml', '[build-system]\nrequires = ["setuptools"]\n', false],
  ['pyproject', 'odd quoting', 'quoted key', 'pyproject.toml', '[project]\n"dependencies" = ["flask"]\n', true],
  ['pyproject', 'odd quoting', 'quoted dotted parts', 'pyproject.toml', "[project]\n'optional-dependencies'.'dev' = [\"pytest\"]\n", true],
  ['pyproject', 'odd quoting', 'quoted header', 'pyproject.toml', '["project"]\n"dependencies" = ["flask"]\n', true],
  // packet 3, findings 2 and 3: quoted keys read like bare keys, and a comment is never code
  ['pyproject', 'odd quoting', 'poetry inline table with a quoted python key', 'pyproject.toml', '[tool.poetry]\ndependencies = { "python" = "^3.12" }\n', false],
  ['pyproject', 'odd quoting', 'poetry dotted key with a quoted python key', 'pyproject.toml', 'tool.poetry.dependencies = { "python" = "^3.12" }\n', false],
  ['pyproject', 'odd quoting', 'poetry inline table with a single-quoted python key', 'pyproject.toml', "tool.poetry.dependencies = { 'python' = \"^3.12\" }\n", false],
  ['pyproject', 'odd quoting', 'poetry table with a quoted python key', 'pyproject.toml', '[tool.poetry.dependencies]\n"python" = "^3.12"\n', false],
  ['pyproject', 'odd quoting', 'poetry inline table, quoted python and a quoted package', 'pyproject.toml', 'tool.poetry.dependencies = { "python" = "^3.12", "requests" = "^2" }\n', true],
  ['pyproject', 'odd quoting', 'quoted project dependencies key', 'pyproject.toml', '[project]\n"dependencies" = ["flask"]\n', true],
  ['pyproject', 'commented', 'a commented dependency list', 'pyproject.toml', '[project]\n# dependencies = ["flask"]\n', false],
  ['pyproject', 'commented', 'an empty list with a comment holding a package', 'pyproject.toml', '[project]\ndependencies = [] # ["flask"]\n', false],
  ['pyproject', 'commented', 'a list opened with a comment after the bracket', 'pyproject.toml', '[project]\ndependencies = [ # runtime\n  "flask",\n]\n', true],
  ['pyproject', 'commented', 'poetry python only with a comment holding a package', 'pyproject.toml', 'tool.poetry.dependencies = { python = "^3.12" } # { requests = "^2" }\n', false],
  ['cargo', 'odd quoting', 'quoted inline dependencies key', 'Cargo.toml', '"dependencies" = { serde = "1" }\n', true],
  ['cargo', 'commented', 'a commented dependency', 'Cargo.toml', '[dependencies]\n# serde = "1"\n', false],
  ['cargo', 'commented', 'a dependency with a trailing comment', 'Cargo.toml', '[dependencies]\nserde = "1" # pinned\n', true],
  ['cargo', 'commented', 'an empty table with a comment holding a package', 'Cargo.toml', 'dependencies = {} # { serde = "1" }\n', false],
  ['cargo', 'commented', 'a header with a trailing comment', 'Cargo.toml', '[dependencies] # none yet\n', false],
  ['pipfile', 'odd quoting', 'quoted package key', 'Pipfile', '[packages]\n"flask" = "*"\n', true],
  ['pipfile', 'commented', 'a commented package', 'Pipfile', '[packages]\n# flask = "*"\n', false],
  ['pipfile', 'commented', 'a header with a trailing comment', 'Pipfile', '[packages] # none yet\n', false],
  ['gemfile', 'commented', 'a gem with a trailing comment', 'Gemfile', "gem 'rake' # build\n", true],
  ['gemfile', 'commented', 'a commented gemspec', 'Gemfile', '# gemspec\n', false],
  // setup.py is a program, not data, and no pattern reads it safely (packet 4). It is not read, so it always counts as listing packages, like setup.cfg.
  ['setup.py', 'accepted', 'install_requires, not parsed', 'setup.py', 'setup(name="a", install_requires=["flask"])\n', true],
  ['setup.py', 'empty', 'no dependency keyword still counts', 'setup.py', 'setup(name="a")\n', true],
  ['setup.py', 'empty', 'an empty list still counts', 'setup.py', 'setup(install_requires=[])\n', true],
  ['setup.py', 'commented', 'a commented keyword still counts', 'setup.py', '# install_requires=["x"]\nsetup(name="a")\n', true],
  ['setup.py', 'commented', 'a hash inside a multiline string before a real keyword', 'setup.py', 'setup(description="""a\n# b""", install_requires=["requests"])\n', true],
  ['setup.py', 'odd quoting', 'a type hint named like a keyword still counts', 'setup.py', 'install_requires: list[str] = []\nsetup()\n', true],
  // setup.cfg and requirements.txt are not read, so they always count as listing packages
  ['setup.cfg', 'accepted', 'not parsed, fails closed', 'setup.cfg', '[options]\ninstall_requires =\n    flask\n', true],
  ['setup.cfg', 'empty', 'not parsed, fails closed even when empty', 'setup.cfg', '[metadata]\nname = a\n', true],
  ['requirements', 'accepted', 'a pinned package', 'requirements.txt', 'flask==3.0.0\n', true],
  ['requirements', 'empty', 'not parsed, fails closed even when empty', 'requirements.txt', '# nothing\n', true],
  ['requirements', 'odd quoting', 'unreadable file', 'requirements.txt', '\u0000', true],
  // Pipfile
  ['pipfile', 'accepted', 'packages', 'Pipfile', '[packages]\nflask = "*"\n', true],
  ['pipfile', 'accepted', 'dev-packages', 'Pipfile', '[dev-packages]\npytest = "*"\n', true],
  ['pipfile', 'empty', 'empty tables', 'Pipfile', '[packages]\n\n[dev-packages]\n', false],
  ['pipfile', 'dotted', 'dotted key from the root', 'Pipfile', 'packages.flask = "*"\n', true],
  ['pipfile', 'nested', 'a package as its own table', 'Pipfile', '[packages.flask]\nversion = "*"\n', true],
  ['pipfile', 'metadata', 'source table with a key named packages', 'Pipfile', '[[source]]\nname = "packages"\nurl = "https://pypi.org/simple"\n', false],
];
for (const [kind, group, name, file, text, want] of ROWS) {
  test(`manifest kinds table: ${kind} / ${group}: ${name}`, () => { assert.equal(declaresDependencies(text, file), want); });
}
test('manifest kinds table: every manifest kind and every row group is present', () => {
  assert.deepEqual([...new Set(ROWS.map((r) => r[0]))].sort(), ['cargo', 'composer', 'gemfile', 'npm', 'pipfile', 'pyproject', 'requirements', 'setup.cfg', 'setup.py']);
  for (const kind of ['npm', 'composer', 'gemfile', 'cargo', 'pyproject', 'setup.py', 'pipfile']) {
    for (const group of ['accepted', 'empty']) assert.ok(ROWS.some((r) => r[0] === kind && r[1] === group), `${kind} ${group}`);
  }
  for (const group of ['dotted', 'nested', 'metadata', 'odd quoting', 'commented']) assert.ok(ROWS.some((r) => r[1] === group), group);
});
