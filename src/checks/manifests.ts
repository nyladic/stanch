// What each dependency manifest declares, and which lockfile its package manager writes, by that ecosystem's own rules.
// One function per manager; the shared TOML reader only splits tables and keys, it never guesses what a value means.
// Docs, per manager:
//   npm     package.json dependency sections and the packageManager field: https://docs.npmjs.com/cli/v10/configuring-npm/package-json and https://nodejs.org/api/corepack.html
//   Composer require and require-dev, and platform packages (php, hhvm, ext-*, lib-*, composer-*-api, which Composer never installs):
//           https://getcomposer.org/doc/01-basic-usage.md#platform-packages and https://getcomposer.org/doc/04-schema.md#require
//   Bundler gem declarations (gem "x" with or without parentheses) and the gemspec directive: https://bundler.io/man/gemfile.5.html
//   Cargo   [dependencies], [dev-dependencies], [build-dependencies], [workspace.dependencies], [target.<cfg>.dependencies], [dependencies.<name>] and inline tables:
//           https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html
//   Python  PEP 621 [project] dependencies and optional-dependencies (https://packaging.python.org/en/latest/specifications/pyproject-toml/), PEP 735 [dependency-groups],
//           Poetry [tool.poetry.dependencies] (https://python-poetry.org/docs/pyproject/), setuptools install_requires (https://setuptools.pypa.io/en/latest/userguide/dependency_management.html),
//           Pipenv [packages] (https://pipenv.pypa.io/en/latest/pipfile.html)
// A manifest that cannot be read or parsed, or that builds its list at run time, counts as declaring dependencies: the answer fails closed.

import { isRecord, parseJson } from '../parse.js';

// ---- a small TOML reader: tables and their keys, nothing more

/** A key and its value. The table's path is not copied here; it stays in the table, and `key` holds only this key's own parts (`a.b = 1` under [t] has key a, b). */
interface TomlEntry { key: string[]; value: string }
interface TomlTable { path: string[]; keys: Map<string, string>; entries: TomlEntry[] }
/** A table path and a key's parts read as one path without building it, like a parser that holds its current table and the key parts apart (https://github.com/iarna/iarna-toml/blob/latest/lib/toml-parser.js). */
export interface TomlPath { length: number; at(index: number): string }
const pathOf = (table: readonly string[], key: readonly string[]): TomlPath => ({
  length: table.length + key.length,
  at: (index) => (index < table.length ? table[index] : key[index - table.length]) ?? '',
});
/** Optional counter of the characters the nesting scan looked at, so a test can check the work is linear without a clock. */
export interface TomlStats { chars: number }

/** Split a dotted TOML key at the dots that are outside quotes, and unquote each part. */
function splitKey(raw: string): string[] {
  const parts: string[] = [];
  let cur = '';
  let quote = '';
  for (const ch of raw.trim()) {
    if (quote) { if (ch === quote) quote = ''; else cur += ch; continue; }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === '.') { parts.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  parts.push(cur.trim());
  return parts;
}

/** Bracket depth and open quote of a value, carried from line to line so each character is looked at once. */
interface Nest { depth: number; quote: string }
function advance(nest: Nest, text: string, stats?: TomlStats): void {
  for (const ch of text) {
    if (nest.quote) { if (ch === nest.quote) nest.quote = ''; continue; }
    if (ch === '"' || ch === "'") nest.quote = ch;
    else if (ch === '[' || ch === '{') nest.depth++;
    else if (ch === ']' || ch === '}') nest.depth--;
  }
  if (stats) stats.chars += text.length;
}

const stripComment = (line: string): string => {
  let quote = '';
  for (let i = 0; i < line.length; i++) {
    const ch = line.charAt(i);
    if (quote) { if (ch === quote) quote = ''; continue; }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === '#') return line.slice(0, i);
  }
  return line;
};

/** The tables of a TOML text. A key's value is kept as text; a multi-line array is joined, reading each line once. Keys before any header belong to the root table (path []). */
export function tomlTables(text: string, stats?: TomlStats): TomlTable[] {
  const tables: TomlTable[] = [{ path: [], keys: new Map(), entries: [] }];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = stripComment(lines[i] ?? '').trim();
    if (line === '') continue;
    const header = /^\[\[?(.*?)\]\]?$/.exec(line);
    if (header && line.startsWith('[')) { tables.push({ path: splitKey(header[1] ?? ''), keys: new Map(), entries: [] }); continue; }
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    let value = line.slice(eq + 1).trim();
    const nest: Nest = { depth: 0, quote: '' };
    advance(nest, value, stats);
    while (nest.depth > 0 && i + 1 < lines.length) {
      i++;
      const more = stripComment(lines[i] ?? '').trim();
      advance(nest, more, stats);
      value += ` ${more}`;
    }
    const table = tables.at(-1);
    const parts = splitKey(line.slice(0, eq));
    table?.keys.set(parts.join('.'), value);
    table?.entries.push({ key: parts, value });
  }
  return tables;
}

/** Every dotted path a text assigns or declares: the full path and its value (null for a table header with nothing under it). Decisions are made on these, so `[a] b.c = 1` and `[a.b] c = 1` read the same. */
function paths(text: string): { path: TomlPath; value: string | null }[] {
  const out: { path: TomlPath; value: string | null }[] = [];
  for (const table of tomlTables(text)) {
    out.push({ path: pathOf(table.path, []), value: null });
    for (const entry of table.entries) out.push({ path: pathOf(table.path, entry.key), value: entry.value });
  }
  return out;
}

const DEP_TABLES: ReadonlySet<string> = new Set(['dependencies', 'dev-dependencies', 'build-dependencies']);
const emptyValue = (value: string): boolean => /^(?:\[\s*\]|\{\s*\}|""|'')$/.test(value.trim());
const nonEmpty = (value: string | null): boolean => value !== null && !emptyValue(value);

/**
 * Cargo: the recognised dependency table paths are [dependencies], [dev-dependencies], [build-dependencies], [workspace.dependencies] and
 * [target.<cfg>.dependencies] (or dev-, build-). A key below one of them, or a dotted or inline form of the same path, is a dependency.
 * [package.metadata.dependencies] and any other table that merely contains the word are not.
 */
function cargoDeclares(text: string): boolean {
  return paths(text).some(({ path, value }) => {
    const at = DEP_TABLES.has(path.at(0)) ? 0 : path.at(0) === 'workspace' && path.at(1) === 'dependencies' ? 1 : path.at(0) === 'target' && DEP_TABLES.has(path.at(2)) ? 2 : -1;
    if (at < 0) return false;
    return path.length > at + 1 || nonEmpty(value); // a named dependency, or an inline table of them
  });
}

/** A Poetry inline table naming only the interpreter; the key may be bare or quoted, as TOML reads both the same. */
const POETRY_PYTHON_ONLY = /^\{\s*(?:python|"python"|'python')\s*=\s*(?:"[^"]*"|'[^']*')\s*\}$/;

/** One path of pyproject.toml: PEP 621 dependencies and optional-dependencies, PEP 735 groups, Poetry (also groups), PDM and uv dev dependencies. Anything built at run time (dynamic) counts. */
function pyprojectPath(path: TomlPath, value: string | null): boolean {
  const root = path.at(0);
  const second = path.at(1);
  if (root === 'project') {
    if (second === 'dynamic') return /["']dependencies["']|["']optional-dependencies["']/.test(value ?? '');
    return (second === 'dependencies' || second === 'optional-dependencies') && nonEmpty(value);
  }
  if (root === 'dependency-groups') return nonEmpty(value);
  if (root !== 'tool') return false;
  if (second === 'poetry') {
    const from = path.at(2) === 'group' ? 4 : 2; // where the dependencies table name sits, after an optional group.<name>
    if (path.at(from) !== 'dependencies' && path.at(from) !== 'dev-dependencies') return false;
    if (path.length > from + 1) return path.at(from + 1) !== 'python';
    return nonEmpty(value) && !POETRY_PYTHON_ONLY.test((value ?? '').trim());
  }
  if (second === 'pdm' || second === 'uv') return path.at(2) === 'dev-dependencies' && nonEmpty(value);
  return false;
}
const pyprojectDeclares = (text: string): boolean => paths(text).some(({ path, value }) => pyprojectPath(path, value));

/** Pipfile: a package under [packages] or [dev-packages], as a key, a dotted key or a table of its own. */
function pipfileDeclares(text: string): boolean {
  return paths(text).some(({ path, value }) => (path.at(0) === 'packages' || path.at(0) === 'dev-packages') && (path.length > 1 || nonEmpty(value)));
}

/** setuptools: install_requires, extras_require, setup_requires or tests_require with anything but an empty list, tuple or dict. A name or call as the value is built at run time, so it counts. Each keyword is tested on its own, so an empty one never hides a later one. */
function setupPyDeclares(text: string): boolean {
  const body = text.split(/\r?\n/).map(stripPyComment).join('\n');
  return /\b(?:install_requires|extras_require|setup_requires|tests_require)["']?\s*[=:]\s*(?![[({]\s*[\])}])\S/.test(body);
}

/** A Python line without its trailing comment: a hash inside a string is text, and an unclosed string keeps the rest of the line (so the answer fails closed). */
function stripPyComment(line: string): string {
  let quote = '';
  for (let i = 0; i < line.length; i++) {
    const ch = line.charAt(i);
    if (quote) { if (ch === '\\') i++; else if (ch === quote) quote = ''; continue; }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === '#') return line.slice(0, i);
  }
  return line;
}

/** Bundler: gem "x" or gem("x") at the start of a line (not a comment), or the gemspec directive, which reads the dependencies from the gemspec. */
function gemfileDeclares(text: string): boolean {
  return /^[ \t]*gem(?:[ \t]+|[ \t]*\([ \t]*)['"]/m.test(text) || /^[ \t]*gemspec\b/m.test(text);
}

const COMPOSER_PLATFORM = /^(?:php(?:-64bit|-ipv6|-zts|-debug)?|hhvm|(?:ext|lib)-[a-z0-9](?:[_.-]?[a-z0-9]+)*|composer(?:-(?:plugin|runtime))?-api)$/i;
const NPM_SECTIONS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
const COMPOSER_SECTIONS = ['require', 'require-dev'];

function jsonDeclares(text: string, sections: readonly string[], isPackage: (name: string) => boolean): boolean {
  let doc: unknown;
  try { doc = parseJson(text); } catch { return true; }
  if (!isRecord(doc)) return true;
  return sections.some((key) => { const section = doc[key]; return isRecord(section) && Object.keys(section).some(isPackage); });
}

/** Whether a manifest lists packages, so a missing lockfile leaves real versions unpinned. Unreadable text (undefined) and unparsed manifest kinds count as listing some. */
export function declaresDependencies(text: string | undefined, name: string): boolean {
  if (text === undefined) return true;
  switch (name) {
    case 'package.json': return jsonDeclares(text, NPM_SECTIONS, () => true);
    case 'composer.json': return jsonDeclares(text, COMPOSER_SECTIONS, (pkg) => !COMPOSER_PLATFORM.test(pkg));
    case 'Gemfile': return gemfileDeclares(text);
    case 'Cargo.toml': return cargoDeclares(text);
    case 'pyproject.toml': return pyprojectDeclares(text);
    case 'setup.py': return setupPyDeclares(text);
    case 'Pipfile': return pipfileDeclares(text);
    default: return true;
  }
}

// ---- the package manager and the lockfile it writes

export interface Remedy { lockfile: string; command: string }

const NPM_MANAGERS: Readonly<Record<string, Remedy>> = {
  npm: { lockfile: 'package-lock.json', command: 'npm install' },
  pnpm: { lockfile: 'pnpm-lock.yaml', command: 'pnpm install' },
  yarn: { lockfile: 'yarn.lock', command: 'yarn install' },
  bun: { lockfile: 'bun.lock', command: 'bun install' },
};

/** The lockfile and command of the manager a manifest belongs to. For package.json the packageManager field decides (corepack); for pyproject.toml the tool table decides (poetry, pdm, uv), else pip. */
export function remedyFor(name: string, text: string | undefined): Remedy | null {
  switch (name) {
    case 'package.json': {
      let manager = 'npm';
      try { const doc = text === undefined ? null : parseJson(text); const field = isRecord(doc) ? doc['packageManager'] : undefined; if (typeof field === 'string') manager = field.split('@')[0] ?? 'npm'; } catch { /* default */ }
      return (Object.hasOwn(NPM_MANAGERS, manager) ? NPM_MANAGERS[manager] : undefined) ?? NPM_MANAGERS['npm'] ?? null;
    }
    case 'composer.json': return { lockfile: 'composer.lock', command: 'composer install' };
    case 'Gemfile': return { lockfile: 'Gemfile.lock', command: 'bundle install' };
    case 'Cargo.toml': return { lockfile: 'Cargo.lock', command: 'cargo generate-lockfile' };
    case 'pubspec.yaml': return { lockfile: 'pubspec.lock', command: 'dart pub get (or flutter pub get)' };
    case 'Pipfile': return { lockfile: 'Pipfile.lock', command: 'pipenv lock' };
    case 'mix.exs': return { lockfile: 'mix.lock', command: 'mix deps.get' };
    case 'build.gradle': case 'build.gradle.kts': return { lockfile: 'gradle.lockfile', command: './gradlew dependencies --write-locks' };
    case 'pyproject.toml': {
      const tools = new Set(paths(text ?? '').flatMap(({ path }) => (path.at(0) === 'tool' ? [path.at(1)] : [])));
      if (tools.has('poetry')) return { lockfile: 'poetry.lock', command: 'poetry lock' };
      if (tools.has('pdm')) return { lockfile: 'pdm.lock', command: 'pdm lock' };
      if (tools.has('uv')) return { lockfile: 'uv.lock', command: 'uv lock' };
      return { lockfile: 'requirements.txt', command: 'pip freeze > requirements.txt (or pip lock, which writes pylock.toml)' };
    }
    case 'setup.py': return { lockfile: 'requirements.txt', command: 'pip freeze > requirements.txt (setuptools has no lockfile of its own)' };
    default: return null;
  }
}
