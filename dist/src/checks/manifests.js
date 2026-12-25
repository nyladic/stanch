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
/** Split a dotted TOML key at the dots that are outside quotes, and unquote each part. */
function splitKey(raw) {
    const parts = [];
    let cur = '';
    let quote = '';
    for (const ch of raw.trim()) {
        if (quote) {
            if (ch === quote)
                quote = '';
            else
                cur += ch;
            continue;
        }
        if (ch === '"' || ch === "'") {
            quote = ch;
            continue;
        }
        if (ch === '.') {
            parts.push(cur.trim());
            cur = '';
            continue;
        }
        cur += ch;
    }
    parts.push(cur.trim());
    return parts;
}
const depth = (text) => {
    let d = 0;
    let quote = '';
    for (const ch of text) {
        if (quote) {
            if (ch === quote)
                quote = '';
            continue;
        }
        if (ch === '"' || ch === "'")
            quote = ch;
        else if (ch === '[' || ch === '{')
            d++;
        else if (ch === ']' || ch === '}')
            d--;
    }
    return d;
};
const stripComment = (line) => {
    let quote = '';
    for (let i = 0; i < line.length; i++) {
        const ch = line.charAt(i);
        if (quote) {
            if (ch === quote)
                quote = '';
            continue;
        }
        if (ch === '"' || ch === "'")
            quote = ch;
        else if (ch === '#')
            return line.slice(0, i);
    }
    return line;
};
/** The tables of a TOML text. A key's value is kept as text; a multi-line array is joined. Keys before any header belong to the root table (path []). */
export function tomlTables(text) {
    const tables = [{ path: [], keys: new Map() }];
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
        const line = stripComment(lines[i] ?? '').trim();
        if (line === '')
            continue;
        const header = /^\[\[?(.*?)\]\]?$/.exec(line);
        if (header && line.startsWith('[')) {
            tables.push({ path: splitKey(header[1] ?? ''), keys: new Map() });
            continue;
        }
        const eq = line.indexOf('=');
        if (eq <= 0)
            continue;
        let value = line.slice(eq + 1).trim();
        while (depth(value) > 0 && i + 1 < lines.length) {
            i++;
            value += ` ${stripComment(lines[i] ?? '').trim()}`;
        }
        const key = splitKey(line.slice(0, eq)).join('.');
        tables.at(-1)?.keys.set(key, value);
    }
    return tables;
}
const DEP_TABLES = new Set(['dependencies', 'dev-dependencies', 'build-dependencies']);
const emptyValue = (value) => /^(?:\[\s*\]|\{\s*\}|"")$/.test(value.trim());
/** Cargo: a dependency table with a key, a dependency written as its own table ([dependencies.serde]), or an inline `dependencies = { ... }`. */
function cargoDeclares(text) {
    return tomlTables(text).some(({ path, keys }) => {
        const last = path.at(-1) ?? '';
        const beforeLast = path.at(-2) ?? '';
        if (DEP_TABLES.has(last))
            return keys.size > 0;
        if (DEP_TABLES.has(beforeLast))
            return true; // [dependencies.serde], [target.'cfg(unix)'.dependencies.libc]
        return [...keys].some(([key, value]) => DEP_TABLES.has(key.split('.')[0] ?? '') && (key.includes('.') || !emptyValue(value)));
    });
}
/** Python in pyproject.toml: PEP 621 dependencies and optional-dependencies, PEP 735 groups, Poetry, PDM and uv dev dependencies. Anything built at run time (dynamic) counts. */
function pyprojectDeclares(text) {
    return tomlTables(text).some(({ path, keys }) => {
        const [root = '', second = ''] = path;
        const last = path.at(-1) ?? '';
        if (root === 'project' && path.length === 1)
            return [...keys].some(([key, value]) => (key === 'dependencies' && !emptyValue(value)) || (key === 'dynamic' && /["']dependencies["']|["']optional-dependencies["']/.test(value)) || (key === 'optional-dependencies' && !emptyValue(value)));
        if (root === 'project' && second === 'optional-dependencies')
            return [...keys.values()].some((value) => !emptyValue(value));
        if (root === 'dependency-groups')
            return [...keys.values()].some((value) => !emptyValue(value));
        if (root === 'tool' && second === 'poetry' && (last === 'dependencies' || last === 'dev-dependencies'))
            return [...keys.keys()].some((key) => key !== 'python');
        if (root === 'tool' && second === 'poetry' && path.at(-2) === 'group')
            return false; // the group table itself holds [..group.x.dependencies]
        if (root === 'tool' && (second === 'pdm' || second === 'uv') && (last === 'dev-dependencies' || keys.has('dev-dependencies')))
            return last === 'dev-dependencies' ? keys.size > 0 : !emptyValue(keys.get('dev-dependencies') ?? '');
        return false;
    });
}
function pipfileDeclares(text) {
    return tomlTables(text).some(({ path, keys }) => path.length === 1 && (path[0] === 'packages' || path[0] === 'dev-packages') && keys.size > 0);
}
/** setuptools: install_requires, extras_require, setup_requires or tests_require with anything but an empty list, tuple or dict. A name or call as the value is built at run time, so it counts. */
function setupPyDeclares(text) {
    const body = text.split(/\r?\n/).filter((line) => !/^\s*#/.test(line)).join('\n');
    return [...body.matchAll(/\b(?:install_requires|extras_require|setup_requires|tests_require)\s*=\s*([^\n]*)/g)].some((match) => !/^[[({]\s*[\])}]/.test((match[1] ?? '').trim()));
}
/** Bundler: gem "x" or gem("x") at the start of a line (not a comment), or the gemspec directive, which reads the dependencies from the gemspec. */
function gemfileDeclares(text) {
    return /^[ \t]*gem(?:[ \t]+|[ \t]*\([ \t]*)['"]/m.test(text) || /^[ \t]*gemspec\b/m.test(text);
}
const COMPOSER_PLATFORM = /^(?:php(?:-64bit|-ipv6|-zts|-debug)?|hhvm|(?:ext|lib)-[a-z0-9](?:[_.-]?[a-z0-9]+)*|composer(?:-(?:plugin|runtime))?-api)$/i;
const NPM_SECTIONS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
const COMPOSER_SECTIONS = ['require', 'require-dev'];
function jsonDeclares(text, sections, isPackage) {
    let doc;
    try {
        doc = parseJson(text);
    }
    catch {
        return true;
    }
    if (!isRecord(doc))
        return true;
    return sections.some((key) => { const section = doc[key]; return isRecord(section) && Object.keys(section).some(isPackage); });
}
/** Whether a manifest lists packages, so a missing lockfile leaves real versions unpinned. Unreadable text (undefined) and unparsed manifest kinds count as listing some. */
export function declaresDependencies(text, name) {
    if (text === undefined)
        return true;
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
const NPM_MANAGERS = {
    npm: { lockfile: 'package-lock.json', command: 'npm install' },
    pnpm: { lockfile: 'pnpm-lock.yaml', command: 'pnpm install' },
    yarn: { lockfile: 'yarn.lock', command: 'yarn install' },
    bun: { lockfile: 'bun.lock', command: 'bun install' },
};
/** The lockfile and command of the manager a manifest belongs to. For package.json the packageManager field decides (corepack); for pyproject.toml the tool table decides (poetry, pdm, uv), else pip. */
export function remedyFor(name, text) {
    switch (name) {
        case 'package.json': {
            let manager = 'npm';
            try {
                const doc = text === undefined ? null : parseJson(text);
                const field = isRecord(doc) ? doc['packageManager'] : undefined;
                if (typeof field === 'string')
                    manager = field.split('@')[0] ?? 'npm';
            }
            catch { /* default */ }
            return (Object.hasOwn(NPM_MANAGERS, manager) ? NPM_MANAGERS[manager] : undefined) ?? NPM_MANAGERS['npm'] ?? null;
        }
        case 'composer.json': return { lockfile: 'composer.lock', command: 'composer install' };
        case 'Gemfile': return { lockfile: 'Gemfile.lock', command: 'bundle install' };
        case 'Cargo.toml': return { lockfile: 'Cargo.lock', command: 'cargo generate-lockfile' };
        case 'pubspec.yaml': return { lockfile: 'pubspec.lock', command: 'dart pub get (or flutter pub get)' };
        case 'Pipfile': return { lockfile: 'Pipfile.lock', command: 'pipenv lock' };
        case 'mix.exs': return { lockfile: 'mix.lock', command: 'mix deps.get' };
        case 'build.gradle':
        case 'build.gradle.kts': return { lockfile: 'gradle.lockfile', command: './gradlew dependencies --write-locks' };
        case 'pyproject.toml': {
            const tools = new Set(tomlTables(text ?? '').flatMap(({ path }) => (path[0] === 'tool' ? [path[1] ?? ''] : [])));
            if (tools.has('poetry'))
                return { lockfile: 'poetry.lock', command: 'poetry lock' };
            if (tools.has('pdm'))
                return { lockfile: 'pdm.lock', command: 'pdm lock' };
            if (tools.has('uv'))
                return { lockfile: 'uv.lock', command: 'uv lock' };
            return { lockfile: 'requirements.txt', command: 'pip freeze > requirements.txt (or pip lock, which writes pylock.toml)' };
        }
        case 'setup.py': return { lockfile: 'requirements.txt', command: 'pip freeze > requirements.txt (setuptools has no lockfile of its own)' };
        default: return null;
    }
}
