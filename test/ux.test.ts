import test from 'node:test';
import { ROOT, BUILT, type Raw } from './helpers.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { normalizeId, closestIds } from '../src/ids.js';
import { buildReport } from '../src/report/index.js';
import { f, scanEnv, allAi, tmpProject } from './helpers.js';

const root = ROOT;
const read = (p: Raw) => fs.readFileSync(path.join(root, p), 'utf8');
const bin = path.join(BUILT, 'bin/stanch.js');
const SKILLS = ['check', 'done', 'status', 'report', 'fix'];
const NODE_MSG = 'Stanch needs Node 20 or newer. Install it from nodejs.org, then run /stanch:check again.';

// ---- 1. command names
test('skills: check, done, status, report and fix exist, stanch does not, and each name matches its folder', () => {
  assert.deepEqual(fs.readdirSync(path.join(root, 'skills')).sort(), [...SKILLS].sort());
  for (const s of SKILLS) assert.match(read(`skills/${s}/SKILL.md`), new RegExp(`^---\\nname: ${s}\\n`), s);
});
test('no file still names /stanch:check or the old skill folder', () => {
  for (const p of ['README.md', 'CHANGELOG.md', 'docs/reference.md', 'docs/architecture.md', 'src/report/render.ts', 'src/fix/scope.ts', 'agents/fixer.md']) {
    assert.doesNotMatch(read(p), /stanch:stanch|skills\/stanch/, p);
  }
});
test('status and report skills call the matching terminal command', () => {
  assert.match(read('skills/status/SKILL.md'), /node \$\{CLAUDE_PLUGIN_ROOT\}\/dist\/bin\/stanch\.js status \./);
  assert.match(read('skills/report/SKILL.md'), /node \$\{CLAUDE_PLUGIN_ROOT\}\/dist\/bin\/stanch\.js report \./);
  assert.match(read('skills/report/SKILL.md'), /\.stanch\/report\.md/);
});
test('docs name the four commands and the architecture names the new ones', () => {
  for (const c of ['check', 'check full', 'status', 'report', 'fix']) assert.ok(read('docs/reference.md').includes(`/stanch:${c}`), c);
  assert.ok(read('README.md').includes('/stanch:check'));
  assert.match(read('CHANGELOG.md'), /\/stanch:check/);
});

// ---- 2. ids
test('normalizeId accepts every spelling of S-001', () => {
  for (const x of ['s-001', 'S-001', 's001', ' S-1 ', 'S1', 's-1', '001', '1', 'S-0001']) assert.equal(normalizeId(x), 'S-001', x);
  assert.equal(normalizeId('s-12'), 'S-012');
  assert.equal(normalizeId('S-1234'), 'S-1234');
});
test('normalizeId returns null for anything that is not an id', () => {
  for (const x of ['', '  ', undefined, null, 'S-', 'abc', 'S-1x', '../x', 'S-001 S-002', 'S-0']) assert.equal(normalizeId(x), null, String(x));
});
test('closestIds lists nearby ids first and caps the list', () => {
  const ids = ['S-001', 'S-002', 'S-010', 'S-011', 'S-100', 'S-200'];
  assert.deepEqual(closestIds('S-012', ids).slice(0, 2), ['S-011', 'S-010']);
  assert.equal(closestIds('S-050', ids).length, 3);
  assert.deepEqual(closestIds('S-001', []), []);
});
test('the CLI resolves lowercase and padded ids and an unknown id lists the closest open ids', () => {
  const dir = tmpProject({ 'scan.json': scanEnv([f({ id: 'x' })]), ...allAi() });
  buildReport(dir);
  for (const cmd of ['fix-prepare', 'fix-finish', 'fix-verify']) {
    for (const id of ['s-001', 's001', ' S-1 ']) {
      const out = spawnSync(process.execPath, [bin, cmd, dir, id], { encoding: 'utf8' });
      assert.doesNotMatch(out.stdout + out.stderr, /not a valid finding id|no finding s|no finding S-1\b/, `${cmd} ${id}`);
    }
  }
  const out = spawnSync(process.execPath, [bin, 'fix-prepare', dir, 's-009'], { encoding: 'utf8' });
  assert.match(out.stdout, /no finding S-009/);
  assert.match(out.stdout, /Open ids are S-001/);
});
test('the report and docs show ids as typed and say lowercase works', () => {
  assert.match(read('README.md'), /lowercase/i);
  assert.match(read('docs/reference.md'), /lowercase/i);
  assert.match(read('skills/fix/SKILL.md'), /s-003|lowercase/i);
});

// ---- 3. help wording
const HELP_LINES = [
  'Stanch is free and runs on your own Claude. Most of this you can fix yourself, and /stanch:fix helps.',
  'Stuck on anything, a key to rotate, a dashboard setting, a fix that will not pass? Write to hello@nyladic.com. A person reads every message and replies within two days.',
  'Built your app in Lovable, Bolt or v0 and cannot run plugins? Send us the repository link and we will run the check for you.',
];
test('help wording is exact in the render, the README and the reference, with no prices', async () => {
  const { HELP } = await import('../src/config.js');
  assert.deepEqual([HELP.free, HELP.person, HELP.runfor], HELP_LINES);
  assert.equal((HELP as Raw).paid, undefined);
  for (const p of ['README.md', 'docs/reference.md']) for (const l of HELP_LINES) assert.ok(read(p).includes(l), `${p}: ${l.slice(0, 30)}`);
  for (const p of ['README.md', 'docs/reference.md', 'docs/architecture.md', 'CHANGELOG.md', 'src/report/render.ts', 'src/report/html.ts']) {
    assert.doesNotMatch(read(p), /fixed price|paid fix|we fix it with you or for you|costs nothing/i, p);
  }
});

// ---- 4. node check
test('every skill checks node first and stops with the plain message', () => {
  for (const s of SKILLS) {
    const t = read(`skills/${s}/SKILL.md`);
    const body = t.split(/^---\n/m)[2];
    assert.ok(body!.includes('`node --version`'), s);
    assert.ok(body!.includes(NODE_MSG), s);
    assert.match(body!, /below 20/, s);
    assert.ok(body!.indexOf('node --version') < body!.search(/stanch\.js|tell the user exactly this|Fix exactly one/), `${s}: node check comes first`);
    assert.match(t, /allowed-tools:[^\n]*Bash\(node --version\)/, s);
  }
});
test('the README requirements say Claude Code may not bring Node', () => {
  assert.match(read('README.md'), /node --version/);
  assert.match(read('README.md'), /nodejs\.org/);
});
