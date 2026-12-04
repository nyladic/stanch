import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { ROOT } from './helpers.js';

type Commit = string | { subject: string; body: string };
interface Rel {
  parseCommit: (s: string, b?: string) => { type: string | null; breaking: boolean; releaseAs: string | null };
  bumpKind: (v: string, c: Commit[]) => 'major' | 'minor' | 'patch' | null;
  nextVersion: (v: string, c: Commit[]) => string | null;
  releaseChangelog: (t: string, v: string, d: string) => string;
  sectionFor: (t: string, v: string) => string;
  unreleasedBody: (t: string) => string;
}
const rel = (await import(pathToFileURL(path.join(ROOT, 'scripts', 'release.mjs')).href)) as Rel;
const c = (subject: string, body = ''): Commit => ({ subject, body });

test('bump rule before 1.0: feat or breaking is a minor, fix perf refactor a patch', () => {
  assert.equal(rel.nextVersion('0.2.1', ['feat(report): a section']), '0.3.0');
  assert.equal(rel.nextVersion('0.2.1', ['fix: x']), '0.2.2');
  assert.equal(rel.nextVersion('0.2.1', ['perf(scan): faster']), '0.2.2');
  assert.equal(rel.nextVersion('0.2.1', ['refactor: move']), '0.2.2');
  assert.equal(rel.nextVersion('0.2.1', ['fix: a', 'feat: b', 'fix: c']), '0.3.0', 'mixed: the highest wins');
  assert.equal(rel.nextVersion('0.2.1', ['fix!: drop a flag']), '0.3.0', 'breaking is a minor, not a major, before 1.0');
  assert.equal(rel.nextVersion('0.2.1', [c('refactor: x', 'BREAKING CHANGE: file moved')]), '0.3.0');
  assert.equal(rel.nextVersion('0.9.4', ['feat: x']), '0.10.0');
});

test('docs, test, ci, chore, style and build alone make no release', () => {
  for (const t of ['docs: x', 'test: x', 'ci: x', 'chore: x', 'style: x', 'build: x', 'docs(readme): x', 'not a conventional title', 'chore(release): 0.3.0']) {
    assert.equal(rel.nextVersion('0.2.1', [t]), null, t);
  }
  assert.equal(rel.nextVersion('0.2.1', []), null);
  assert.equal(rel.nextVersion('0.2.1', ['docs: a', 'chore: b', 'fix: c']), '0.2.2', 'one fix among them releases');
});

test('after 1.0 breaking is a major, feat a minor, fix a patch', () => {
  assert.equal(rel.nextVersion('1.4.2', ['feat!: new format']), '2.0.0');
  assert.equal(rel.nextVersion('1.4.2', ['feat: x', 'fix: y']), '1.5.0');
  assert.equal(rel.nextVersion('1.4.2', ['fix: y']), '1.4.3');
  assert.equal(rel.nextVersion('1.4.2', ['docs: y']), null);
});

test('a release commit does not count, and a Release-As footer wins only when it is higher', () => {
  assert.equal(rel.nextVersion('0.2.1', [c('feat: x', 'Release-As: 0.4.0')]), '0.4.0');
  assert.equal(rel.nextVersion('0.2.1', [c('feat: x', 'Release-As: 0.2.0')]), '0.3.0', 'never goes backwards');
  assert.deepEqual(rel.parseCommit('feat(a)!: b'), { type: 'feat', breaking: true, releaseAs: null });
  assert.equal(rel.parseCommit('Merge branch x').type, null);
});

const LOG = '# Changelog\n\n## [Unreleased]\n\n1. New thing. Why: reason.\n2. Fix thing. Why: reason.\n\n## 0.2.1 (2026-12-01)\n\n1. Old.\n';

test('the release moves Unreleased under the version and date and opens an empty Unreleased', () => {
  const out = rel.releaseChangelog(LOG, '0.3.0', '2026-12-04');
  assert.equal(out, '# Changelog\n\n## [Unreleased]\n\n## [0.3.0] - 2026-12-04\n\n1. New thing. Why: reason.\n2. Fix thing. Why: reason.\n\n## 0.2.1 (2026-12-01)\n\n1. Old.\n');
  assert.equal(rel.unreleasedBody(out).trim(), '');
  assert.equal(rel.sectionFor(out, '0.3.0'), '1. New thing. Why: reason.\n2. Fix thing. Why: reason.');
  assert.equal(rel.sectionFor(out, '0.2.1'), '1. Old.');
});

test('a release with an empty Unreleased section fails, and so does a repeated version or a bad date', () => {
  assert.throws(() => rel.releaseChangelog('# Changelog\n\n## [Unreleased]\n\n## 0.2.1 (2026-12-01)\n\n1. Old.\n', '0.3.0', '2026-12-04'), /empty/);
  assert.throws(() => rel.releaseChangelog('# Changelog\n\n## [Unreleased]\n   \n', '0.3.0', '2026-12-04'), /empty/);
  assert.throws(() => rel.releaseChangelog(LOG, '0.2.1', '2026-12-04'), /already has a heading/);
  assert.throws(() => rel.releaseChangelog(LOG, '0.3.0', 'today'), /not a date/);
  assert.throws(() => rel.releaseChangelog('# Changelog\n', '0.3.0', '2026-12-04'), /no "## \[Unreleased\]"/);
});

test('a Release-As footer below the computed bump does not lower it', () => {
  assert.equal(rel.nextVersion('0.2.1', [c('feat: example', 'Release-As: 0.2.2')]), '0.3.0');
  assert.equal(rel.nextVersion('0.2.1', [c('docs: x', 'Release-As: 0.2.2')]), '0.2.2');
});

test('a version is matched as text in the CHANGELOG heading, never as a pattern', () => {
  const log = '# Changelog\n\n## [2.0.0]\n\n1. Two.\n\n## [1.0.0]\n\n1. One.\n';
  // Unescaped, "2.0.0|1.0.0" is an alternation and "2.0.0\\" or "(2.0.0" breaks the pattern.
  for (const bad of ['2.0.0|1.0.0', '2.0.0|', '(2.0.0', '2.0.0\\', '2.0.0.*', '2x0x0', '[2].0.0']) {
    assert.throws(() => rel.sectionFor(log, bad), /no section for/, bad);
  }
  assert.equal(rel.sectionFor(log, '2.0.0'), '1. Two.');
  assert.equal(rel.sectionFor('## [1.0.0+b.1]\n\n1. Meta.\n', '1.0.0+b.1'), '1. Meta.');
  assert.throws(() => rel.releaseChangelog('# C\n\n## [Unreleased]\n\n1. x. Why: y.\n\n## [1.0.0]\n', '1.0.0', '2026-12-04'), /already has a heading/);
});
