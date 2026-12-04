#!/usr/bin/env node
// Release rules for Stanch: the bump from conventional commits, and the CHANGELOG step.
//   node scripts/release.mjs plan            print the next version and the CHANGELOG section it would release
//   node scripts/release.mjs apply [--date YYYY-MM-DD]   write it: package.json, synced files, CHANGELOG
//   node scripts/release.mjs notes X.Y.Z     print that version's CHANGELOG section (the GitHub release notes)
// No dependencies. Rules: docs/ in CONTRIBUTING.md, "Releasing".
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { sync, sourceVersion, SEMVER } from './sync-version.mjs';

const RELEASE_TYPES_PATCH = new Set(['fix', 'perf', 'refactor']);
/** Escapes every regex metacharacter, backslash included, so a version is only ever matched as text. */
const escapeRe = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const SUBJECT = /^(\w+)(?:\([^)]*\))?(!)?:\s/;

/** { type, breaking, releaseAs } from one commit's subject and body. type is null for a subject that is not conventional. */
export function parseCommit(subject, body = '') {
  const m = SUBJECT.exec(subject);
  const releaseAs = /^Release-As:\s*(\d+\.\d+\.\d+)\s*$/m.exec(body)?.[1] ?? null;
  return {
    type: m ? m[1].toLowerCase() : null,
    breaking: Boolean(m?.[2]) || /^BREAKING[ -]CHANGE:/m.test(body),
    releaseAs,
  };
}

/** 'major' | 'minor' | 'patch' | null for the commits since the last tag. Release commits do not count. */
export function bumpKind(version, commits) {
  const pre1 = Number(version.split('.')[0]) < 1;
  let kind = null;
  const raise = (k) => { const order = { patch: 1, minor: 2, major: 3 }; if (kind === null || order[k] > order[kind]) kind = k; };
  for (const c of commits) {
    const p = typeof c === 'string' ? parseCommit(c) : parseCommit(c.subject, c.body);
    if (p.type === 'chore' && /^chore\(release\)/.test(typeof c === 'string' ? c : c.subject)) continue;
    if (p.breaking) raise(pre1 ? 'minor' : 'major');
    else if (p.type === 'feat') raise('minor');
    else if (p.type && RELEASE_TYPES_PATCH.has(p.type)) raise('patch');
  }
  return kind;
}

export function bump(version, kind) {
  const [a, b, c] = version.split('.').map(Number);
  if (kind === 'major') return `${a + 1}.0.0`;
  if (kind === 'minor') return `${a}.${b + 1}.0`;
  if (kind === 'patch') return `${a}.${b}.${c + 1}`;
  return version;
}

const cmp = (x, y) => { const [p, q] = [x, y].map((v) => v.split('.').map(Number)); for (let i = 0; i < 3; i++) if (p[i] !== q[i]) return p[i] - q[i]; return 0; };

/** The next version, or null when nothing releasable happened. A Release-As: X.Y.Z footer wins only when it is above the current version and above the computed one. */
export function nextVersion(version, commits) {
  const forced = commits.map((c) => (typeof c === 'string' ? null : parseCommit(c.subject, c.body).releaseAs)).filter(Boolean).sort(cmp).pop();
  const kind = bumpKind(version, commits);
  const computed = kind ? bump(version, kind) : null;
  // A Release-As footer only raises the version: above the current one and above what the commits compute.
  if (forced && cmp(forced, computed ?? version) > 0) return forced;
  return computed;
}

const UNRELEASED = /^## \[Unreleased\][^\n]*$/m;

/** The text under `## [Unreleased]`, up to the next `## ` heading. */
export function unreleasedBody(text) {
  const m = UNRELEASED.exec(text);
  if (!m) throw new Error('CHANGELOG.md has no "## [Unreleased]" heading');
  const rest = text.slice(m.index + m[0].length);
  const end = rest.search(/^## /m);
  return end === -1 ? rest : rest.slice(0, end);
}

/** Moves the Unreleased entries under `## [version] - date` and leaves a new empty Unreleased. An empty Unreleased throws. */
export function releaseChangelog(text, version, date) {
  if (!SEMVER.test(version)) throw new Error(`not a version: ${version}`);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new Error(`not a date: ${date}`);
  const body = unreleasedBody(text);
  if (!body.trim()) throw new Error('Unreleased in CHANGELOG.md is empty: write what changed and why before a release');
  if (new RegExp(`^## (\\[${escapeRe(version)}\\]|${escapeRe(version)})(?=[\\s(]|$)`, 'm').test(text)) throw new Error(`CHANGELOG.md already has a heading for ${version}`);
  const m = UNRELEASED.exec(text);
  return `${text.slice(0, m.index)}## [Unreleased]\n\n## [${version}] - ${date}\n\n${body.trim()}\n\n${text.slice(m.index + m[0].length + body.length)}`.replace(/\n{3,}(?=## )/g, '\n\n');
}

/** The entries of one released version, for the GitHub release notes. */
export function sectionFor(text, version) {
  const v = escapeRe(version);
  const m = new RegExp(`^## (?:\\[${v}\\]|${v})(?=[\\s(]|$)[^\\n]*$`, 'm').exec(text);
  if (!m) throw new Error(`CHANGELOG.md has no section for ${version}`);
  const rest = text.slice(m.index + m[0].length);
  const end = rest.search(/^## /m);
  return (end === -1 ? rest : rest.slice(0, end)).trim();
}

function git(root, ...args) { return execFileSync('git', args, { cwd: root, encoding: 'utf8' }); }

/** Commits since the newest v* tag that is an ancestor of HEAD (or all commits when there is none). */
export function commitsSinceLastTag(root) {
  let tag = null;
  try { tag = git(root, 'describe', '--tags', '--abbrev=0', '--match', 'v[0-9]*').trim(); } catch { /* no tag yet */ }
  const range = tag ? [`${tag}..HEAD`] : [];
  const raw = git(root, 'log', '--no-merges', '--format=%s%x1f%b%x1e', ...range);
  const commits = raw.split('\x1e').map((r) => r.replace(/^\n/, '')).filter((r) => r.trim()).map((r) => { const [subject, body = ''] = r.split('\x1f'); return { subject: subject.trim(), body }; });
  return { tag, commits };
}

function today() { return new Date().toISOString().slice(0, 10); }

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const [cmd, arg] = process.argv.slice(2);
  const changelogPath = path.join(root, 'CHANGELOG.md');
  const fail = (msg) => { console.error(msg); process.exit(1); };
  try {
    if (cmd === 'notes') { console.log(sectionFor(fs.readFileSync(changelogPath, 'utf8'), arg)); }
    else if (cmd === 'plan' || cmd === 'apply') {
      const current = sourceVersion(root);
      const { tag, commits } = commitsSinceLastTag(root);
      const next = nextVersion(current, commits);
      if (!next) { console.log(`No release: ${commits.length} commits since ${tag ?? 'the start'} and none is feat, fix, perf, refactor or breaking.`); process.exit(0); }
      const dateIdx = process.argv.indexOf('--date');
      const date = dateIdx > -1 ? process.argv[dateIdx + 1] : today();
      const released = releaseChangelog(fs.readFileSync(changelogPath, 'utf8'), next, date);
      if (cmd === 'plan') {
        console.log(`Release ${current} -> ${next} (${date}), ${commits.length} commits since ${tag ?? 'the start'}`);
        console.log('\nCommits that count:');
        for (const c of commits) { const p = parseCommit(c.subject, c.body); if (p.breaking || p.releaseAs || p.type === 'feat' || RELEASE_TYPES_PATCH.has(p.type)) console.log(`  ${c.subject}`); }
        console.log(`\nCHANGELOG section for ${next}:\n`);
        console.log(sectionFor(released, next));
      } else {
        const pkgPath = path.join(root, 'package.json');
        fs.writeFileSync(pkgPath, fs.readFileSync(pkgPath, 'utf8').replace(/("version":\s*")\d+\.\d+\.\d+(")/, `$1${next}$2`));
        fs.writeFileSync(changelogPath, released);
        const changed = sync(root);
        console.log(`released ${next}; synced ${changed.join(', ') || 'nothing else'}`);
        if (process.env['GITHUB_OUTPUT']) fs.appendFileSync(process.env['GITHUB_OUTPUT'], `version=${next}\n`);
      }
    } else fail('usage: release.mjs plan | apply [--date YYYY-MM-DD] | notes X.Y.Z');
  } catch (e) { fail(String(e instanceof Error ? e.message : e)); }
}
