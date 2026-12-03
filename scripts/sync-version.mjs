#!/usr/bin/env node
// Writes the version in package.json into every other place that names it, or checks that they agree.
//   node scripts/sync-version.mjs          write
//   node scripts/sync-version.mjs --check  list disagreements, exit 1 if any
// No dependencies. package.json is the one source of truth.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const SEMVER = /^\d+\.\d+\.\d+$/;
const BADGE = /(badge\/version-)(\d+\.\d+\.\d+)(-informational)/;
const BADGE_ALT = /(alt="Version )(\d+\.\d+\.\d+)(")/;
// The first `"version": "x"` of a JSON file is the file's own version, and in the lock file also the one under packages[""].
const JSON_VERSION = /("version":\s*")(\d+\.\d+\.\d+)(")/;

const read = (root, rel) => fs.readFileSync(path.join(root, rel), 'utf8');

/** Every place that names the version. `get` reads it, `set` returns the new file text. */
export function places(root) {
  const jsonPlace = (rel, getter, setter) => ({ file: rel, get: (t) => getter(JSON.parse(t)), set: setter });
  const setFirst = (t, v) => t.replace(JSON_VERSION, `$1${v}$3`);
  const out = [
    jsonPlace('.claude-plugin/plugin.json', (j) => j.version, setFirst),
    jsonPlace('package-lock.json', (j) => j.version, (t, v) => setFirst(t, v)),
    { file: 'package-lock.json#packages', get: (t) => JSON.parse(t).packages?.['']?.version, set: (t, v) => t.replace(/("packages":\s*\{\s*"":\s*\{[^}]*?"version":\s*")(\d+\.\d+\.\d+)(")/, `$1${v}$3`), realFile: 'package-lock.json' },
    { file: 'README.md#badge', get: (t) => BADGE.exec(t)?.[2], set: (t, v) => t.replace(BADGE, `$1${v}$3`).replace(BADGE_ALT, `$1${v}$3`), realFile: 'README.md' },
    { file: 'README.md#alt', get: (t) => BADGE_ALT.exec(t)?.[2], set: (t) => t, realFile: 'README.md' },
  ];
  // A marketplace entry may carry a version, and then it must match. It carries none today.
  const mp = '.claude-plugin/marketplace.json';
  const m = JSON.parse(read(root, mp));
  if (m.metadata?.version !== undefined) out.push({ file: `${mp}#metadata`, get: (t) => JSON.parse(t).metadata?.version, set: (t, v) => t.replace(/("metadata":\s*\{[^}]*?"version":\s*")(\d+\.\d+\.\d+)(")/, `$1${v}$3`), realFile: mp });
  if (Array.isArray(m.plugins) && m.plugins.some((p) => p.version !== undefined)) out.push({ file: `${mp}#plugins`, get: (t) => JSON.parse(t).plugins.map((p) => p.version).find((v) => v !== undefined), set: (t, v) => t.replace(/("source":\s*"[^"]*"[\s\S]*?"version":\s*")(\d+\.\d+\.\d+)(")/, `$1${v}$3`), realFile: mp });
  return out;
}

export function sourceVersion(root) {
  const v = JSON.parse(read(root, 'package.json')).version;
  if (typeof v !== 'string' || !SEMVER.test(v)) throw new Error(`package.json version is not X.Y.Z: ${String(v)}`);
  return v;
}

/** The newest released heading in the changelog, in either heading style, or null. */
export function changelogReleased(text) {
  const heads = [...text.matchAll(/^## (?:\[(\d+\.\d+\.\d+)\]|(\d+\.\d+\.\d+))(?: - |\s+\()(\d{4}-\d{2}-\d{2})/gm)];
  return heads.map((h) => ({ version: h[1] ?? h[2], date: h[3] }));
}

/** Lines like "file: has X, expected Y". Empty when everything agrees. */
export function disagreements(root) {
  const want = sourceVersion(root);
  const bad = [];
  for (const p of places(root)) {
    const text = read(root, p.realFile ?? p.file);
    const got = p.get(text);
    if (got !== want) bad.push(`${p.file}: has ${got ?? 'no version'}, package.json says ${want}`);
  }
  const rel = changelogReleased(read(root, 'CHANGELOG.md'));
  if (!rel.some((r) => r.version === want)) bad.push(`CHANGELOG.md: no dated heading for ${want}`);
  return bad;
}

export function sync(root) {
  const want = sourceVersion(root);
  const changed = [];
  const files = new Map();
  for (const p of places(root)) {
    const rel = p.realFile ?? p.file;
    const before = files.get(rel) ?? read(root, rel);
    files.set(rel, p.set(before, want));
  }
  for (const [rel, text] of files) {
    if (text !== read(root, rel)) { fs.writeFileSync(path.join(root, rel), text); changed.push(rel); }
  }
  return changed;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  if (process.argv.includes('--check')) {
    const bad = disagreements(root);
    if (bad.length) { console.error(bad.join('\n')); process.exit(1); }
    console.log(`all places say ${sourceVersion(root)}`);
  } else {
    const changed = sync(root);
    console.log(changed.length ? `wrote ${sourceVersion(root)} to ${changed.join(', ')}` : `already ${sourceVersion(root)} everywhere`);
  }
}
