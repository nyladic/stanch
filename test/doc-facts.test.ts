import { STATUSES, AI_PASSES } from '../src/config.js';
import test from 'node:test';
import { ROOT, type Raw } from './helpers.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = ROOT;
const read = (p: Raw) => fs.readFileSync(path.join(root, p), 'utf8');
const reference = read('docs/reference.md');
const cli = read('bin/stanch.ts');

test('every terminal command the reference names exists in bin/stanch.ts', () => {
  const named = new Set([...reference.matchAll(/node dist\/bin\/stanch\.js ([a-z-]+)/g)].map((m) => m[1]));
  assert.ok(named.size >= 7, `found only ${[...named].join(', ')}`);
  for (const c of named) assert.ok(cli.includes(`'${c}'`), `${c} is in reference.md but not in bin/stanch.ts`);
});

test('every command bin/stanch.ts dispatches is in the reference', () => {
  const dispatched = new Set([...cli.matchAll(/case '([a-z][a-z-]+)':/g)].map((m) => m[1]));
  assert.ok(dispatched.size >= 7, `the router names only ${[...dispatched].join(', ')}, so this test would pass without checking anything`);
  for (const c of dispatched) assert.ok(reference.includes(`node dist/bin/stanch.js ${c}`), `${c} is dispatched but not in reference.md`);
});

test('every slash command the reference names is a skill', () => {
  const named = new Set([...reference.matchAll(/\/stanch:([a-z-]+)/g)].map((m) => m[1]));
  for (const c of ['check', 'status', 'report', 'fix']) assert.ok(named.has(c), c);
  assert.ok(!named.has('stanch'));
  for (const c of named) assert.ok(fs.existsSync(path.join(root, 'skills', c!, 'SKILL.md')), `/stanch:${c} has no skill`);
});

test('the reference lists every status and the architecture names every pass agent', () => {
  for (const s of STATUSES) assert.ok(reference.includes(`\`${s}\``), `status ${s} missing from reference.md`);
  for (const p of AI_PASSES) assert.ok(fs.existsSync(path.join(root, 'agents', `${p}.md`)), `no agent for ${p}`);
});

test('the hosts the reference names are the hosts plugin.json declares', () => {
  const hosts = JSON.parse(read('.claude-plugin/plugin.json')).network.hosts;
  assert.deepEqual([...hosts].sort(), ['api.osv.dev', 'ghcr.io', 'mirror.gcr.io', 'registry.npmjs.org']);
  for (const h of hosts) assert.ok(reference.includes(h), `${h} missing from reference.md`);
});

test('the title limit is 72 in CONTRIBUTING, the lint workflow and the PR rule', () => {
  assert.match(read('CONTRIBUTING.md'), /Title at most 72 characters/);
  assert.match(read('.github/workflows/lint.yml'), /-gt 72/);
  assert.match(read('.github/workflows/lint.yml'), /max 72/);
});

test('the workflows pin every action by full commit sha', () => {
  const dir = path.join(root, '.github/workflows');
  for (const f of fs.readdirSync(dir)) {
    for (const m of read(`.github/workflows/${f}`).matchAll(/uses:\s*(?!\.\/)(\S+)/g)) assert.match(m[1]!, /@[0-9a-f]{40}$/, `${f}: ${m[1]} is not pinned`);
  }
});

test('the docs name no private project', () => {
  // the names are split so this file does not hold them whole
  const names = [['haze', 'run'], ['kar', 'bon'], ['berry', 'dash'], ['ely', 'brain'], ['nu', 'ton'], ['ju', 'ni'], ['du', 'sk'], ['lead', '-kit'], ['mem', 'dock'], ['re', 'lay']];
  const bad = new RegExp(names.map((n) => n.join('')).join('|'), 'i');
  for (const f of ['docs/reference.md', 'docs/architecture.md', 'CONTRIBUTING.md', '.github/pull_request_template.md']) assert.doesNotMatch(read(f), bad, f);
});
