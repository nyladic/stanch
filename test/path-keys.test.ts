import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { scan, writeOutputs } from '../src/scan.js';
import { buildReport } from '../src/report/index.js';
import { aiEnv, repo, PASSES, BUILT, ROOT, type Raw, stanchFile } from './helpers.js';

const SNAP = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-snap-')), 'audit.json');
fs.writeFileSync(SNAP, JSON.stringify({ vulnerabilities: {} }));
const opts = { history: true, auditSnapshot: SNAP } as const;
// every word the secret key rule reacts to, as a folder or file name
const SENSITIVE = ['lib/auth/jwt.ts', 'lib/token.ts', 'lib/secret.ts', 'lib/key.ts', 'lib/password.ts', 'lib/credential.ts', 'internal/auth.ts', 'lib/api_key/store.ts'];
function app(): string {
  const files: Record<string, string> = { 'package.json': '{"dependencies":{"next":"14.0.0","@supabase/supabase-js":"2"}}', 'package-lock.json': JSON.stringify({ name: 'x', lockfileVersion: 3, packages: { '': {} } }), 'app/page.tsx': 'export default function P(){ return null }\n' };
  SENSITIVE.forEach((rel, i) => { files[rel] = `// stripe checkout ${i}\nexport const v${i} = ${i};\n`; });
  for (let i = 0; i < 6; i++) files[`lib/plain${i}.ts`] = `// stripe ${i}\nexport const p${i} = ${i};\n`;
  return repo(files, { git: true });
}
function aiRun(dir: string, res: ReturnType<typeof scan>): void {
  for (const pass of PASSES) {
    const plan = (res.map.scopePlan.passes as Raw)[pass];
    if (plan.skipped) continue;
    for (const s of plan.shards) fs.writeFileSync(path.join(dir, '.stanch', plan.shards.length > 1 ? `ai-${pass}-${s.n}.json` : `ai-${pass}.json`), JSON.stringify(aiEnv(pass, [], { fingerprint: res.scan.fingerprint, run: res.scan.run, scope: s.files, ...(plan.shards.length > 1 ? { shard: s.n } : {}) })));
  }
}
const readJson = (dir: string, name: string): Raw => JSON.parse(fs.readFileSync(stanchFile(dir, name), 'utf8'));
const sha = (dir: string, rel: string): string => crypto.createHash('sha256').update(fs.readFileSync(path.join(dir, rel))).digest('hex');
/** The stored hash of a path, whether the plan keeps hashes as records or as a map. */
const stored = (hashes: Raw, rel: string): string | undefined => (Array.isArray(hashes) ? hashes.find((h: Raw) => h.path === rel)?.hash : hashes[rel]);
function fullRun(dir: string) { const res = scan(dir, opts); writeOutputs(dir, res); aiRun(dir, res); return { res, r: buildReport(dir) }; }

test('paths: a path with auth, token, secret, key, password or credential keeps its exact hash through a full run', () => {
  const dir = app();
  const { r } = fullRun(dir);
  assert.equal(r.verdict, 'go');
  const map = readJson(dir, 'map.json'); const base = readJson(dir, 'baseline.json');
  for (const rel of SENSITIVE) {
    assert.equal(stored(map.scopePlan.fileHashes, rel), sha(dir, rel), `map.json ${rel}`);
    assert.equal(stored(base.fileHashes, rel), sha(dir, rel), `baseline.json ${rel}`);
  }
});

test('paths: a re-check after changing nothing reports zero changed files and carries every sensitive path', () => {
  const dir = app();
  fullRun(dir);
  const res = scan(dir, { ...opts, recheck: true }); writeOutputs(dir, res);
  const rc = res.map.scopePlan.recheck as Raw;
  assert.equal(rc.state, 'active');
  assert.deepEqual([rc.changed, rc.added, rc.deleted], [[], [], []]);
  const carried = readJson(dir, 'map.json').scopePlan.recheck.carriedFiles;
  for (const rel of SENSITIVE) assert.equal(stored(carried, rel), sha(dir, rel), rel);
  aiRun(dir, res);
  const r = buildReport(dir);
  assert.equal(r.verdict, 'go');
  assert.doesNotMatch(r.markdown, /no longer matches/);
});

test('paths: no JSON Stanch writes keys an object by a file path', () => {
  const dir = app();
  fullRun(dir);
  const res = scan(dir, { ...opts, recheck: true }); writeOutputs(dir, res); aiRun(dir, res); buildReport(dir);
  const bad: string[] = [];
  const walk = (v: unknown, where: string): void => {
    if (Array.isArray(v)) v.forEach((x, i) => { walk(x, `${where}[${i}]`); });
    else if (typeof v === 'object' && v !== null) for (const [k, x] of Object.entries(v)) { if (k.includes('/')) bad.push(`${where}.${k}`); walk(x, `${where}.${k}`); }
  };
  for (const name of fs.readdirSync(path.join(dir, '.stanch')).filter((n) => n.endsWith('.json'))) walk(readJson(dir, name), name);
  assert.deepEqual(bad, [], 'a key rule that reacts to auth or token in a key would mask the values of these');
});

const cli = (...args: string[]) => spawnSync(process.execPath, [path.join(BUILT, 'bin/stanch.js'), ...args], { encoding: 'utf8', input: '', timeout: 60000 });

test('estimate: a re-check asks with its own sentence, naming its files and saying it is much cheaper', () => {
  const dir = app();
  fullRun(dir);
  fs.appendFileSync(path.join(dir, 'lib/plain1.ts'), '// edit\n');
  const out = cli('scan', dir, '--recheck', `--audit-snapshot=${SNAP}`).stdout;
  assert.match(out, /^plan: a re-check will review \d+ files? and is much cheaper than a full run\./m);
  assert.doesNotMatch(out, /uses much more of your plan/);
  assert.match(out, /^estimate: /m);
  const skill = fs.readFileSync(path.join(ROOT, 'skills/check/SKILL.md'), 'utf8');
  assert.match(skill, /A re-check will review \[N\] files[^\n]*much cheaper than a full run/);
  assert.match(skill, /`recheck yes`[^\n]*do not wait/i);
  // a full run keeps its own sentence
  assert.match(cli('scan', app(), `--audit-snapshot=${SNAP}`).stdout, /^plan: a full run uses much more of your plan than the light check\./m);
});
