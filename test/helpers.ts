import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import os from 'node:os';
import { scan } from '../src/scan.js';
import { stateDir } from '../src/state-dir.js';
import { FAKES } from './fake-secrets.js';
// Trust state lives in a per-user folder outside the project; tests get a throwaway one so they never touch the real one.
process.env['STANCH_STATE_DIR'] ??= fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-state-'));
/** The trusted state folder of a project, where the report reads scan.json, map.json, the baseline and the findings memory. */
export const stateOf = (dir: string): string => stateDir(dir);
const TRUSTED = new Set(['scan.json', 'map.json', 'checklist.json', 'carried.json', 'earlier.json', 'baseline.json', 'state.json', 'events.jsonl', 'state.lock']);
/** Where Stanch reads or writes `rel`: the trusted state folder for files a verdict depends on, the project's .stanch for the rest. */
export const stanchFile = (dir: string, rel: string): string => (TRUSTED.has(rel) ? path.join(stateDir(dir), rel) : path.join(dir, '.stanch', rel));
/** Compiled tests live in dist-test/test, so the repository root is two levels up. */
const made = new Set<string>();
const rm = (p: string): void => { try { fs.rmSync(p, { recursive: true, force: true }); } catch { /* best effort */ } };
// A fix run puts its worktrees beside the project folder, in <parent>/.stanch-worktrees/<folder>-<id>. Remove those with the folder.
const worktreesOf = (d: string): string[] => { const w = path.join(path.dirname(d), '.stanch-worktrees'); try { return fs.readdirSync(w).filter((n) => n.startsWith(`${path.basename(d)}-`)).map((n) => path.join(w, n)); } catch { return []; } };
const sweep = (): void => { for (const d of made) { worktreesOf(d).forEach(rm); rm(d); } made.clear(); };
process.on('exit', sweep);
for (const sig of ['SIGINT', 'SIGTERM'] as const) process.on(sig, () => { sweep(); process.exit(128); });
/** The one way a test makes a temp folder (lesson 42). Removed when the test process exits, whether tests pass, fail, throw or are interrupted. Fake tool scripts and snapshots go inside it. */
export function tempDir(prefix: string): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), `stanch-${prefix}-`));
  made.add(d);
  return d;
}
/** Like tempDir, in a chosen parent (a test that needs the system /tmp itself, not TMPDIR). Removed at exit the same way. */
export function tempDirIn(parent: string, prefix: string): string {
  const d = fs.mkdtempSync(path.join(parent, `stanch-${prefix}-`));
  made.add(d);
  return d;
}
/** Make `link` point at a folder. On Windows it is a junction, which needs no privilege and is a link like any other. */
export const linkFolder = (folder: string, link: string): void => { fs.symlinkSync(folder, link, 'junction'); };
/** Remove one temp folder early (a test that is done with a big tree). */
export function dropTemp(d: string): void { worktreesOf(d).forEach(rm); rm(d); made.delete(d); }

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
/** The compiled copy of the code under test (dist-test), which holds bin/ and src/. */
export const BUILT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const fx = (name: string): string => path.join(ROOT, 'test', 'fixtures', name);
/**
 * Copy a fixture to a temp dir and swap each __FAKE_<NAME>__ placeholder for the key fake-secrets.ts builds at runtime,
 * so the fixture files hold no key-shaped text. Use it for every fixture that holds placeholders.
 */
export function fxFilled(name: string): string {
  const d = tempDir('fx');
  fs.cpSync(fx(name), d, { recursive: true });
  const walk = (dir: string): void => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) { walk(p); continue; }
      const s = fs.readFileSync(p, 'utf8');
      const t = s.replace(/__FAKE_([A-Z0-9_]+?)__/g, (m, k: string) => { const v = FAKES[k]; if (v === undefined) throw new Error(`unknown placeholder ${m} in ${p}`); return v; });
      if (t !== s) fs.writeFileSync(p, t);
    }
  };
  walk(d);
  return d;
}
/** Scan a fixture without network or git history unless asked. */
export function scanFx(name: string, opts: ScanOptions = {}): ScanResult {
  return scan(path.isAbsolute(name) ? name : fx(name), { audit: false, history: false, ...opts });
}
/** Raw JSON as a test builds it: often deliberately malformed, so it is not typed beyond this alias (a JSON boundary). */
export type Raw = any;
export const checks = (res: ScanResult, prefix: string): Finding[] => res.scan.findings.filter((f) => f.check.startsWith(prefix));
export const find = (res: ScanResult, check: string, resource?: string): Finding[] => res.scan.findings.filter((f) => f.check === check && (resource === undefined || f.resource === resource || f.file === resource));
import { computeFingerprint } from '../src/fingerprint.js';
import type { Finding, ScanOptions, ScanResult } from '../src/types.js';

export const FP = 'sha256:aaaa';
/** The run token every hand-made scan and shard envelope carries, as the scan makes one and the agents copy it. */
export const RUN = '0123456789abcdef0123456789abcdef';
export const f = (o: Raw = {}): Raw => ({
  id: 'S-001', check: 'db.rls_missing', resource: 'public.orders', class: 'database', severity: 'medium',
  confidence: 'certain', file: 'm.sql', line: 10, title: 't', evidence: 'e', fix: 'x',
  sources: ['scan:db.rls_missing'], ...o,
});
export const scanEnv = (findings: Raw[] = [], o: Raw = {}): Raw => ({
  stanch: '0.1', kind: 'scan', pass: 'scan', status: 'done', fingerprint: FP, run: RUN,
  scope: [], excluded: [], errors: [], claims: [], findings,
  checked: ['secrets', 'database'], ...o,
});
export const aiEnv = (pass: string, findings: Raw[] = [], o: Raw = {}): Raw => ({
  stanch: '0.1', kind: 'ai', pass, status: 'done', fingerprint: FP, run: RUN,
  scope: [], excluded: [], errors: [], claims: [], findings, ...o,
});
export const PASSES = ['access', 'money-data', 'flows', 'claims', 'logic', 'general'];
export const allAi = (over: Raw = {}): Raw => Object.fromEntries(PASSES.map((p) => [`ai-${p}.json`, over[p] ?? aiEnv(p)]));

const FULL_PLAN = (): Raw => ({ mode: 'full', passes: Object.fromEntries(PASSES.map((p) => [p, { files: [], shards: [{ n: 1, files: [] }] }])) });
/**
 * A project folder holding only .stanch. The placeholder fingerprint FP stands for the folder's real one, and a map
 * with a scope plan bound to it is added unless the test gives its own map.json (a scopePlan without a fingerprint gets it).
 */
export function tmpProject(files: Raw): string {
  const dir = tempDir('tmp');
  fs.mkdirSync(path.join(dir, '.stanch'));
  const fp = computeFingerprint(dir);
  const bind = (v: Raw): Raw => (typeof v === 'string' ? v.split(FP).join(fp) : JSON.parse(JSON.stringify(v).split(FP).join(fp)));
  files = Object.fromEntries(Object.entries(files).map(([n, c]) => [n, bind(c)]));
  if (!('map.json' in files)) files['map.json'] = { stanch: '0.1', claims: [] };
  const m = files['map.json'];
  if (m && typeof m === 'object') {
    m.scopePlan ??= FULL_PLAN(); m.scopePlan.fingerprint ??= fp;
    // a map that lists claims has a claims pass over their files, as the real plan builds it
    const cf = Array.isArray(m.claims) ? [...new Set(m.claims.map((c: Raw) => c.file))].sort() : [];
    const cp = m.scopePlan.passes?.claims;
    if (cf.length && cp && !cp.files?.length) { cp.files = cf; cp.shards = [{ n: 1, files: cf, claims: m.claims.map((c: Raw) => c.claim_id) }];
      const ai = files['ai-claims.json']; if (ai && typeof ai === 'object' && !ai.scope?.length) ai.scope = cf; }
  }
  for (const [n, c] of Object.entries(files)) { const text = typeof c === 'string' ? c : JSON.stringify(c); fs.writeFileSync(path.join(dir, '.stanch', n), text); if (TRUSTED.has(n)) fs.writeFileSync(stanchFile(dir, n), text); }
  return dir;
}

import { execFileSync } from 'node:child_process';
/** Build a temp project from {path: text}. opts.git commits everything (force-added). */
export function repo(files: Record<string, string>, { git = false }: { git?: boolean } = {}): string {
  const dir = tempDir('repo');
  for (const [n, c] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, n)), { recursive: true }); fs.writeFileSync(path.join(dir, n), c); }
  if (git) {
    const g = (...a: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@users.noreply.github.com', ...a], { cwd: dir, stdio: 'ignore' });
    g('init', '-q'); g('config', 'user.name', 't'); g('config', 'user.email', 't@users.noreply.github.com');
    g('add', '-f', '.'); g('commit', '-q', '-m', 'x');
  }
  return dir;
}

/** After a test wrote its own scan.json and ai files with the placeholder FP: bind them to the folder's real fingerprint and add a plan. */
export function bindProject(dir: string): void {
  const sd = path.join(dir, '.stanch'); const fp = computeFingerprint(dir);
  for (const n of fs.readdirSync(sd)) if (n.endsWith('.json')) fs.writeFileSync(path.join(sd, n), fs.readFileSync(path.join(sd, n), 'utf8').split(FP).join(fp));
  if (!fs.existsSync(path.join(sd, 'map.json'))) fs.writeFileSync(path.join(sd, 'map.json'), JSON.stringify({ stanch: '0.1', claims: [], scopePlan: { ...FULL_PLAN(), fingerprint: fp } }));
  for (const n of fs.readdirSync(sd)) if (TRUSTED.has(n)) fs.copyFileSync(path.join(sd, n), stanchFile(dir, n));
}
