// Review of 0444533 (exhaustive): the state folder's own checks, shard provenance and the secret sweep.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { stateDir, inside } from '../src/state-dir.js';
import { buildReport } from '../src/report/index.js';
import { sweepStanch } from '../src/envelope.js';
import { aiEnv, scanEnv, tmpProject, repo, allAi, RUN } from './helpers.js';
import { FAKES } from './fake-secrets.js';

const tmp = (): string => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-r1333-')));
function withBase<T>(base: string, fn: () => T): T {
  const old = process.env['STANCH_STATE_DIR'];
  process.env['STANCH_STATE_DIR'] = base;
  try { return fn(); } finally { if (old === undefined) delete process.env['STANCH_STATE_DIR']; else process.env['STANCH_STATE_DIR'] = old; }
}
const posix = process.platform !== 'win32';

// 1. containment is by path component
test('state folder: a child literally named ..state is inside the project, a sibling is not', () => {
  assert.equal(inside('/p/..state/x', '/p'), true);
  assert.equal(inside('/p/..', '/p'), false);
  assert.equal(inside('/q', '/p'), false);
  const dir = repo({ 'a.ts': 'export const a = 1;\n' });
  assert.throws(() => withBase(path.join(dir, '..state'), () => stateDir(dir)), /inside the project/);
  assert.equal(fs.existsSync(path.join(dir, '..state')), false, 'nothing was created in the project');
});

// 4. links and unsafe existing folders
test('state folder: a base that is a link to a folder elsewhere is refused', () => {
  const dir = repo({ 'a.ts': 'export const a = 1;\n' });
  const link = path.join(tmp(), 'link');
  fs.symlinkSync(tmp(), link);
  assert.throws(() => withBase(link, () => stateDir(dir)), /link/);
});
test('state folder: a base below a linked ancestor is refused', () => {
  const dir = repo({ 'a.ts': 'export const a = 1;\n' });
  const link = path.join(tmp(), 'up');
  fs.symlinkSync(tmp(), link);
  assert.throws(() => withBase(path.join(link, 'state'), () => stateDir(dir)), /link/);
});
test('state folder: a base other users can write to is refused', { skip: !posix }, () => {
  const dir = repo({ 'a.ts': 'export const a = 1;\n' });
  const base = tmp(); fs.chmodSync(base, 0o777);
  assert.throws(() => withBase(base, () => stateDir(dir)), /write to it/);
});
test('state folder: an existing project folder open to others is tightened to private, and the mode checked', { skip: !posix }, () => {
  const dir = repo({ 'a.ts': 'export const a = 1;\n' });
  const base = tmp();
  const folder = withBase(base, () => stateDir(dir));
  fs.chmodSync(folder, 0o755);
  assert.equal(withBase(base, () => stateDir(dir)), folder);
  assert.equal(fs.statSync(folder).mode & 0o777, 0o700);
});

// 2. a shard the repository ships does not carry this scan's run token
const proj = (ai: Record<string, unknown>): string => tmpProject({ 'scan.json': scanEnv([], { scope: [] }), ...allAi(), ...ai });
test('report: shards shipped without or with a wrong run token are ignored, so no go', () => {
  assert.equal(buildReport(proj({})).verdict, 'go', 'control: shards carrying the scan run token');
  const noRun = { ...aiEnv('logic'), run: undefined };
  for (const shard of [noRun, aiEnv('logic', [], { run: 'f'.repeat(32) })]) {
    const r = buildReport(proj({ 'ai-logic.json': shard }));
    assert.equal(r.verdict, 'inconclusive');
    assert.match(r.markdown, /not from this scan/);
  }
});
test('report: a scan with no run token reads no shard at all', () => {
  const noRun = { ...scanEnv([], { scope: [] }), run: undefined };
  const r = buildReport(tmpProject({ 'scan.json': noRun, ...allAi() }));
  assert.notEqual(r.verdict, 'go');
});
test('a run token is kept whole by the masker, but other text under that key is masked', () => {
  assert.equal(RUN.length, 32);
  const d = tmpProject({ 'ai-logic.json': aiEnv('logic', [], { run: `key=${FAKES['STRIPE'] ?? 'sk_live_abcdefghijklmnop1234'}` }) });
  sweepStanch(d);
  assert.ok(!fs.readFileSync(path.join(d, '.stanch', 'ai-logic.json'), 'utf8').includes('abcdefghijklmnop1234'));
});

// 5. no name under .stanch is exempt from the sweep
test('sweep: a repository-supplied state.json, events.jsonl, scan.json and report.md are masked like any other file', () => {
  const secret = 'password=exampleRealSecret789';
  const d = tmpProject({});
  const sd = path.join(d, '.stanch');
  const names = ['state.json', 'events.jsonl', 'state.lock', 'scan.json', 'map.json', 'carried.json', 'checklist.json', 'report.md'];
  for (const n of names) fs.writeFileSync(path.join(sd, n), n.endsWith('.json') ? JSON.stringify({ note: secret }) : `x ${secret}\n`);
  sweepStanch(d);
  for (const n of names) assert.ok(!fs.readFileSync(path.join(sd, n), 'utf8').includes('exampleRealSecret789'), n);
});
