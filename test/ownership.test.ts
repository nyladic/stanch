import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { scan, writeOutputs } from '../src/scan.js';
import { repo, BUILT, type Raw } from './helpers.js';
import { PASS_OWNS } from '../src/config.js';

const PKG = '{"dependencies":{"next":"14.0.0","@supabase/supabase-js":"2"}}';
const app = (): Record<string, string> => {
  const files: Record<string, string> = { 'package.json': PKG, 'app/api/a/route.ts': 'export async function GET(){ return Response.json({}) }\n' };
  for (let i = 0; i < 6; i++) files[`lib/m0${i}.ts`] = Array.from({ length: 10 }, (_, k) => `// stripe line ${k + 1} of module ${i}`).join('\n') + `\nexport const v${i} = ${i};\n`;
  return files;
};
const cli = (...args: string[]) => spawnSync(process.execPath, [path.join(BUILT, 'bin/stanch.js'), ...args], { encoding: 'utf8', input: '', timeout: 60000 });

function setup() {
  const dir = repo(app(), { git: true });
  const res = scan(dir, { audit: false, history: false });
  writeOutputs(dir, res);
  const plan = res.map.scopePlan.passes as Raw;
  return { dir, plan };
}

test('ownership: each specialist pass owns classes and the general pass owns none', () => {
  assert.deepEqual(PASS_OWNS.access, ['auth', 'database']);
  assert.deepEqual(PASS_OWNS.flows, ['flows']);
  assert.deepEqual(PASS_OWNS.logic, ['logic']);
  assert.deepEqual(PASS_OWNS.claims, ['claims']);
  assert.deepEqual(PASS_OWNS.general, []);
});

test('ownership: the general pass is told which files a specialist covers and for which classes', () => {
  const { dir, plan } = setup();
  const out = cli('reported', dir, '--pass=general', '--shard=1').stdout;
  const mine: string[] = plan.general.shards[0].files;
  const F = 'app/api/a/route.ts';
  assert.ok(mine.includes(F) && plan.access.files.includes(F) && plan.flows.files.includes(F));
  assert.match(out, /Owned by another pass/);
  assert.match(out, /access pass reads[^\n]*auth, database/);
  assert.match(out, /flows pass reads[^\n]*flows/);
  const accessLine = out.split('\n').find((l) => l.includes('access pass reads')) ?? '';
  assert.ok(accessLine.includes(F), accessLine);
  // a file no specialist reads is never listed, so the general pass may raise anything there
  const unread = mine.filter((file) => !['access', 'flows', 'logic', 'claims'].some((p) => (plan[p].files as string[]).includes(file)));
  for (const file of unread) assert.ok(!out.includes(file), `${file} is not owned`);
  assert.match(out, /a file not listed[^.]*still raise/i);
});

test('ownership: a specialist pass is not shown the owned list', () => {
  const { dir } = setup();
  assert.doesNotMatch(cli('reported', dir, '--pass=access', '--shard=1').stdout, /Owned by another pass/);
  assert.doesNotMatch(cli('reported', dir, '--pass=logic', '--shard=1').stdout, /Owned by another pass/);
});

test('ownership: a pass that owns nothing but is not the general pass is not shown the list', () => {
  const { dir } = setup();
  assert.doesNotMatch(cli('reported', dir, '--pass=money-data', '--shard=1').stdout, /Owned by another pass/);
});

test('ownership: the owned list names only files in the shard', () => {
  const { dir, plan } = setup();
  const out = cli('reported', dir, '--pass=general', '--shard=1').stdout;
  const inShard = new Set<string>(plan.general.shards[0].files);
  const listed = [...out.matchAll(/(?:lib|app)\/[\w/.]+\.ts/g)].map((m) => m[0]);
  assert.ok(listed.length > 0);
  for (const file of listed) assert.ok(inShard.has(file), `${file} is in the shard`);
});

test('ownership: a general file no specialist reads is not listed, so it stays open', () => {
  const files = app();
  files['tools/odd.py'] = 'import os\nsecret = os.environ.get("JWT_SECRET")\nprint(secret)\n';
  const dir = repo(files, { git: true });
  const res = scan(dir, { audit: false, history: false });
  writeOutputs(dir, res);
  const plan = (res.map.scopePlan as Raw).passes;
  const readBySpecialist = new Set<string>(['access', 'flows', 'logic', 'claims'].flatMap((p) => plan[p].files as string[]));
  const open = (plan.general.files as string[]).filter((f) => !readBySpecialist.has(f));
  assert.ok(open.length > 0, 'the fixture has a general file no specialist reads');
  const out = cli('reported', dir, '--pass=general', '--shard=1').stdout;
  for (const file of open) assert.ok(!out.includes(file), `${file} is not owned`);
});
