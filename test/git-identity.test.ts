import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import * as flow from '../src/fix/flow.js';
import { StanchError } from '../src/errors.js';
import { repo, type Raw } from './helpers.js';
import { fakeStore, finding } from './fake-store.js';

const MIGRATION = 'create table public.orders (id uuid primary key, user_id uuid, total int);\n';
const prepare = (dir: string, id: string, o?: Raw): Promise<Raw> => flow.prepare(dir, id, o);
const finish = (dir: string, id: string, o?: Raw): Promise<Raw> => flow.finish(dir, id, o);

function withoutGitIdentity<T>(body: () => Promise<T>): Promise<T> {
  const saved = { HOME: process.env['HOME'], USERPROFILE: process.env['USERPROFILE'], XDG: process.env['XDG_CONFIG_HOME'] };
  const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-nohome-'));
  process.env['HOME'] = empty; process.env['USERPROFILE'] = empty; process.env['XDG_CONFIG_HOME'] = empty;
  const restore = (key: string, value: string | undefined): void => { if (value === undefined) delete process.env[key]; else process.env[key] = value; };
  return body().finally(() => { restore('HOME', saved.HOME); restore('USERPROFILE', saved.USERPROFILE); restore('XDG_CONFIG_HOME', saved.XDG); });
}

test('fix-finish without a git identity throws a plain StanchError that says how to set one', async () => {
  const dir = repo({ 'package.json': '{"dependencies":{"next":"14","@supabase/supabase-js":"2"}}', 'supabase/migrations/001.sql': MIGRATION }, { git: true });
  const store = fakeStore([finding()]);
  const prepared = await prepare(dir, 'S-003', { store });
  assert.ok(prepared.ok);
  fs.appendFileSync(path.join(prepared.worktree, 'supabase/migrations/001.sql'), 'alter table public.orders enable row level security;\n');
  for (const key of ['user.name', 'user.email']) execFileSync('git', ['config', '--unset', key], { cwd: dir });
  // macOS and some Linux hosts invent a name from the login and host name. This makes git refuse to guess everywhere.
  execFileSync('git', ['config', 'user.useConfigOnly', 'true'], { cwd: dir });
  await withoutGitIdentity(async () => {
    await assert.rejects(finish(dir, 'S-003', { store }), (error: unknown) => {
      assert.ok(error instanceof StanchError);
      assert.match(error.message, /does not know who you are/);
      assert.match(error.hint ?? '', /user\.name and user\.email/);
      assert.doesNotMatch(`${error.message} ${error.hint}`, /[:;]/);
      return true;
    });
  });
  assert.equal((await store.get('S-003'))?.status, 'in_progress');
});
