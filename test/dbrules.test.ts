import test from 'node:test';
import { STRIPE_TEST_PLACEHOLDER } from './fake-secrets.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { scan } from '../src/scan.js';
import { repo, type Raw } from './helpers.js';

const PKG = '{"dependencies":{"next":"14.0.0","@supabase/supabase-js":"2"}}';
const mig = (sql: Raw, history = false) => scan(repo({ 'package.json': PKG, 'supabase/migrations/0001.sql': sql }), { audit: false, history });
const got = (r: Raw, check: Raw) => r.scan.findings.filter((x: Raw) => x.check === check);
const NOTES = 'create table public.notes (id uuid primary key, user_id uuid, body text);\nalter table public.notes enable row level security;\n';

test('owner policy: using (true) and a role-only check on an owner-column table are high and likely', () => {
  const r = mig(`${NOTES}create policy "all read" on public.notes for select to authenticated using (true);
create policy "upd" on public.notes for update using (auth.role() = 'authenticated');
create policy "own del" on public.notes for delete using (auth.uid() = user_id);
`);
  const g = got(r, 'db.policy_owner_missing');
  assert.deepEqual(g.map((x: Raw) => x.line), [3, 4]);
  assert.ok(g.every((x: Raw) => x.severity === 'high' && x.confidence === 'likely' && x.file === 'supabase/migrations/0001.sql'));
  assert.equal(new Set(g.map((x: Raw) => x.resource)).size, 2);
});
test('owner policy safe: owner checks, wrapped uid, service role, no owner column, insert, function calls', () => {
  const r = mig(`${NOTES}create policy a on public.notes for select using (auth.uid() = user_id);
create policy b on public.notes for update using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy c on public.notes for all to service_role using (true);
create policy d on public.notes for insert with check (true);
create policy e on public.notes for delete using (is_member(user_id));
create table public.plans (id int primary key, name text);
alter table public.plans enable row level security;
create policy f on public.plans for select using (true);
`);
  assert.deepEqual(got(r, 'db.policy_owner_missing'), []);
});
test('owner columns: owner_id, author_id, created_by and profile_id all count', () => {
  for (const col of ['owner_id', 'author_id', 'created_by', 'profile_id']) {
    const r = mig(`create table public.t (id int, ${col} uuid);\nalter table public.t enable row level security;\ncreate policy p on public.t for select using (true);\n`);
    assert.equal(got(r, 'db.policy_owner_missing').length, 1, col);
  }
});

test('storage: anon or public insert, update, delete on storage.objects is high', () => {
  const r = mig(`create policy "anon up" on storage.objects for insert to anon with check (bucket_id = 'uploads');
create policy "pub del" on storage.objects for delete using (bucket_id = 'uploads');
create policy "any upd" on storage.objects for update to public using (true);
`);
  const g = got(r, 'db.storage_bucket_open_write');
  assert.deepEqual(g.map((x: Raw) => x.line), [1, 2, 3]);
  assert.ok(g.every((x: Raw) => x.severity === 'high'));
});
test('storage safe: anon read, authenticated write, uid checked write', () => {
  const r = mig(`create policy a on storage.objects for select to anon using (bucket_id = 'avatars');
create policy b on storage.objects for insert to authenticated with check (bucket_id = 'x' and auth.uid()::text = (storage.foldername(name))[1]);
create policy c on storage.objects for insert with check (bucket_id = 'x' and auth.uid() is not null);
create policy d on storage.objects for delete to service_role using (true);
`);
  assert.deepEqual(got(r, 'db.storage_bucket_open_write'), []);
});

const FN = (name: Raw, body: Raw, tail = '') => `create function public.${name}() returns void language plpgsql security definer set search_path = '' as $$ begin ${body} end $$;\n${tail}`;
test('definer: executable by authenticated or default public with no auth check is high and likely', () => {
  const r = mig(FN('wipe', 'delete from public.notes;', 'grant execute on function public.wipe() to authenticated;\n') + FN('dflt', 'delete from public.notes;'));
  const g = got(r, 'db.definer_executable');
  assert.deepEqual(g.map((x: Raw) => x.resource).sort(), ['public.dflt', 'public.wipe']);
  assert.ok(g.every((x: Raw) => x.severity === 'high' && x.confidence === 'likely'));
});
test('definer safe: auth.uid() or role check, revoked, service role only, trigger, invoker', () => {
  const r = mig([
    FN('a', 'if auth.uid() is null then raise exception \'no\'; end if; delete from public.notes;'),
    FN('b', 'if (auth.jwt() ->> \'role\') <> \'admin\' then return; end if;'),
    FN('c', 'delete from public.notes;', 'revoke execute on function public.c() from public, anon, authenticated;\ngrant execute on function public.c() to service_role;\n'),
    "create function public.t() returns trigger language plpgsql security definer set search_path = '' as $$ begin return new; end $$;\n",
    "create function public.i() returns void language sql security invoker as $$ select 1 $$;\n",
  ].join(''));
  assert.deepEqual(got(r, 'db.definer_executable'), []);
});

const KEY = 'sk_live_' + 'Zq8Xv2LmN7pRt5WyB3KdH9Jc';
const gitc = (dir: Raw, msg: Raw) => { const g = (...a: Raw[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@users.noreply.github.com', ...a], { cwd: dir, stdio: 'ignore' }); g('add', '-A'); g('commit', '-q', '-m', msg); };
test('history: a key later edited out of config, source and test fixtures is found with its commit, masked', () => {
  const dir = repo({ 'package.json': PKG, 'config/app.config.ts': `export const stripe = "${KEY}";\n`, 'lib/pay.ts': `const k = "${KEY.slice(0, -2)}ab";\n`, 'tests/fixtures/data.ts': `export const k = "${KEY.slice(0, -2)}cd";\n` }, { git: true });
  fs.writeFileSync(path.join(dir, 'config/app.config.ts'), 'export const stripe = process.env.STRIPE;\n');
  fs.writeFileSync(path.join(dir, 'lib/pay.ts'), 'const k = process.env.K;\n');
  fs.writeFileSync(path.join(dir, 'tests/fixtures/data.ts'), `export const k = "${STRIPE_TEST_PLACEHOLDER}";\n`);
  gitc(dir, 'remove keys');
  const r = scan(dir, { audit: false, history: true });
  const g = got(r, 'secrets.key_in_history');
  assert.deepEqual(g.map((x: Raw) => x.file).sort(), ['config/app.config.ts', 'lib/pay.ts', 'tests/fixtures/data.ts']);
  assert.ok(g.every((x: Raw) => /commit [0-9a-f]{7}/.test(x.title)));
  assert.ok(!JSON.stringify(r).includes('Zq8Xv2LmN7pRt5WyB3Kd'), 'no full secret anywhere');
});
