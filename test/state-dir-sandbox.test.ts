import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import * as stateDirModule from '../src/state-dir.js';
import { spawnSync } from 'node:child_process';
import { ROOT, BUILT, tempDirIn } from './helpers.js';

// Inside bubblewrap (a user namespace) a folder owned by a user the namespace does not map shows as the overflow user,
// "nobody" (65534). Root-owned system folders look like that. The ancestor check must accept that one case and nothing wider.
interface Ns { overflowUid?: number; uidMap?: string }
type OwnerAllowed = (st: { uid: number; mode: number }, self: number, ns: Ns, dir?: string) => boolean;
const ownerAllowed = (stateDirModule as Record<string, unknown>)['ownerAllowed'] as OwnerAllowed;
const SELF = 1000;
const SANDBOX: Ns = { overflowUid: 65534, uidMap: '      1000       1000          1\n' };
const HOST: Ns = { overflowUid: 65534, uidMap: '         0          0 4294967295\n' };

// The case table: owner, mode, namespace, literal expected answer.
const ROWS: { name: string; st: { uid: number; mode: number }; ns: Ns; want: boolean; dir?: string }[] = [
  { name: 'this user', st: { uid: SELF, mode: 0o40755 }, ns: HOST, want: true },
  { name: 'root', st: { uid: 0, mode: 0o40755 }, ns: HOST, want: true },
  { name: 'another real user, no sandbox', st: { uid: 1001, mode: 0o40755 }, ns: HOST, want: false },
  { name: 'another real user, inside the sandbox', st: { uid: 1001, mode: 0o40755 }, ns: SANDBOX, want: false },
  { name: 'nobody inside the sandbox, not writable by others', st: { uid: 65534, mode: 0o40755 }, ns: SANDBOX, want: true },
  { name: 'nobody inside the sandbox, group writable', st: { uid: 65534, mode: 0o40775 }, ns: SANDBOX, want: false },
  { name: 'nobody inside the sandbox, world writable, not sticky', st: { uid: 65534, mode: 0o40777 }, ns: SANDBOX, want: false },
  { name: 'nobody inside the sandbox, world writable and sticky (/tmp)', st: { uid: 65534, mode: 0o41777 }, ns: SANDBOX, want: true, dir: '/tmp' },
  { name: 'nobody inside the sandbox, group writable and sticky', st: { uid: 65534, mode: 0o41775 }, ns: SANDBOX, want: true, dir: '/var/tmp' },
  { name: 'nobody inside the sandbox, world writable and sticky, no folder given (fail closed)', st: { uid: 65534, mode: 0o41777 }, ns: SANDBOX, want: false },
  { name: 'nobody inside the sandbox, sticky, some other folder', st: { uid: 65534, mode: 0o41777 }, ns: SANDBOX, want: false, dir: '/home/other/tmp' },
  { name: 'nobody inside the sandbox, sticky, a folder below /tmp', st: { uid: 65534, mode: 0o41777 }, ns: SANDBOX, want: false, dir: '/tmp/x' },
  { name: 'nobody inside the sandbox, sticky, /tmp with a trailing part', st: { uid: 65534, mode: 0o41777 }, ns: SANDBOX, want: false, dir: '/tmpx' },
  { name: 'nobody inside the sandbox, not writable by others, any folder', st: { uid: 65534, mode: 0o40755 }, ns: SANDBOX, want: true, dir: '/usr' },
  { name: 'root, world writable and sticky (/tmp, no sandbox)', st: { uid: 0, mode: 0o41777 }, ns: HOST, want: true },
  { name: 'another real user, sticky and world writable', st: { uid: 1001, mode: 0o41777 }, ns: SANDBOX, want: false },
  { name: 'another real user, sticky, no sandbox', st: { uid: 1001, mode: 0o41777 }, ns: HOST, want: false },
  { name: 'nobody that the namespace maps, sticky', st: { uid: 65534, mode: 0o41777 }, ns: HOST, want: false },
  { name: 'nobody that the namespace really maps (the host nobody account)', st: { uid: 65534, mode: 0o40755 }, ns: HOST, want: false },
  { name: 'nobody with no namespace information', st: { uid: 65534, mode: 0o40755 }, ns: {}, want: false },
  { name: 'nobody, uid map unreadable', st: { uid: 65534, mode: 0o40755 }, ns: { overflowUid: 65534 }, want: false },
  { name: 'nobody, overflow id unreadable', st: { uid: 65534, mode: 0o40755 }, ns: { uidMap: SANDBOX.uidMap! }, want: false },
  { name: 'a uid that is not the overflow id and is unmapped', st: { uid: 4242, mode: 0o40755 }, ns: SANDBOX, want: false },
  { name: 'nobody, malformed uid map', st: { uid: 65534, mode: 0o40755 }, ns: { overflowUid: 65534, uidMap: 'garbage\n' }, want: false },
];
for (const row of ROWS) test(`state folder owner table: ${row.name}`, () => { assert.equal(ownerAllowed(row.st, SELF, row.ns, row.dir), row.want); });

test('state folder owner: the check the sandbox needs, and the one that must still refuse another real user, are the same function', () => {
  assert.equal(ownerAllowed({ uid: 65534, mode: 0o40755 }, SELF, SANDBOX), true);
  assert.equal(ownerAllowed({ uid: 1001, mode: 0o40755 }, SELF, SANDBOX), false);
});
test('state folder owner: the ancestor walk calls it, so there is one path', () => {
  const text = fs.readFileSync(path.join(ROOT, 'src', 'state-dir.ts'), 'utf8');
  // A call, not the declaration: the ancestor walk (ancestorUnsafe) must contain a call to ownerAllowed.
  const walk = /function ancestorUnsafe\([\s\S]*?\n}\n/.exec(text)?.[0] ?? '';
  assert.match(walk, /!ownerAllowed\(st, /);
  assert.doesNotMatch(walk.replace(/!ownerAllowed\(/g, ''), /ownerAllowed/);
  assert.equal((text.match(/(?<!function )ownerAllowed\(/g) ?? []).length, 1, 'one call site, and the declaration is not counted');
  assert.doesNotMatch(text, /st\.uid !== uid\(\) && st\.uid !== 0/);
});

// A real bubblewrap run. Inside it /tmp (root-owned, mode 1777) shows as nobody. A sticky folder cannot have its entries renamed away
// by other users, the same rule OpenSSH (safe_path in misc.c, used by sshd StrictModes) and systemd (the sticky-bit rule of its
// safe path checks, "inode_is_privileged / sticky" in fs-util) use for secure path checks. The state folder under /tmp must be accepted there.
const hasBwrap = spawnSync('bwrap', ['--version'], { stdio: 'ignore' }).status === 0;
const stickyTmp = process.platform === 'linux' && (() => { try { return (fs.statSync('/tmp').mode & 0o1000) !== 0; } catch { return false; } })();
const SNIPPET = `import(${JSON.stringify(path.join(BUILT, 'src', 'state-dir.js'))}).then((m) => { try { console.log('OK ' + m.stateDir(process.argv[1])); } catch (e) { console.log('REFUSED ' + e.message); } });`;
test('state folder in a real bubblewrap run: a sticky root-owned /tmp above it is accepted', { skip: (!hasBwrap && 'bwrap is not installed') || (!stickyTmp && '/tmp is not sticky here') }, () => {
  const dir = tempDirIn('/tmp', 'bwrap');
  try {
    const project = path.join(dir, 'project'); fs.mkdirSync(project);
    const r = spawnSync('bwrap', ['--unshare-user', '--bind', '/', '/', '--dev', '/dev', '--proc', '/proc', process.execPath, '-e', SNIPPET, project], { env: { ...process.env, STANCH_STATE_DIR: path.join(dir, 'state') }, encoding: 'utf8' });
    const out = `${r.stdout}${r.stderr}`;
    assert.match(out, /^OK /, out);
    assert.doesNotMatch(out, /another user could replace/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
