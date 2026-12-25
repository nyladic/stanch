import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import * as stateDirModule from '../src/state-dir.js';
import { ROOT } from './helpers.js';

// Inside bubblewrap (a user namespace) a folder owned by a user the namespace does not map shows as the overflow user,
// "nobody" (65534). Root-owned system folders look like that. The ancestor check must accept that one case and nothing wider.
interface Ns { overflowUid?: number; uidMap?: string }
type OwnerAllowed = (st: { uid: number; mode: number }, self: number, ns: Ns) => boolean;
const ownerAllowed = (stateDirModule as Record<string, unknown>)['ownerAllowed'] as OwnerAllowed;
const SELF = 1000;
const SANDBOX: Ns = { overflowUid: 65534, uidMap: '      1000       1000          1\n' };
const HOST: Ns = { overflowUid: 65534, uidMap: '         0          0 4294967295\n' };

// The case table: owner, mode, namespace, literal expected answer.
const ROWS: { name: string; st: { uid: number; mode: number }; ns: Ns; want: boolean }[] = [
  { name: 'this user', st: { uid: SELF, mode: 0o40755 }, ns: HOST, want: true },
  { name: 'root', st: { uid: 0, mode: 0o40755 }, ns: HOST, want: true },
  { name: 'another real user, no sandbox', st: { uid: 1001, mode: 0o40755 }, ns: HOST, want: false },
  { name: 'another real user, inside the sandbox', st: { uid: 1001, mode: 0o40755 }, ns: SANDBOX, want: false },
  { name: 'nobody inside the sandbox, not writable by others', st: { uid: 65534, mode: 0o40755 }, ns: SANDBOX, want: true },
  { name: 'nobody inside the sandbox, group writable', st: { uid: 65534, mode: 0o40775 }, ns: SANDBOX, want: false },
  { name: 'nobody inside the sandbox, world writable', st: { uid: 65534, mode: 0o41777 }, ns: SANDBOX, want: false },
  { name: 'nobody that the namespace really maps (the host nobody account)', st: { uid: 65534, mode: 0o40755 }, ns: HOST, want: false },
  { name: 'nobody with no namespace information', st: { uid: 65534, mode: 0o40755 }, ns: {}, want: false },
  { name: 'nobody, uid map unreadable', st: { uid: 65534, mode: 0o40755 }, ns: { overflowUid: 65534 }, want: false },
  { name: 'nobody, overflow id unreadable', st: { uid: 65534, mode: 0o40755 }, ns: { uidMap: SANDBOX.uidMap! }, want: false },
  { name: 'a uid that is not the overflow id and is unmapped', st: { uid: 4242, mode: 0o40755 }, ns: SANDBOX, want: false },
  { name: 'nobody, malformed uid map', st: { uid: 65534, mode: 0o40755 }, ns: { overflowUid: 65534, uidMap: 'garbage\n' }, want: false },
];
for (const row of ROWS) test(`state folder owner table: ${row.name}`, () => { assert.equal(ownerAllowed(row.st, SELF, row.ns), row.want); });

test('state folder owner: the check the sandbox needs, and the one that must still refuse another real user, are the same function', () => {
  assert.equal(ownerAllowed({ uid: 65534, mode: 0o40755 }, SELF, SANDBOX), true);
  assert.equal(ownerAllowed({ uid: 1001, mode: 0o40755 }, SELF, SANDBOX), false);
});
test('state folder owner: the ancestor walk calls it, so there is one path', () => {
  const text = fs.readFileSync(path.join(ROOT, 'src', 'state-dir.ts'), 'utf8');
  assert.match(text, /ownerAllowed\(/);
  assert.doesNotMatch(text, /st\.uid !== uid\(\) && st\.uid !== 0/);
});
