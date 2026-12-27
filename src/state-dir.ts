// Everything a verdict, a re-check, a baseline or a "won't fix" decision depends on is kept here, in a per-user folder
// outside the scanned repo. The repo's own .stanch folder is output for people and the agents' shard files, never trust
// state: a repo can ship any file it likes under .stanch, so nothing read back from there can decide a verdict.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { MODES } from './config.js';
import { ERROR_CODES, StanchError } from './errors.js';
import { canonicalPath } from './paths.js';

const nonEmpty = (v: string | undefined): string | undefined => (v !== undefined && v !== '' ? v : undefined);
const refuse = (why: string): never => { throw new StanchError(ERROR_CODES.invalidInput, `Stanch will not keep its state there, because ${why}.`, 'Point STANCH_STATE_DIR at a private folder outside the project, or unset it.'); };
/** True when child is parent or below it. `..` must be a whole path component: a child named `..state` is inside. */
export const inside = (child: string, parent: string): boolean => { const rel = path.relative(parent, child); return rel === '' || (rel.split(path.sep)[0] !== '..' && !path.isAbsolute(rel)); };
const uid = (): number | undefined => (process.platform === 'win32' ? undefined : process.getuid?.());
/** A link anywhere on the way to the state folder is refused, except one root owns (/tmp or /var on some systems), which only an administrator can plant. */
function linkOnPath(abs: string): string | null {
  let cur = path.parse(abs).root;
  for (const part of path.relative(cur, abs).split(path.sep).filter(Boolean)) {
    cur = path.join(cur, part);
    let st: fs.Stats;
    try { st = fs.lstatSync(cur); } catch { return null; }
    if (st.isSymbolicLink() && !(process.platform !== 'win32' && st.uid === 0)) return cur;
  }
  return null;
}
/** Write permission for everyone. Group write is allowed: Ubuntu and others give each user a group of their own and make folders group-writable by default. */
const OTHERS_WRITE = 0o002;
/** Owned by this user and not writable by everyone: otherwise another user could supply the files read back as trusted. */
function privateToUser(dir: string): boolean {
  if (process.platform === 'win32') return true;
  const st = fs.statSync(dir);
  return st.uid === uid() && (st.mode & OTHERS_WRITE) === 0;
}

/** What the kernel says about user ids here: the id it shows for an owner it cannot map, and the ranges this process can see. Empty when unreadable, which refuses. */
export interface UserNamespace { overflowUid?: number; uidMap?: string }
function readText(file: string): string | undefined { try { return fs.readFileSync(file, 'utf8'); } catch { return undefined; } }
function namespaceInfo(): UserNamespace {
  if (process.platform !== 'linux') return {};
  const overflow = Number(readText('/proc/sys/kernel/overflowuid')?.trim());
  const info: UserNamespace = {};
  if (Number.isInteger(overflow)) info.overflowUid = overflow;
  const map = readText('/proc/self/uid_map');
  if (map !== undefined) info.uidMap = map;
  return info;
}
/** True when the uid map (lines of `inside outside count`) shows this id as one of its own. A line that does not parse makes the whole map unreadable (undefined). */
function mapsUid(uidMap: string, id: number): boolean | undefined {
  let mapped = false;
  for (const line of uidMap.split('\n').filter((l) => l.trim() !== '')) {
    const parts = line.trim().split(/\s+/).map(Number);
    if (parts.length !== 3 || parts.some((n) => !Number.isInteger(n) || n < 0)) return undefined;
    const [inside = 0, , count = 0] = parts;
    if (id >= inside && id < inside + count) mapped = true;
  }
  return mapped;
}
/** The sticky bit: only a folder's owner or the entry's owner can rename or remove an entry, so others cannot swap the folder below it. OpenSSH (safe_path in misc.c, behind sshd StrictModes) and systemd (its safe path checks) treat a sticky world-writable folder as a safe ancestor for the same reason. */
const STICKY = 0o1000;

/**
 * Who may own a folder on the way to the state folder: this user, root, or, inside a sandbox (bubblewrap, a user namespace), the
 * overflow user "nobody" that every owner the sandbox cannot map shows as, root-owned system folders included. The sandbox cannot say
 * which unmapped owner it is, so that case is accepted only when the id really is the unmapped overflow id (never a mapped account such as the host's own nobody)
 * and the folder cannot be written by group or others, unless it is the top-level /tmp or /var/tmp with the sticky bit (mode 1777), whose entries other users cannot rename. The state folder and its project folder still must be this user's.
 */
export function ownerAllowed(st: { uid: number; mode: number }, self: number | undefined, ns: UserNamespace, dir?: string): boolean {
  if (st.uid === self || st.uid === 0) return true;
  if (ns.overflowUid === undefined || ns.uidMap === undefined || st.uid !== ns.overflowUid) return false;
  if (mapsUid(ns.uidMap, st.uid) !== false) return false;
  if ((st.mode & 0o022) === 0) return true;
  // A group or world writable folder owned by an unmapped user is the standard sticky tmp only at these two places. The owner of any other sticky folder can still rename what is in it.
  return (st.mode & STICKY) !== 0 && dir !== undefined && STICKY_TMP.has(dir);
}
const STICKY_TMP: ReadonlySet<string> = new Set(['/tmp', '/var/tmp']);

/** Another user who can write to a folder on the way to the state folder can rename it away and put their own in its place, unless the folder is sticky. Root and this user are the only trusted owners. */
function ancestorUnsafe(abs: string): string | null {
  if (process.platform === 'win32') return null;
  let cur = path.dirname(abs);
  for (;;) {
    const st = fs.statSync(cur);
    if (!ownerAllowed(st, uid(), namespaceInfo(), cur) || ((st.mode & OTHERS_WRITE) !== 0 && (st.mode & STICKY) === 0)) return cur;
    const up = path.dirname(cur);
    if (up === cur) return null;
    cur = up;
  }
}
/** A path as the file system spells it, also when its last parts do not exist yet. Windows may hand out a short name such as RUNNER~1, which would not match the long one. */
function realSpelling(abs: string): string {
  try { return canonicalPath(abs); } catch {
    const up = path.dirname(abs);
    return up === abs ? abs : path.join(realSpelling(up), path.basename(abs));
  }
}
/** Windows has no mode bits to read here, so the folder must sit in this user's profile, whose access list is the user's by default. */
export function windowsLocationOk(realBase: string, profiles: readonly (string | undefined)[]): boolean {
  const norm = (p: string): string => path.win32.resolve(p).toLowerCase();
  return profiles.some((p) => p !== undefined && p !== '' && path.win32.relative(norm(p), norm(realBase)).split('\\')[0] !== '..' && !path.win32.isAbsolute(path.win32.relative(norm(p), norm(realBase))));
}

function stateBase(): string {
  const set = nonEmpty(process.env['STANCH_STATE_DIR']);
  if (set !== undefined) return set;
  const base = nonEmpty(process.env['XDG_STATE_HOME']) ?? (process.platform === 'win32' ? nonEmpty(process.env['LOCALAPPDATA']) : undefined) ?? path.join(os.homedir(), '.local', 'state');
  return path.join(base, 'stanch');
}

/** The trusted state folder of one project: <base>/<hash of the project's real path>, created 0700. Refused when the base is relative, resolves inside the project, or the folder is a link. */
export function stateDir(projectDir: string): string {
  const base = stateBase();
  if (!path.isAbsolute(base)) return refuse('the state folder must be an absolute path');
  const root = canonicalPath(projectDir);
  const link = linkOnPath(path.resolve(base));
  if (link !== null) return refuse('it is, or sits below, a link');
  if (inside(realSpelling(path.resolve(base)), root)) return refuse('it is inside the project being checked');
  fs.mkdirSync(base, { recursive: true, mode: MODES.dir });
  const realBase = canonicalPath(base);
  if (inside(realBase, root)) return refuse('it is inside the project being checked');
  if (process.platform === 'win32' && !windowsLocationOk(realBase, [os.homedir(), process.env['LOCALAPPDATA']].flatMap((p) => (p === undefined || p === '' ? [] : [realSpelling(path.resolve(p))])))) return refuse('on Windows it must be inside your user profile, where only you have access');
  const unsafe = ancestorUnsafe(realBase);
  if (unsafe !== null) return refuse(`another user could replace the folder ${path.basename(unsafe) || unsafe} above it`);
  if (!privateToUser(realBase)) return refuse('it is not owned by you or other users can write to it');
  const dir = path.join(realBase, crypto.createHash('sha256').update(root).digest('hex').slice(0, 16));
  if (fs.lstatSync(dir, { throwIfNoEntry: false })?.isSymbolicLink()) return refuse('the project folder in it is a link');
  fs.mkdirSync(dir, { recursive: true, mode: MODES.dir });
  try { fs.chmodSync(dir, MODES.dir); } catch { return refuse('its project folder cannot be made private'); }
  if (process.platform !== 'win32' && (fs.statSync(dir).uid !== uid() || (fs.statSync(dir).mode & 0o077) !== 0)) return refuse('its project folder is not private to you');
  if (canonicalPath(dir) !== dir || inside(canonicalPath(dir), root)) return refuse('it resolves through a link');
  return dir;
}
