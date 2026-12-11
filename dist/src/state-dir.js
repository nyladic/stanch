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
const nonEmpty = (v) => (v !== undefined && v !== '' ? v : undefined);
const refuse = (why) => { throw new StanchError(ERROR_CODES.invalidInput, `Stanch will not keep its state there, because ${why}.`, 'Point STANCH_STATE_DIR at a private folder outside the project, or unset it.'); };
/** True when child is parent or below it. `..` must be a whole path component: a child named `..state` is inside. */
export const inside = (child, parent) => { const rel = path.relative(parent, child); return rel === '' || (rel.split(path.sep)[0] !== '..' && !path.isAbsolute(rel)); };
const uid = () => (process.platform === 'win32' ? undefined : process.getuid?.());
/** A link anywhere on the way to the state folder is refused, except one root owns (/tmp or /var on some systems), which only an administrator can plant. */
function linkOnPath(abs) {
    let cur = path.parse(abs).root;
    for (const part of path.relative(cur, abs).split(path.sep).filter(Boolean)) {
        cur = path.join(cur, part);
        let st;
        try {
            st = fs.lstatSync(cur);
        }
        catch {
            return null;
        }
        if (st.isSymbolicLink() && !(process.platform !== 'win32' && st.uid === 0))
            return cur;
    }
    return null;
}
/** Write permission for everyone. Group write is allowed: Ubuntu and others give each user a group of their own and make folders group-writable by default. */
const OTHERS_WRITE = 0o002;
/** Owned by this user and not writable by everyone: otherwise another user could supply the files read back as trusted. */
function privateToUser(dir) {
    if (process.platform === 'win32')
        return true;
    const st = fs.statSync(dir);
    return st.uid === uid() && (st.mode & OTHERS_WRITE) === 0;
}
/** Another user who can write to a folder on the way to the state folder can rename it away and put their own in its place, unless the folder is sticky. Root and this user are the only trusted owners. */
function ancestorUnsafe(abs) {
    if (process.platform === 'win32')
        return null;
    let cur = path.dirname(abs);
    for (;;) {
        const st = fs.statSync(cur);
        if ((st.uid !== uid() && st.uid !== 0) || ((st.mode & OTHERS_WRITE) !== 0 && (st.mode & 0o1000) === 0))
            return cur;
        const up = path.dirname(cur);
        if (up === cur)
            return null;
        cur = up;
    }
}
/** A path as the file system spells it, also when its last parts do not exist yet. Windows may hand out a short name such as RUNNER~1, which would not match the long one. */
function realSpelling(abs) {
    try {
        return canonicalPath(abs);
    }
    catch {
        const up = path.dirname(abs);
        return up === abs ? abs : path.join(realSpelling(up), path.basename(abs));
    }
}
/** Windows has no mode bits to read here, so the folder must sit in this user's profile, whose access list is the user's by default. */
export function windowsLocationOk(realBase, profiles) {
    const norm = (p) => path.win32.resolve(p).toLowerCase();
    return profiles.some((p) => p !== undefined && p !== '' && path.win32.relative(norm(p), norm(realBase)).split('\\')[0] !== '..' && !path.win32.isAbsolute(path.win32.relative(norm(p), norm(realBase))));
}
function stateBase() {
    const set = nonEmpty(process.env['STANCH_STATE_DIR']);
    if (set !== undefined)
        return set;
    const base = nonEmpty(process.env['XDG_STATE_HOME']) ?? (process.platform === 'win32' ? nonEmpty(process.env['LOCALAPPDATA']) : undefined) ?? path.join(os.homedir(), '.local', 'state');
    return path.join(base, 'stanch');
}
/** The trusted state folder of one project: <base>/<hash of the project's real path>, created 0700. Refused when the base is relative, resolves inside the project, or the folder is a link. */
export function stateDir(projectDir) {
    const base = stateBase();
    if (!path.isAbsolute(base))
        return refuse('the state folder must be an absolute path');
    const root = canonicalPath(projectDir);
    const link = linkOnPath(path.resolve(base));
    if (link !== null)
        return refuse('it is, or sits below, a link');
    if (inside(realSpelling(path.resolve(base)), root))
        return refuse('it is inside the project being checked');
    fs.mkdirSync(base, { recursive: true, mode: MODES.dir });
    const realBase = canonicalPath(base);
    if (inside(realBase, root))
        return refuse('it is inside the project being checked');
    if (process.platform === 'win32' && !windowsLocationOk(realBase, [os.homedir(), process.env['LOCALAPPDATA']].flatMap((p) => (p === undefined || p === '' ? [] : [realSpelling(path.resolve(p))]))))
        return refuse('on Windows it must be inside your user profile, where only you have access');
    const unsafe = ancestorUnsafe(realBase);
    if (unsafe !== null)
        return refuse(`another user could replace the folder ${path.basename(unsafe) || unsafe} above it`);
    if (!privateToUser(realBase))
        return refuse('it is not owned by you or other users can write to it');
    const dir = path.join(realBase, crypto.createHash('sha256').update(root).digest('hex').slice(0, 16));
    if (fs.lstatSync(dir, { throwIfNoEntry: false })?.isSymbolicLink())
        return refuse('the project folder in it is a link');
    fs.mkdirSync(dir, { recursive: true, mode: MODES.dir });
    try {
        fs.chmodSync(dir, MODES.dir);
    }
    catch {
        return refuse('its project folder cannot be made private');
    }
    if (process.platform !== 'win32' && (fs.statSync(dir).uid !== uid() || (fs.statSync(dir).mode & 0o077) !== 0))
        return refuse('its project folder is not private to you');
    if (canonicalPath(dir) !== dir || inside(canonicalPath(dir), root))
        return refuse('it resolves through a link');
    return dir;
}
