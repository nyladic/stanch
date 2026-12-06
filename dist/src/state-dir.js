// Everything a verdict, a re-check, a baseline or a "won't fix" decision depends on is kept here, in a per-user folder
// outside the scanned repo. The repo's own .stanch folder is output for people and the agents' shard files, never trust
// state: a repo can ship any file it likes under .stanch, so nothing read back from there can decide a verdict.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { MODES } from './config.js';
import { ERROR_CODES, StanchError } from './errors.js';
const nonEmpty = (v) => (v !== undefined && v !== '' ? v : undefined);
const refuse = (why) => { throw new StanchError(ERROR_CODES.invalidInput, `Stanch will not keep its state there: ${why}.`, 'Point STANCH_STATE_DIR at a private folder outside the project, or unset it.'); };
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
/** Owned by this user and not writable by anyone else: otherwise another user could supply the files read back as trusted. */
function privateToUser(dir) {
    if (process.platform === 'win32')
        return true;
    const st = fs.statSync(dir);
    return st.uid === uid() && (st.mode & 0o022) === 0;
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
    const root = fs.realpathSync(path.resolve(projectDir));
    const link = linkOnPath(path.resolve(base));
    if (link !== null)
        return refuse('it is, or sits below, a link');
    if (inside(path.resolve(base), root))
        return refuse('it is inside the project being checked');
    fs.mkdirSync(base, { recursive: true, mode: MODES.dir });
    const realBase = fs.realpathSync(base);
    if (inside(realBase, root))
        return refuse('it is inside the project being checked');
    if (!privateToUser(realBase))
        return refuse('it is not owned by you or other users can write to it');
    const dir = path.join(realBase, crypto.createHash('sha256').update(root).digest('hex').slice(0, 16));
    try {
        if (fs.lstatSync(dir).isSymbolicLink())
            return refuse('the project folder in it is a link');
    }
    catch { /* not there yet */ }
    fs.mkdirSync(dir, { recursive: true, mode: MODES.dir });
    try {
        fs.chmodSync(dir, MODES.dir);
    }
    catch {
        return refuse('its project folder cannot be made private');
    }
    if (process.platform !== 'win32' && (fs.statSync(dir).uid !== uid() || (fs.statSync(dir).mode & 0o077) !== 0))
        return refuse('its project folder is not private to you');
    if (fs.realpathSync(dir) !== dir || inside(fs.realpathSync(dir), root))
        return refuse('it resolves through a link');
    return dir;
}
