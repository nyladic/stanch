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
const inside = (child, parent) => { const rel = path.relative(parent, child); return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel)); };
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
    fs.mkdirSync(base, { recursive: true, mode: MODES.dir });
    const realBase = fs.realpathSync(base);
    if (inside(realBase, root))
        return refuse('it is inside the project being checked');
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
    catch { /* not ours */ }
    if (fs.realpathSync(dir) !== dir || inside(fs.realpathSync(dir), root))
        return refuse('it resolves through a link');
    return dir;
}
