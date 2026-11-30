// Every file Stanch writes is 0600 in a 0700 folder: created that way, and corrected when it already exists.
import fs from 'node:fs';
import path from 'node:path';
import { FILES, GITIGNORE_ALL, MODES, STANCH_DIR } from './config.js';
export const posix = process.platform !== 'win32';
export function privateDir(dir) {
    fs.mkdirSync(dir, { recursive: true, mode: MODES.dir });
    if (posix)
        try {
            fs.chmodSync(dir, MODES.dir);
        }
        catch { /* not ours */ }
    if (path.basename(dir) === STANCH_DIR)
        ignoreAll(dir);
}
/** .stanch/.gitignore holds `*`, so nothing in .stanch can be committed, even by `git add -A`. */
export function ignoreAll(dir) {
    const f = path.join(dir, FILES.gitignore);
    try {
        if (fs.readFileSync(f, 'utf8') === GITIGNORE_ALL)
            return;
    }
    catch { /* write it */ }
    try {
        fs.writeFileSync(f, GITIGNORE_ALL, { mode: MODES.file });
    }
    catch { /* read-only folder */ }
}
export function privateFile(file, data) {
    fs.writeFileSync(file, data, { mode: MODES.file });
    if (posix)
        try {
            fs.chmodSync(file, MODES.file);
        }
        catch { /* not ours */ }
}
/** Tighten a folder and everything under it, including files that agents wrote with the umask. */
export function harden(dir) {
    if (!posix)
        return;
    try {
        fs.chmodSync(dir, MODES.dir);
    }
    catch {
        return;
    }
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, e.name);
        if (e.isSymbolicLink())
            continue;
        if (e.isDirectory())
            harden(p);
        else
            try {
                fs.chmodSync(p, MODES.file);
            }
            catch { /* gone */ }
    }
}
/** Write via a temp file and a rename, so a reader never sees half a file. `beforeRename` lets a test crash between the two. */
export function writeAtomic(file, text, beforeRename) {
    const tmp = `${file}.${process.pid}.tmp`;
    const fd = fs.openSync(tmp, 'w', MODES.file);
    try {
        fs.writeSync(fd, text);
        fs.fsyncSync(fd);
    }
    finally {
        fs.closeSync(fd);
    }
    beforeRename?.();
    fs.renameSync(tmp, file);
    try {
        const d = fs.openSync(path.dirname(file), 'r');
        try {
            fs.fsyncSync(d);
        }
        finally {
            fs.closeSync(d);
        }
    }
    catch { /* best effort */ }
}
/** Parse a JSON file. Throws when it is missing or invalid. The result is unchecked: pass it to a parser in parse.ts. */
export function readJsonFile(file) {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
}
export function writeJsonFile(file, value) {
    privateFile(file, JSON.stringify(value, null, 2) + '\n');
}
