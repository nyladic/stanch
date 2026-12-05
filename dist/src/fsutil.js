// Every file Stanch writes is 0600 in a 0700 folder: created that way, and corrected when it already exists.
import fs from 'node:fs';
import path from 'node:path';
import { FILES, FIX_DIR, GITIGNORE_ALL, MODES, STANCH_DIR } from './config.js';
import { ERROR_CODES, StanchError } from './errors.js';
export const posix = process.platform !== 'win32';
/** The repository chooses what is inside .stanch, so Stanch never follows a link there. Windows has no O_NOFOLLOW, and
 * its links are refused by the lstat checks below. */
export const NOFOLLOW = process.platform === 'win32' ? 0 : fs.constants.O_NOFOLLOW;
const GUARDED = new Set([STANCH_DIR, FIX_DIR]);
const unsafePath = (shown, why) => new StanchError(ERROR_CODES.invalidInput, `${shown} ${why}, so Stanch stopped without reading or writing anything there.`, 'Delete it and run the command again. Stanch will not follow links in its own folder.');
/** `.stanch/scan.json` style text for a message, never the whole path. */
const shownPath = (parts, from, to) => parts.slice(from, to + 1).join('/');
/**
 * Throws unless every part of `file` from its .stanch folder (or .stanch-fix folder) down is a real folder or file. A part
 * that does not exist yet is fine, and so is everything below it. Paths with no such folder are not checked.
 */
export function assertPlain(file) {
    const parts = path.resolve(file).split(path.sep);
    const start = parts.findIndex((part) => GUARDED.has(part));
    if (start < 0)
        return;
    for (let k = start; k < parts.length; k++) {
        const here = parts.slice(0, k + 1).join(path.sep) || path.sep;
        let st;
        try {
            st = fs.lstatSync(here);
        }
        catch (cause) {
            if (cause instanceof Error && 'code' in cause && (cause.code === 'ENOENT' || cause.code === 'ENOTDIR'))
                return;
            throw cause;
        }
        const shown = shownPath(parts, start, k);
        if (st.isSymbolicLink())
            throw unsafePath(shown, 'is a link');
        const last = k === parts.length - 1;
        if (!last && !st.isDirectory())
            throw unsafePath(shown, 'is not a real folder');
        if (k === start && !st.isDirectory())
            throw unsafePath(shown, 'is not a real folder');
        if (last && !st.isDirectory() && !st.isFile())
            throw unsafePath(shown, 'is not a plain file');
        if (st.isFile() && st.nlink > 1)
            throw unsafePath(shown, 'has more than one hard link');
    }
}
/** Throws when .stanch under `dir`, or anything inside it, is a link or not a plain file or folder. Runs before any command reads .stanch. */
export function assertStanchTree(dir) {
    const root = path.join(path.resolve(dir), STANCH_DIR);
    assertPlain(root);
    const walk = (folder, shown) => {
        let entries;
        try {
            entries = fs.readdirSync(folder, { withFileTypes: true });
        }
        catch {
            return;
        }
        for (const entry of entries) {
            const here = `${shown}/${entry.name}`;
            if (entry.isSymbolicLink())
                throw unsafePath(here, 'is a link');
            if (entry.isDirectory())
                walk(path.join(folder, entry.name), here);
            else if (!entry.isFile())
                throw unsafePath(here, 'is not a plain file');
            else
                assertPlain(path.join(folder, entry.name));
        }
    };
    walk(root, STANCH_DIR);
}
/** Create or replace a private file without following a link at its name. */
function writeNoFollow(file, data, flags) {
    assertPlain(file);
    const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | NOFOLLOW | flags, MODES.file);
    try {
        fs.writeFileSync(fd, data);
        if (posix)
            try {
                fs.fchmodSync(fd, MODES.file);
            }
            catch { /* not ours */ }
    }
    finally {
        fs.closeSync(fd);
    }
}
/** Append one record to a private file without following a link at its name. */
export function appendPrivate(file, text) { writeNoFollow(file, text, fs.constants.O_APPEND); }
export function privateDir(dir) {
    assertPlain(dir);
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
    assertPlain(f);
    try {
        if (fs.readFileSync(f, 'utf8') === GITIGNORE_ALL)
            return;
    }
    catch { /* write it */ }
    try {
        writeNoFollow(f, GITIGNORE_ALL, fs.constants.O_TRUNC);
    }
    catch (cause) {
        if (cause instanceof StanchError)
            throw cause; /* read-only folder */
    }
}
export function privateFile(file, data) {
    writeNoFollow(file, data, fs.constants.O_TRUNC);
}
/** Tighten a folder and everything under it, including files that agents wrote with the umask. */
export function harden(dir) {
    assertPlain(dir);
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
/** Create a file that must not exist yet, so a link or a file planted at the name is never opened. */
function openFresh(file) {
    const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | NOFOLLOW;
    try {
        return fs.openSync(file, flags, MODES.file);
    }
    catch (cause) {
        if (!(cause instanceof Error && 'code' in cause && cause.code === 'EEXIST'))
            throw cause;
        fs.unlinkSync(file); // our own leftover from a crashed run, or a planted name: unlink removes a link without following it
        return fs.openSync(file, flags, MODES.file);
    }
}
/** Write via a temp file and a rename, so a reader never sees half a file. `beforeRename` lets a test crash between the two. */
export function writeAtomic(file, text, beforeRename) {
    assertPlain(file);
    const tmp = `${file}.${process.pid}.tmp`;
    const fd = openFresh(tmp);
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
    assertPlain(file);
    return JSON.parse(fs.readFileSync(file, 'utf8'));
}
export function writeJsonFile(file, value) {
    privateFile(file, JSON.stringify(value, null, 2) + '\n');
}
