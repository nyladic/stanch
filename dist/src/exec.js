// Where a tool Stanch starts comes from. The scanned repository is untrusted, so a bare name such as `npm` must never
// mean a file inside it. On Windows a child process looks in its own working directory before PATH, and a PATH entry
// that is empty or relative means the current folder. Every tool is therefore found here, from PATH, and started by its
// full path.
import fs from 'node:fs';
import path from 'node:path';
import { readEnv } from './env.js';
const DEFAULT_PATHEXT = '.COM;.EXE;.BAT;.CMD';
function isRunnableFile(file, platform) {
    try {
        if (!fs.statSync(file).isFile())
            return false;
        if (platform !== 'win32')
            fs.accessSync(file, fs.constants.X_OK);
        return true;
    }
    catch {
        return false;
    }
}
function realOrSame(dir) {
    try {
        return fs.realpathSync.native(dir);
    }
    catch {
        return dir;
    }
}
/** Whether `dir` is `root` or inside it, by real path, so a link into the repository does not hide it. */
function isInside(dir, root, flavor, fold) {
    const spell = (p) => (fold ? p.toLowerCase() : p);
    const rel = flavor.relative(spell(root), spell(dir));
    // By path component: a folder named `..tools` is inside, only a first component of exactly `..` leaves the root.
    const first = rel.split(/[\\/]/)[0];
    return rel === '' || (first !== '..' && !flavor.isAbsolute(rel));
}
/**
 * The full path of a tool, or null when PATH has none. `name` with a folder part is the user's own choice and is returned
 * as an absolute path from the current folder. A bare name is looked up only in absolute PATH entries that are not inside
 * `root`, the project being scanned.
 */
export function findTool(name, root, options = {}) {
    const platform = options.platform ?? process.platform;
    const win = platform === 'win32';
    const flavor = win ? path.win32 : path.posix;
    if (name.includes('/') || (win && name.includes('\\')))
        return flavor.resolve(name);
    const pathEnv = options.pathEnv ?? readEnv('PATH') ?? '';
    const exts = win ? (options.pathExt ?? readEnv('PATHEXT') ?? DEFAULT_PATHEXT).split(';').filter(Boolean) : [''];
    const hasExt = win && flavor.extname(name) !== '';
    const names = win && !hasExt ? exts.map((ext) => name + ext) : [name];
    const isFile = options.isFile ?? ((file) => isRunnableFile(file, platform));
    const real = options.real ?? realOrSame;
    const realRoots = [root].flat().map((r) => real(flavor.resolve(r)));
    for (const dir of pathEnv.split(win ? ';' : ':')) {
        const trimmed = win ? dir.replace(/^"|"$/g, '') : dir;
        if (trimmed === '' || !flavor.isAbsolute(trimmed))
            continue;
        if (realRoots.some((r) => isInside(real(trimmed), r, flavor, win)))
            continue;
        for (const candidate of names) {
            const full = flavor.join(trimmed, candidate);
            // The program's own final target must be outside too: a link in a trusted folder may point into the repository.
            if (isFile(full) && !realRoots.some((r) => isInside(real(full), r, flavor, win)))
                return full;
        }
    }
    return null;
}
/** The name PATH has in this environment: Windows spells it as it likes, and a second spelling would shadow ours. */
export function pathKey() {
    return Object.keys(process.env).find((key) => key.toUpperCase() === 'PATH') ?? 'PATH';
}
/**
 * A PATH for a child process: the folder of the running node first, so `#!/usr/bin/env node` finds that node, then only
 * the absolute PATH entries that are not inside `root`. Nothing the repository planted can be found through it.
 */
export function trustedPath(root, options = {}) {
    const platform = options.platform ?? process.platform;
    const win = platform === 'win32';
    const flavor = win ? path.win32 : path.posix;
    const real = options.real ?? realOrSame;
    const realRoots = [root].flat().map((r) => real(flavor.resolve(r)));
    const execDir = flavor.dirname(options.execPath ?? process.execPath);
    const entries = [execDir, ...(options.pathEnv ?? readEnv('PATH') ?? '').split(win ? ';' : ':')]
        .map((dir) => (win ? dir.replace(/^"|"$/g, '') : dir))
        .filter((dir) => dir !== '' && flavor.isAbsolute(dir) && !realRoots.some((r) => isInside(real(dir), r, flavor, win)));
    return [...new Set(entries)].join(win ? ';' : ':');
}
export function npmLauncher(found, options = {}) {
    if (found === null)
        return { reason: 'npm was not found on PATH' };
    const platform = options.platform ?? process.platform;
    if (platform !== 'win32' || !/\.(?:cmd|bat)$/i.test(found))
        return { file: found, prefix: [] };
    const exists = options.exists ?? fs.existsSync;
    const cli = path.win32.join(path.win32.dirname(found), 'node_modules', 'npm', 'bin', 'npm-cli.js');
    if (!exists(cli))
        return { reason: 'npm is a .cmd file and its npm-cli.js was not found next to it' };
    return { file: options.execPath ?? process.execPath, prefix: [cli] };
}
