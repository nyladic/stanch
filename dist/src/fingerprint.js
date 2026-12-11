import crypto from 'node:crypto';
import { readInside } from './fsutil.js';
import { inputPaths } from './context.js';
/** Git blob id of a buffer (same as `git hash-object`). */
export function blobHash(buf) {
    return crypto.createHash('sha1').update(`blob ${buf.length}\0`).update(buf).digest('hex');
}
/**
 * sha256 over the sorted `path NUL blobhash` lines of every input a scan may read: tracked files and untracked
 * files that are not ignored (or the folder walk outside git), hashing working-tree content. Stanch's own `.stanch`
 * folder, `.git` and `node_modules` are not inputs. Files that no longer exist are skipped.
 */
export function computeFingerprint(root) {
    const lines = [];
    for (const rel of inputPaths(root).paths) {
        let buf;
        try {
            buf = readInside(root, rel);
        }
        catch {
            continue;
        }
        lines.push(`${rel}\0${blobHash(buf)}`);
    }
    lines.sort();
    return crypto.createHash('sha256').update(lines.join('\n')).digest('hex');
}
