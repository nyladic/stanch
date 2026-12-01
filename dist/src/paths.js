import fs from 'node:fs';
import path from 'node:path';
import { asText } from './text.js';
export const toPosix = (p) => p.replace(/\\/g, '/');
/** A path as the report and the store compare it: no leading `./`, forward slashes. */
export const normalizePath = (p) => toPosix(asText(p).replace(/^\.\//, ''));
/**
 * The real folder behind a path, as the file system spells it. Uses the native call so a Windows 8.3 short name
 * such as RUNNER~1 becomes the long name git prints. Throws when the path does not exist.
 */
export const canonicalPath = (p) => fs.realpathSync.native(path.resolve(p));
/** Whether two paths name the same place by spelling alone: separators, trailing slashes and, on Windows, letter case. */
export function isSamePath(a, b, flavor = path) {
    const spell = (p) => (flavor.sep === '\\' ? flavor.resolve(p).toLowerCase() : flavor.resolve(p));
    return spell(a) === spell(b);
}
