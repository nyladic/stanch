import { asText } from './text.js';
export const toPosix = (p) => p.replace(/\\/g, '/');
/** A path as the report and the store compare it: no leading `./`, forward slashes. */
export const normalizePath = (p) => toPosix(asText(p).replace(/^\.\//, ''));
