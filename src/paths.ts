import { asText } from './text.js';

export const toPosix = (p: string): string => p.replace(/\\/g, '/');

/** A path as the report and the store compare it: no leading `./`, forward slashes. */
export const normalizePath = (p: unknown): string => toPosix(asText(p).replace(/^\.\//, ''));
