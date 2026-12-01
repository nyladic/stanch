export const collapse = (s) => asText(s).replace(/\s+/g, ' ').trim();
/**
 * Text of a value that may be absent or not a string. Objects become JSON rather than "[object Object]", so a secret
 * inside one is still visible to the maskers.
 */
export function asText(v) {
    if (typeof v === 'string')
        return v;
    if (v === null || v === undefined)
        return '';
    if (typeof v === 'object')
        return JSON.stringify(v);
    if (typeof v === 'number' || typeof v === 'boolean' || typeof v === 'bigint')
        return String(v);
    return '';
}
/** The message of anything that was thrown. */
export const errorMessage = (e) => (e instanceof Error ? e.message : asText(e));
/** `file:line` for a claim's evidence entry. Entries come from an agent and are only known to be list items. */
export function codeRef(e) {
    if (typeof e !== 'object' || e === null)
        return '?:?';
    const ref = e;
    return `${asText(ref.file) || '?'}:${asText(ref.line) || '?'}`;
}
/** Group `group` of a match that is known to have taken part, or '' under noUncheckedIndexedAccess. */
export const captured = (match, group) => match[group] ?? '';
/** A string that is not empty: an empty option or variable counts as unset. */
export const emptyToUndefined = (value) => (value === '' ? undefined : value);
/** The code or message of a failed system call, for a plain failure note. */
export function errorDetail(error) {
    if (typeof error === 'object' && error !== null && 'code' in error && typeof error.code === 'string')
        return error.code;
    return error instanceof Error ? error.message : 'unknown error';
}
/** Text with Windows line endings turned into Unix ones, so every reader can split and match on \n alone. */
export const withUnixLineEndings = (text) => text.replace(/\r\n/g, '\n');
/** Text with every regular expression special character escaped, so it matches only itself. */
export const escapeRegExp = (text) => text.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
/** A pattern for `name` as a whole identifier, not part of a longer name or a property access. */
export const identifierPattern = (name) => new RegExp(`(?<![\\w$.])${escapeRegExp(name)}(?![\\w$])`);
