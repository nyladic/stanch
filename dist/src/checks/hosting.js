// Readers shared by the checks that look at hosting configuration (vercel.json, netlify.toml, nginx).
import { StanchError } from '../errors.js';
import { isRecord, parseJson } from '../parse.js';
const LINE_COMMENT = /^\s*(?:\/\/|#).*$/;
/** A whole-line comment becomes an empty line. Trailing comments stay. */
export const withoutCommentLine = (line) => line.replace(LINE_COMMENT, '');
const asList = (value) => (Array.isArray(value) ? value : []);
function headerValueText(value) {
    if (typeof value === 'string')
        return value;
    return typeof value === 'number' || typeof value === 'boolean' ? String(value) : '';
}
function readHeader(raw) {
    if (!isRecord(raw) || typeof raw['key'] !== 'string')
        return null;
    return { key: raw['key'], value: headerValueText(raw['value']) };
}
function readGroup(raw) {
    if (!isRecord(raw))
        return null;
    const source = raw['source'];
    const headers = asList(raw['headers']).map(readHeader).filter((header) => header !== null);
    return { source: typeof source === 'string' ? source : undefined, headers };
}
/**
 * The `headers` rules of a vercel.json or now.json. A file that is not valid JSON has no rules to read, and the
 * scan reports invalid JSON elsewhere, so this returns an empty list instead of failing the whole check.
 */
export function readHostingHeaders(text) {
    let json;
    try {
        json = parseJson(text);
    }
    catch (error) {
        if (error instanceof StanchError)
            return [];
        throw error;
    }
    if (!isRecord(json))
        return [];
    return asList(json['headers']).map(readGroup).filter((group) => group !== null);
}
