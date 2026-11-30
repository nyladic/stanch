import { DOLLAR_TAG_WINDOW } from '../config.js';
// Text helpers for reading SQL migrations: splitting statements, quoted names and balanced parentheses.
const DOLLAR_QUOTE = /^\$[A-Za-z_]*\$/;
const SQL_PARSE_DEFAULT_SCHEMA = 'public';
const countNewlines = (text) => (text.match(/\n/g) ?? []).length;
/** Where a quoted string that starts at `from` ends, and how many lines it spans. Doubled quotes are escapes. */
function endOfQuote(text, from, quote) {
    let end = from + 1;
    let lines = 0;
    while (end < text.length) {
        if (text[end] === quote) {
            if (text[end + 1] !== quote)
                break;
            end += 2;
            continue;
        }
        if (text[end] === '\n')
            lines++;
        end++;
    }
    return { end, lines };
}
/** The comment, quoted text or $$ body that starts at `i`, or null when plain SQL starts there. */
function spanAt(text, i) {
    const c = text.charAt(i);
    const two = text.slice(i, i + 2);
    if (two === '--') {
        const newline = text.indexOf('\n', i);
        return { end: newline < 0 ? text.length : newline, lines: 0, kept: '', isComment: true };
    }
    if (two === '/*') {
        const close = text.indexOf('*/', i + 2);
        const end = close < 0 ? text.length : close + 2;
        return { end, lines: countNewlines(text.slice(i, end)), kept: ' ', isComment: true };
    }
    if (c === "'" || c === '"') {
        const quoted = endOfQuote(text, i, c);
        return { end: quoted.end + 1, lines: quoted.lines, kept: text.slice(i, quoted.end + 1).replace(/\n/g, ' '), isComment: false };
    }
    const tag = c === '$' ? DOLLAR_QUOTE.exec(text.slice(i, i + DOLLAR_TAG_WINDOW)) : null;
    if (!tag)
        return null;
    const close = text.indexOf(tag[0], i + tag[0].length);
    const end = close < 0 ? text.length : close + tag[0].length;
    return { end, lines: countNewlines(text.slice(i, end)), kept: text.slice(i, end).replace(/\n/g, ' '), isComment: false };
}
/** Split SQL into statements with comments blanked; keeps quotes and $$ bodies intact. */
export function statements(text) {
    const out = [];
    let current = '';
    let line = 1;
    let start = 0;
    let i = 0;
    const flush = () => {
        const sql = current.replace(/\s+/g, ' ').trim();
        if (sql)
            out.push({ sql, line: start });
        current = '';
        start = 0;
    };
    while (i < text.length) {
        const c = text.charAt(i);
        if (c === '\n') {
            line++;
            current += ' ';
            i++;
            continue;
        }
        const span = spanAt(text, i);
        if (span?.isComment) {
            line += span.lines;
            current += span.kept;
            i = span.end;
            continue;
        }
        if (!start && !/\s/.test(c))
            start = line;
        if (span) {
            line += span.lines;
            current += span.kept;
            i = span.end;
            continue;
        }
        if (c === ';') {
            flush();
            i++;
            continue;
        }
        current += c;
        i++;
    }
    flush();
    return out;
}
export const unquote = (name) => name.replace(/"/g, '');
export function qualifiedName(text) {
    const parts = text.split('.').map(unquote);
    const schema = parts.length > 1 ? (parts[0] ?? '').toLowerCase() : SQL_PARSE_DEFAULT_SCHEMA;
    const name = parts[parts.length - 1] ?? '';
    return { schema, name, full: `${schema}.${name}` };
}
/** The text inside the parenthesis that opens at `open`, or everything after it when it never closes. */
export function parenGroup(text, open) {
    let depth = 0;
    let quote = '';
    for (let i = open; i < text.length; i++) {
        const c = text.charAt(i);
        if (quote) {
            if (c === quote)
                quote = '';
            continue;
        }
        if (c === "'" || c === '"') {
            quote = c;
            continue;
        }
        if (c === '(')
            depth++;
        else if (c === ')') {
            depth--;
            if (depth === 0)
                return text.slice(open + 1, i);
        }
    }
    return text.slice(open + 1);
}
/** Split on commas that are outside quotes and parentheses. */
export function splitTopLevel(text) {
    const out = [];
    let depth = 0;
    let quote = '';
    let current = '';
    for (const c of text) {
        if (quote) {
            current += c;
            if (c === quote)
                quote = '';
            continue;
        }
        if (c === "'" || c === '"') {
            quote = c;
            current += c;
            continue;
        }
        if (c === '(')
            depth++;
        if (c === ')')
            depth--;
        if (c === ',' && depth === 0) {
            out.push(current.trim());
            current = '';
        }
        else
            current += c;
    }
    if (current.trim())
        out.push(current.trim());
    return out;
}
/** The parenthesised expression a clause such as `using (...)` holds, or null when the statement has no such clause. */
export function clauseBody(sql, clauseStart) {
    const match = clauseStart.exec(sql);
    return match ? parenGroup(sql, match.index + match[0].length - 1).trim() : null;
}
export const isTrueExpression = (expression) => expression !== null && /^\(?\s*true\s*\)?$/i.test(expression.trim());
