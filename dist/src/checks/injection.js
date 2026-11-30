import { mk, isTestPath, lineOf } from '../finding.js';
import { isJs } from '../context.js';
import { TAINT_PASSES, MAX_CALL_ARGUMENT_LENGTH } from '../config.js';
const CHUNK_START = /^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b|^(?:export\s+)?(?:const|let)\s+\w+\s*=\s*(?:async\s*)?(?:\(|function\b|\w+\s*=>)/;
const REQUEST_VALUE = /\b(?:req|request)\b[\w.?]*(?:\.json\(|\.text\(|\.formData\(|\.body\b|\.query\b|\.params\b|\.nextUrl\b|\.url\b|\.searchParams\b)|searchParams|\bparams\b|\bformData\b|\bquery\b|\.body\b/;
const QUERY_CALL_PRESENT = /\.(?:or|filter|textSearch|rpc)\s*\(/;
const QUERY_CALL = /\.(or|filter|textSearch|rpc)\s*\(/g;
const VARIABLE_DECLARATION = /(?:const|let|var)\s+(\{[^}]*\}|\[[^\]]*\]|[\w$]+)\s*=\s*([^;\n]*)/g;
const BUILT_STRING = /`[^`]*\$\{|\+/;
const INITIAL_TAINTED_NAMES = ['params', 'searchParams', 'query', 'body', 'formData'];
const RPC_METHOD = 'rpc';
const FIX_RPC = 'Pass a fixed function name, and send request values only as named parameters.';
const FIX_FILTER = 'Use the typed filter methods (.eq, .ilike, .in) with the value as an argument, or escape and validate the value before it goes into the filter string.';
const INJECTION_TABLE_NAME = /\.from\(\s*['"`]([\w.]+)['"`]\s*\)/;
export const id = 'injection';
const identifierPattern = (name) => new RegExp(`(?<![\\w$.])${name.replace(/\$/g, '\\$')}(?![\\w$])`);
/** The text between the parentheses of the call that opens at `open`, or null when it does not close. */
function callArguments(text, open) {
    let depth = 0;
    let quote = '';
    for (let i = open; i < text.length && i < open + MAX_CALL_ARGUMENT_LENGTH; i++) {
        const char = text.charAt(i);
        if (quote) {
            if (char === '\\')
                i++;
            else if (char === quote)
                quote = '';
            continue;
        }
        if (char === '"' || char === "'" || char === '`') {
            quote = char;
            continue;
        }
        if (char === '(')
            depth++;
        else if (char === ')' && --depth === 0)
            return text.slice(open + 1, i);
    }
    return null;
}
/** Plain string literals become empty so only code and interpolated templates are left to inspect. */
const stripPlainStrings = (text) => text
    .replace(/(['"])(?:\\.|(?!\1)[^\\\n])*\1/g, '""')
    .replace(/`(?:\\.|[^`\\])*`/g, (template) => (template.includes('${') ? template : '""'));
function firstArgument(args) {
    let depth = 0;
    for (let i = 0; i < args.length; i++) {
        const char = args.charAt(i);
        if ('([{'.includes(char))
            depth++;
        else if (')]}'.includes(char))
            depth--;
        else if (char === ',' && depth === 0)
            return args.slice(0, i);
    }
    return args;
}
/** Offsets where each function-like chunk of the file starts, ending with one past the end. */
function chunkStarts(file) {
    const textLines = file.text.split('\n');
    const starts = [0];
    let offset = 0;
    file.lines.forEach((line, i) => {
        if (i > 0 && CHUNK_START.test(line))
            starts.push(offset);
        offset += (textLines[i]?.length ?? 0) + 1;
    });
    starts.push(file.text.length + 1);
    return starts;
}
function declaredNames(pattern) {
    return pattern.replace(/[{}[\]]/g, '').split(',')
        .map((part) => (part.split(':').pop() ?? '').split('=')[0]?.trim() ?? '')
        .filter(Boolean);
}
/** Names that hold a request value, found by following assignments. */
function findTaintedNames(chunk) {
    const tainted = new Set(INITIAL_TAINTED_NAMES);
    for (let pass = 0; pass < TAINT_PASSES; pass++) {
        for (const match of chunk.matchAll(VARIABLE_DECLARATION)) {
            const value = match[2] ?? '';
            if (!(REQUEST_VALUE.test(value) || [...tainted].some((name) => identifierPattern(name).test(value))))
                continue;
            for (const name of declaredNames(match[1] ?? ''))
                tainted.add(name);
        }
    }
    return tainted;
}
function findChunkInjections(ctx, file, chunk, chunkStart) {
    const out = [];
    const tainted = findTaintedNames(chunk);
    for (const call of chunk.matchAll(QUERY_CALL)) {
        const method = call[1] ?? '';
        const open = call.index + call[0].length - 1;
        const args = callArguments(chunk, open);
        if (args === null)
            continue;
        const bare = stripPlainStrings(method === RPC_METHOD ? firstArgument(args) : args);
        if (!BUILT_STRING.test(bare))
            continue;
        if (![...tainted].some((name) => identifierPattern(name).test(bare)))
            continue;
        const line = lineOf(file.text, chunkStart + call.index);
        const table = INJECTION_TABLE_NAME.exec(file.lines[line - 1] ?? '')?.[1];
        out.push(mk(ctx, { check: 'db.query_injection', resource: `${table ?? file.rel}.${method}()`, severity: 'high', confidence: 'likely', file: file.rel, line,
            title: `A request value is built into the string passed to .${method}(), so a caller can change the query`, evidence: file.lines[line - 1] ?? '',
            fix: method === RPC_METHOD ? FIX_RPC : FIX_FILTER }));
    }
    return out;
}
function findFileInjections(ctx, file) {
    const starts = chunkStarts(file);
    const out = [];
    for (let i = 0; i < starts.length - 1; i++) {
        const start = starts[i] ?? 0;
        const chunk = file.text.slice(start, starts[i + 1]);
        if (!QUERY_CALL_PRESENT.test(chunk))
            continue;
        out.push(...findChunkInjections(ctx, file, chunk, start));
    }
    return out;
}
export function run(ctx) {
    return ctx.files
        .filter((f) => isJs(f.rel) && !isTestPath(f.rel) && QUERY_CALL_PRESENT.test(f.text))
        .flatMap((file) => findFileInjections(ctx, file));
}
