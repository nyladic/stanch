import { mk } from '../finding.js';
import { isJs, patternRegex } from '../context.js';
import { PUBLIC_DIR, PROMISE_CATCH_CONTEXT_LINES, CATCH_BLOCK_CONTEXT_LINES } from '../config.js';
const NEXT_CONFIG_FILE = /^next\.config\.(js|mjs|ts|cjs)$/;
const BASE_PATH_SETTING = /basePath\s*:\s*['"`](\/[^'"`]*)['"`]/;
const LOCALES_SETTING = /locales\s*:\s*\[([^\]]*)\]/;
const REWRITE_SOURCE = /source\s*:\s*['"`]([^'"`]+)['"`]/g;
const ROUTE_PARAMETER = /^:\w+([*+?])?/;
const REGEX_SPECIAL_CHARS = /[.*+?^${}|[\]\\]/g;
const HTML_EXTENSION = '.html';
const FRAMEWORKS_WITH_ROUTER = ['next', 'vite'];
const LINK_CHECK_NOT_APPLICABLE = 'no route rules for this stack, so the AI flows pass reviews links';
const LINK_PATTERNS = [
    /\bhref\s*=\s*\{?\s*(['"`])(\/[^'"`]*)\1/g,
    /\bhref\s*:\s*(['"`])(\/[^'"`]*)\1/g,
    /\b(?:router|navigate|history)\.(?:push|replace)\(\s*(['"`])(\/[^'"`]*)\1/g,
    /\bredirect\(\s*(['"`])(\/[^'"`]*)\1/g,
    /\bto\s*=\s*\{?\s*(['"`])(\/[^'"`]*)\1/g,
];
const FRAMEWORK_OWNED_PATH = /^\/(_next|favicon\.ico|robots\.txt|sitemap\.xml)/;
const PAYMENT_WORDS = /charge|payment|stripe|checkout|capture|refund|subscription|invoice|billing/i;
const PAID_STATUS_WRITE = /status['"]?\s*:\s*['"`](?:paid|succeeded|success|complete|completed|active|confirmed)['"`]/i;
const PAID_STATUS_ASSIGN = /status\s*=\s*['"](paid|succeeded)['"]/;
const SWALLOWED_PROMISE = /\.catch\(\s*(?:\(\s*\w*\s*\)|\w+)?\s*=>\s*(?:null|undefined|void 0|false|\[\]|\{\s*\}|\(\s*\{\s*\}\s*\))\s*\)/g;
const EMPTY_CATCH_BLOCK = /\bcatch\s*(?:\(\s*\w*\s*\))?\s*\{\s*(?:\/\/[^\n]*\n\s*)?\}/g;
const FLOWS_QUOTED_STRING = /['"`]([^'"`]+)['"`]/g;
const FLOWS_PYTHON_EXTENSION = '.py';
export const id = 'flows';
/**
 * A custom parameter pattern such as `(\\d+)` is copied from the scanned repo's own config into a regex, so it may only be a flat
 * group with at most one unbounded repeat. Anything else (nested groups, stacked repeats) could backtrack without bound on a
 * crafted path and is read as the plain `[^/]+` parameter instead.
 */
export function safeGroup(group) {
    const flat = group.slice(1, -1).replace(/\\.|\[(?:\\.|[^\]\\])*\]/g, 'x');
    const unbounded = flat.match(/[+*]|\{\d*,\}/g)?.length ?? 0;
    return flat.includes('(') || unbounded > 1 ? '[^/]+' : group;
}
/** Turns a Next.js rewrite source such as /docs/:slug* into a regex. */
export function convertSource(source) {
    let pattern = '';
    let i = 0;
    while (i < source.length) {
        const param = ROUTE_PARAMETER.exec(source.slice(i));
        if (param) {
            const modifier = param[1];
            if (modifier)
                pattern = pattern.replace(/\/$/, '');
            pattern += modifier === '*' ? '(?:/.*)?' : modifier === '+' ? '(?:/.+)' : modifier === '?' ? '(?:/[^/]+)?' : '[^/]+';
            i += param[0].length;
            continue;
        }
        const char = source.charAt(i);
        if (char === '(') {
            const close = source.indexOf(')', i);
            if (close !== -1) {
                pattern += safeGroup(source.slice(i, close + 1));
                i = close + 1;
                continue;
            }
        }
        pattern += char.replace(REGEX_SPECIAL_CHARS, '\\$&');
        i++;
    }
    try {
        return new RegExp(`^${pattern}/?$`);
    }
    catch {
        return null;
    }
}
function readNextConfig(ctx) {
    const config = { basePath: '', locales: [], sources: [] };
    const file = ctx.files.find((f) => NEXT_CONFIG_FILE.test(f.rel));
    if (!file)
        return config;
    config.basePath = BASE_PATH_SETTING.exec(file.text)?.[1] ?? '';
    const locales = LOCALES_SETTING.exec(file.text)?.[1] ?? '';
    config.locales = [...locales.matchAll(FLOWS_QUOTED_STRING)].map((m) => m[1] ?? '');
    for (const match of file.text.matchAll(REWRITE_SOURCE)) {
        const regex = convertSource(match[1] ?? '');
        if (regex)
            config.sources.push(regex);
    }
    return config;
}
function stripPrefix(path, prefix) {
    if (path === prefix)
        return '/';
    return path.startsWith(`${prefix}/`) ? path.slice(prefix.length) : null;
}
const withoutQueryOrHash = (path) => {
    const bare = path.split(/[?#]/)[0] ?? '';
    return bare === '' ? '/' : bare;
};
const withoutTrailingSlash = (path) => {
    const trimmed = path.endsWith('/') ? path.slice(0, -1) : path;
    return trimmed === '' ? '/' : trimmed;
};
function buildResolver(ctx, pageRoutes) {
    const config = readNextConfig(ctx);
    const routePatterns = pageRoutes.map((route) => patternRegex(route.path));
    const publicFiles = new Set(ctx.allPaths.filter((p) => p.startsWith(PUBLIC_DIR)).map((p) => p.slice(PUBLIC_DIR.length)));
    return (path) => {
        const candidates = [path];
        if (config.basePath) {
            const stripped = stripPrefix(path, config.basePath);
            if (stripped)
                candidates.push(stripped);
        }
        for (const candidate of [...candidates]) {
            for (const locale of config.locales) {
                const stripped = stripPrefix(candidate, `/${locale}`);
                if (stripped)
                    candidates.push(stripped);
            }
        }
        return candidates.some((c) => routePatterns.some((r) => r.test(c)) || publicFiles.has(c.slice(1)) || config.sources.some((s) => s.test(c)));
    };
}
function findUnresolvedLinks(ctx, file, resolves, seen) {
    const out = [];
    file.lines.forEach((line, i) => {
        for (const pattern of LINK_PATTERNS) {
            for (const match of line.matchAll(pattern)) {
                const raw = match[2] ?? '';
                if (raw.includes('${') || raw.startsWith('//'))
                    continue;
                const path = withoutQueryOrHash(raw);
                if (FRAMEWORK_OWNED_PATH.test(path))
                    continue;
                if (resolves(path) || resolves(withoutTrailingSlash(path)))
                    continue;
                const key = `${path}|${file.rel}|${i}`;
                if (seen.has(key))
                    continue;
                seen.add(key);
                out.push(mk(ctx, { check: 'flows.link_unresolved', resource: path, severity: 'low', confidence: 'likely', file: file.rel, line: i + 1,
                    title: `Link to ${path} does not match any route, rewrite or public file I can resolve`, evidence: line,
                    fix: 'Check whether the page exists (it may come from middleware, a rewrite, or another service). Create it or fix the link.' }));
            }
        }
    });
    return out;
}
function checkLinks(ctx) {
    const framework = ctx.stack.framework;
    const pageRoutes = ctx.routes;
    if (!FRAMEWORKS_WITH_ROUTER.includes(framework)) {
        // Not a skipped check: Stanch has no router rules here, and the AI flows pass reviews links on every stack.
        (ctx.notApplicable ??= []).push({ check: 'flows.link_unresolved', why: LINK_CHECK_NOT_APPLICABLE });
        return [];
    }
    if (pageRoutes.length === 0) {
        ctx.notRun.push({ check: 'flows.link_unresolved', why: 'no routes found to resolve links against' });
        return [];
    }
    const resolves = buildResolver(ctx, pageRoutes);
    const seen = new Set();
    return ctx.files
        .filter((f) => isJs(f.rel) || f.rel.endsWith(HTML_EXTENSION))
        .flatMap((file) => findUnresolvedLinks(ctx, file, resolves, seen));
}
function findSwallowedPaymentErrors(ctx, file) {
    const out = [];
    const report = (match, linesBack) => {
        const line = file.text.slice(0, match.index).split('\n').length;
        const surrounding = file.lines.slice(Math.max(0, line - 1 - linesBack), line).join('\n');
        if (!PAYMENT_WORDS.test(surrounding))
            return;
        out.push(mk(ctx, { check: 'flows.payment_catch_swallowed', resource: file.rel, severity: 'high', confidence: 'likely', file: file.rel, line,
            title: 'A payment error is swallowed in a file that also writes a paid or success status', evidence: file.lines[line - 1] ?? '',
            fix: 'Handle the failure: stop, return an error, and only write the paid status after a confirmed charge or verified webhook.' }));
    };
    for (const match of file.text.matchAll(SWALLOWED_PROMISE))
        report(match, PROMISE_CATCH_CONTEXT_LINES);
    for (const match of file.text.matchAll(EMPTY_CATCH_BLOCK))
        report(match, CATCH_BLOCK_CONTEXT_LINES);
    return out;
}
function checkPaymentCatches(ctx) {
    return ctx.files
        .filter((f) => (isJs(f.rel) || f.rel.endsWith(FLOWS_PYTHON_EXTENSION)) && (PAID_STATUS_WRITE.test(f.text) || PAID_STATUS_ASSIGN.test(f.text)))
        .flatMap((file) => findSwallowedPaymentErrors(ctx, file));
}
export function run(ctx) {
    return [...checkLinks(ctx), ...checkPaymentCatches(ctx)];
}
