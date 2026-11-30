import { mk, isTestPath } from '../finding.js';
import { isJs } from '../context.js';
import { withoutCommentLine, readHostingHeaders } from './hosting.js';
import { isNginx, nginxBlocks, nginxFindings } from './deploy-nginx.js';
import { migrationFindings } from './deploy-migrations.js';
import { LONG_CACHE_SECONDS, NETLIFY_FILES, VERCEL_FILES, ROUTE_LOOKAHEAD, PATTERN_LOOKAHEAD } from '../config.js';
const SECONDS_PER_UNIT = { y: 31536000, M: 2592000, w: 604800, d: 86400, h: 3600, m: 60, s: 1 };
const LONG_CACHE_FIX = 'Send Cache-Control: no-cache (or max-age=0, must-revalidate) for index.html and HTML routes, and keep the long cache only for hashed files under /assets or /static.';
const CACHE_MAX_AGE = /max-age\s*=\s*(\d+)|s-maxage\s*=\s*(\d+)/i;
const EXPIRES_VALUE = /^(?:modified\s+)?\+?(\d+)\s*([yMwdhms])?/;
const HTML_ROOT_PATH = /^\/?(?:index\.html?)?$/;
const HTML_CATCH_ALL = /^\/(?:\*+|\(\.[*+]\)|:path\*|:splat|\(\.\*\)\/?)$/;
const HTML_PATTERN = /\.html?\b|\bhtml\b/i;
const PRIVATE_URL = /\/api\b|\/rest\/v1|supabase\.co|\/auth\/|\/graphql|\/trpc|\/user|\/account|\/profile|\/me\b/i;
const SERVICE_WORKER_SAFE = /\bdestination\s*[!=]==?\s*['"]|method\s*!==?\s*['"]GET['"]|\.method\s*===?\s*['"]GET['"]|(?:startsWith|includes|test)\([^)]*(?:\/api|supabase|\/rest|\/auth)[^)]*\)[^\n]*\n?[^\n]*(?:return|NetworkOnly)/;
const SERVICE_WORKER_FILE = /(^|\/)(?:sw|service-?worker|serviceworker|[\w-]*-sw)\.[cm]?[jt]s$/i;
const FETCH_LISTENER = /addEventListener\(\s*['"]fetch['"]/;
const CACHING_STRATEGY = /\b(?:StaleWhileRevalidate|CacheFirst|NetworkFirst)\b|handler\s*:\s*['"](?:StaleWhileRevalidate|CacheFirst|NetworkFirst)['"]/;
const BUILD_TOOL_CONFIG = /(^|\/)(?:vite|next|nuxt|workbox)[\w.-]*\.config\.[cm]?[jt]s$|(^|\/)workbox-config\.[cm]?js$/;
const CACHE_PUT = /\.put\(\s*(?:e(?:vent)?\.)?request|\.put\(\s*(?:req|request)\b/;
export const id = 'deploy';
function isLongCache(value) {
    if (/\bimmutable\b/i.test(value))
        return true;
    const match = CACHE_MAX_AGE.exec(value);
    return match ? Number(match[1] ?? match[2]) >= LONG_CACHE_SECONDS : false;
}
function isLongExpires(value) {
    const text = value.trim().replace(/;$/, '');
    if (/^max$/i.test(text))
        return true;
    const match = EXPIRES_VALUE.exec(text);
    if (!match)
        return false;
    return Number(match[1]) * (SECONDS_PER_UNIT[match[2] ?? 's'] ?? 0) >= LONG_CACHE_SECONDS;
}
/** Does a hosting path pattern cover HTML pages (the site root, index.html, a catch-all or a .html pattern)? */
export function coversHtml(pattern) {
    const text = pattern.trim().replace(/^["']|["']$/g, '').replace(/^[=~*^\s]+/, '');
    return HTML_ROOT_PATH.test(text) || HTML_CATCH_ALL.test(text) || text === '/(.*)' || HTML_PATTERN.test(text);
}
function longCacheFinding(ctx, file, line, where, how) {
    return mk(ctx, { check: 'deploy.html_long_cache', resource: `${file.rel} ${where}`.trim(), severity: 'medium', confidence: 'certain', file: file.rel, line,
        title: `Pages are cached for a long time (${how}) on ${where || 'every route'}, so visitors keep the old index.html after a deploy`, evidence: file.lines[line - 1] ?? '', fix: LONG_CACHE_FIX });
}
function netlifyLongCache(ctx, file) {
    const out = [];
    let forPattern = null;
    file.lines.forEach((raw, index) => {
        const line = withoutCommentLine(raw);
        if (/^\s*\[\[headers\]\]/.test(line))
            forPattern = null;
        const pattern = /^\s*for\s*=\s*["']([^"']+)["']/.exec(line);
        if (pattern)
            forPattern = pattern[1] ?? '';
        const cache = /^\s*Cache-Control\s*=\s*["']([^"']+)["']/i.exec(line);
        if (cache && forPattern && isLongCache(cache[1] ?? '') && coversHtml(forPattern))
            out.push(longCacheFinding(ctx, file, index + 1, forPattern, cache[1] ?? ''));
    });
    return out;
}
function headersFileLongCache(ctx, file) {
    const out = [];
    let pattern = null;
    file.lines.forEach((raw, index) => {
        if (/^\S/.test(raw) && !/^\s*#/.test(raw)) {
            pattern = raw.trim();
            return;
        }
        const cache = /^\s+Cache-Control\s*:\s*(.+)$/i.exec(raw);
        if (cache && pattern && isLongCache(cache[1] ?? '') && coversHtml(pattern))
            out.push(longCacheFinding(ctx, file, index + 1, pattern, (cache[1] ?? '').trim()));
    });
    return out;
}
function vercelLongCache(ctx, file) {
    const out = [];
    for (const group of readHostingHeaders(file.text)) {
        for (const header of group.headers) {
            if (header.key.toLowerCase() !== 'cache-control' || !isLongCache(header.value) || !coversHtml(group.source ?? ''))
                continue;
            const index = file.lines.findIndex((line) => line.includes(header.value));
            out.push(longCacheFinding(ctx, file, index < 0 ? 1 : index + 1, group.source ?? '', header.value));
        }
    }
    return out;
}
function nginxLongCache(ctx, file) {
    const out = [];
    for (const block of nginxBlocks(file)) {
        for (const directive of block.directives) {
            const header = /^add_header\s+Cache-Control\s+["']?([^"';]+)/i.exec(directive.text);
            const expires = /^expires\s+([^;]+)/i.exec(directive.text);
            const isLong = (header !== null && isLongCache(header[1] ?? '')) || (expires !== null && isLongExpires(expires[1] ?? ''));
            if (!isLong || (block.path !== null && !coversHtml(block.path)))
                continue;
            const how = header ? (header[1] ?? '') : `expires ${expires?.[1] ?? ''}`;
            out.push(longCacheFinding(ctx, file, directive.line, block.path ?? 'server', how.trim()));
        }
    }
    return out;
}
function longCache(ctx) {
    const out = [];
    for (const file of ctx.files) {
        const name = file.rel.split('/').pop() ?? '';
        if (NETLIFY_FILES.some((candidate) => candidate === name))
            out.push(...netlifyLongCache(ctx, file));
        else if (name === '_headers')
            out.push(...headersFileLongCache(ctx, file));
        else if (VERCEL_FILES.some((candidate) => candidate === name))
            out.push(...vercelLongCache(ctx, file));
        else if (isNginx(file))
            out.push(...nginxLongCache(ctx, file));
    }
    return out;
}
function serviceWorkerFinding(ctx, file, line, why) {
    return mk(ctx, { check: 'deploy.sw_caches_private', resource: file.rel, severity: 'high', confidence: 'likely', file: file.rel, line,
        title: `The service worker likely caches ${why}, so account data can be served from the device cache after logout or to the next user (likely: read from the code, not run)`, evidence: file.lines[line - 1] ?? '',
        fix: 'Cache only static files (images, styles, scripts). Send API and account requests with NetworkOnly, and never put authenticated responses in Cache Storage.' });
}
function workerRouteFinding(ctx, file) {
    for (let index = 0; index < file.lines.length; index++) {
        const line = withoutCommentLine(file.lines[index] ?? '');
        if (!line.includes('registerRoute('))
            continue;
        const next = file.lines[index + 1] ?? '';
        const afterNext = file.lines[index + ROUTE_LOOKAHEAD] ?? '';
        const isPrivate = PRIVATE_URL.test(line + next);
        const isNetworkOnly = (line + next + afterNext).includes('NetworkOnly');
        if (isPrivate && !isNetworkOnly && CACHING_STRATEGY.test([line, next, afterNext].join(' ')))
            return serviceWorkerFinding(ctx, file, index + 1, 'API responses');
    }
    return null;
}
function workerFile(ctx, file) {
    const routeFinding = workerRouteFinding(ctx, file);
    if (routeFinding)
        return routeFinding;
    if (!FETCH_LISTENER.test(file.text) || SERVICE_WORKER_SAFE.test(file.text))
        return null;
    const index = file.lines.findIndex((line) => CACHE_PUT.test(withoutCommentLine(line)));
    return index >= 0 ? serviceWorkerFinding(ctx, file, index + 1, 'every response it fetches, including API calls') : null;
}
function workerConfigFindings(ctx, file) {
    const out = [];
    file.lines.forEach((raw, index) => {
        if (!/\burlPattern\s*:/.test(raw) || !PRIVATE_URL.test(raw))
            return;
        const nearby = file.lines.slice(index, index + PATTERN_LOOKAHEAD).join(' ');
        if (CACHING_STRATEGY.test(nearby) && !nearby.includes('NetworkOnly'))
            out.push(serviceWorkerFinding(ctx, file, index + 1, 'API responses (runtimeCaching)'));
    });
    return out;
}
function serviceWorkers(ctx) {
    const out = [];
    for (const file of ctx.files) {
        if (isTestPath(file.rel) || !isJs(file.rel))
            continue;
        const isWorker = SERVICE_WORKER_FILE.test(file.rel) || FETCH_LISTENER.test(file.text);
        if (isWorker) {
            const finding = workerFile(ctx, file);
            if (finding)
                out.push(finding);
        }
        else if (BUILD_TOOL_CONFIG.test(file.rel))
            out.push(...workerConfigFindings(ctx, file));
    }
    return out;
}
export function run(ctx) {
    return [...longCache(ctx), ...serviceWorkers(ctx), ...migrationFindings(ctx), ...nginxFindings(ctx)];
}
