import { mk, lineOf } from '../finding.js';
import type { Ctx, Finding, Route, SrcFile } from '../types.js';
import { isJs, hasUseClient } from '../context.js';
import { routeMatcher } from '../matchers.js';
import { escapeRegExp } from '../text.js';

const SESSION_CHECK = /\b(?:getUser|getSession|getServerSession|getToken|jwtVerify|verifyToken|currentUser)\s*\(|\bauth\s*\(\s*\)|auth\.getUser|auth\.getSession/;

const UNGUARDED_PATH = /webhook|\bhook\b|-hook|cron|callback/i;

/** Endpoints that are public by design: never critical on missing auth alone. */
const PUBLIC_BY_DESIGN_PATH = /(?:^|\/)(?:password|reset|forgot|recover|signup|sign-up|register|login|log-in|signin|sign-in|magic|otp|health|healthz|ping|status|csrf|contact|subscribe|unsubscribe|newsletter|waitlist|feedback|lead|leads|enquir\w*|inquir\w*|public|og|sitemap|robots|rss)(?:[-_\/]|$)/i;

const OTHER_AUTH_TEXT = /constructEvent|createHmac|timingSafeEqual|CRON_SECRET|stripe-signature|x-hub-signature|x-webhook/i;

const DATA_ACCESS = /\.(insert|update|delete|upsert|rpc|select)\s*\(|\.from\s*\(/;

const HELPER_FILE_EXCLUDED = /(^|\/)(route|page|layout)\.[a-z]+$|(^|\/)pages\//;

const EXPORTED_DECLARATION = /export\s+(?:default\s+)?(?:async\s+)?function\s+(\w+)|export\s+const\s+(\w+)\s*=/g;

const MIDDLEWARE_FILE = /^(src\/)?middleware\.(ts|js)$/;

const ADMIN_LINE = /(['"`]admin['"`]|\bisAdmin\b|\bis_admin\b)/;

const CLIENT_ROLE_STATE = /(?:localStorage|sessionStorage)\.getItem|\.from\(\s*['"`]\w+['"`]\s*\)[^;]*\.select\([^)]*\b(?:role|is_admin)\b/;

const FETCHED_API_PATH = /fetch\(\s*['"`](\/api\/[^'"`?${]*)/g;

const ADMIN_CHECK_TEXT = /admin|role/i;

const AUTH_SERVICE_ROLE = /SERVICE_?ROLE|service_role|serviceRole|sb_secret_/;

export const id = 'auth';

/** Exported helpers whose body matches a regex: name -> true. */
function helpersMatching(ctx: Ctx, pattern: RegExp): Set<string> {
  const names = new Set<string>();
  for (const f of ctx.files) {
    if (!isJs(f.rel) || HELPER_FILE_EXCLUDED.test(f.rel)) continue;
    const declarations = [...f.text.matchAll(EXPORTED_DECLARATION)];
    declarations.forEach((declaration, i) => {
      const end = declarations[i + 1]?.index ?? f.text.length;
      const body = f.text.slice(declaration.index, end);
      const name = declaration[1] ?? declaration[2] ?? '';
      if (/^[a-z]/.test(name) && pattern.test(body)) names.add(name);
    });
  }
  return names;
}

const callPattern = (name: string): RegExp => new RegExp(`\\b${escapeRegExp(name)}\\s*\\(`);
const callsAny = (text: string, names: ReadonlySet<string>): boolean => [...names].some((name) => callPattern(name).test(text));

function checkServiceRoleRoutes(ctx: Ctx, routes: readonly Route[], serviceHelpers: ReadonlySet<string>, hasIdentity: (text: string) => boolean): Finding[] {
  const out: Finding[] = [];
  const hasMiddleware = ctx.files.some((f) => MIDDLEWARE_FILE.test(f.rel));
  for (const route of routes) {
    const file = ctx.byRel.get(route.file);
    if (!file) continue;
    const usesService = AUTH_SERVICE_ROLE.test(file.text) || callsAny(file.text, serviceHelpers);
    if (!usesService || hasIdentity(file.text)) continue;
    if (UNGUARDED_PATH.test(route.path) || OTHER_AUTH_TEXT.test(file.text)) continue;
    const firstUse = AUTH_SERVICE_ROLE.exec(file.text) ?? [...serviceHelpers].map((name) => callPattern(name).exec(file.text)).find(Boolean);
    const line = firstUse ? lineOf(file.text, firstUse.index) : 1;
    const hasData = DATA_ACCESS.test(file.text);
    const isPublicByDesign = PUBLIC_BY_DESIGN_PATH.test(route.path);
    const severity = isPublicByDesign ? (hasData ? 'medium' : 'low') : hasData ? 'critical' : 'high';
    out.push(mk(ctx, { check: 'auth.service_role_no_identity', resource: route.path, severity, confidence: 'likely', file: file.rel, line,
      title: `API route ${route.path} uses a service-role client and shows no session check${isPublicByDesign ? ' (this kind of endpoint is usually public by design, so confirm it should be public)' : ''}${hasMiddleware ? ' (a middleware file exists, check what it covers)' : ''}`,
      evidence: file.lines[line - 1] ?? '',
      fix: 'Check the caller identity first (getUser or getSession), then confirm the caller owns the rows touched, or use a user-scoped client so row level security applies.' }));
  }
  return out;
}

function checkClientAdminGate(ctx: Ctx, file: SrcFile, apiRoutes: readonly Route[], hasIdentity: (text: string) => boolean): Finding | null {
  if (!isJs(file.rel) || !(ctx.browser.has(file.rel) || hasUseClient(file.text))) return null;
  const adminLine = file.lines.findIndex((line) => ADMIN_LINE.test(line));
  if (adminLine < 0 || !CLIENT_ROLE_STATE.test(file.text)) return null;
  const fetchedPaths = [...file.text.matchAll(FETCHED_API_PATH)].map((m) => m[1] ?? '');
  const matched = fetchedPaths.map((url) => apiRoutes.find((r) => routeMatcher(r.path)(url))).filter((r): r is Route => r !== undefined);
  const isGuarded = matched.length > 0 && matched.every((route) => {
    const text = ctx.byRel.get(route.file)?.text ?? '';
    return hasIdentity(text) && ADMIN_CHECK_TEXT.test(text);
  });
  if (isGuarded) return null;
  return mk(ctx, { check: 'auth.client_admin_gate', resource: file.rel, severity: 'high', confidence: 'likely', file: file.rel, line: adminLine + 1,
    title: 'Admin access is decided in the browser from local state, and the matching API shows no admin check', evidence: file.lines[adminLine] ?? '',
    fix: 'Enforce the admin role on the server, in the page and in every API it calls. Hiding the page in the browser is not access control.' });
}

export function run(ctx: Ctx): Finding[] {
  const serviceHelpers = helpersMatching(ctx, AUTH_SERVICE_ROLE);
  const sessionHelpers = helpersMatching(ctx, SESSION_CHECK);
  const hasIdentity = (text: string): boolean => SESSION_CHECK.test(text) || callsAny(text, sessionHelpers);
  const apiRoutes = ctx.routes.filter((r) => r.kind === 'api');
  const out = checkServiceRoleRoutes(ctx, apiRoutes, serviceHelpers, hasIdentity);
  for (const file of ctx.files) {
    const finding = checkClientAdminGate(ctx, file, apiRoutes, hasIdentity);
    if (finding) out.push(finding);
  }
  return out;
}
