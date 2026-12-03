// config.cors_any_origin: a CORS setup that lets any website call the app, for the frameworks in src/entrypoints.ts and Express.
// The framework is guessed from the library names in the file, a heuristic, and the finding says so.
import type { Ctx, Finding, SrcFile } from '../types.js';
import { mk, isTestPath, isExampleFile } from '../finding.js';
import { isCode } from '../context.js';
import { languageOf } from '../langs.js';

interface CorsRow {
  framework: string;
  exts: readonly string[];
  /** The file must match, when given: the library that does the CORS work. */
  marker?: RegExp;
  /** A line that lets any origin in: a wildcard, a reflected request origin, or a pattern that matches everything. */
  any: readonly RegExp[];
  /** A line that turns credentials on. */
  credentials: readonly RegExp[];
}

const HEADER_ANY = /Access-Control-Allow-Origin['"]?\s*[,:=\])]\s*[^\n]*?(?:['"]\*['"]|[Hh]eaders?(?:\.get|\.Get)?\(?\[?\s*['"][Oo]rigin['"])/;
const HEADER_CREDENTIALS = /Access-Control-Allow-Credentials['"]?\s*[,:=\])]\s*['"]?true/i;
const MATCH_ALL = String.raw`['"](?:\.\*|\^\.\*\$?|\.\+|\^\.\+\$?)['"]`;

const ROWS: readonly CorsRow[] = [
  { framework: 'any language, response header', exts: [], any: [HEADER_ANY], credentials: [HEADER_CREDENTIALS] },
  { framework: 'FastAPI', exts: ['py'], marker: /CORSMiddleware/, any: [/allow_origins\s*=\s*\[[^\]]*['"]\*['"]/, new RegExp(String.raw`allow_origin_regex\s*=\s*r?${MATCH_ALL}`)], credentials: [/allow_credentials\s*=\s*True/] },
  { framework: 'Flask', exts: ['py'], marker: /flask_cors|flask-cors/, any: [/\borigins\s*=\s*(?:\[\s*)?['"]\*['"]/, /['"]origins['"]\s*:\s*(?:\[\s*)?['"]\*['"]/, /\bCORS\(\s*app\s*\)/], credentials: [/supports_credentials\s*=\s*True/] },
  { framework: 'Django', exts: ['py'], marker: /corsheaders|CORS_ALLOW|CORS_ORIGIN/, any: [/CORS_(?:ALLOW_ALL_ORIGINS|ORIGIN_ALLOW_ALL)\s*=\s*True/, new RegExp(String.raw`CORS_ALLOWED_ORIGIN_REGEXES\s*=\s*[\[(][^\])]*r?${MATCH_ALL}`)], credentials: [/CORS_ALLOW_CREDENTIALS\s*=\s*True/] },
  { framework: 'Go (gin, echo, chi)', exts: ['go'], marker: /gin-contrib\/cors|labstack\/echo|go-chi\/cors|rs\/cors/, any: [/AllowAllOrigins\s*:\s*true/, /Allow(?:ed)?Origins\s*:\s*\[\]string\{[^}]*"\*"/, /AllowOriginFunc\s*:\s*func\([^)]*\)\s*bool\s*\{\s*return true/], credentials: [/AllowCredentials\s*:\s*true/] },
  { framework: 'Spring', exts: ['java', 'kt'], marker: /org\.springframework|@CrossOrigin/, any: [/@CrossOrigin\([^)]*origins\s*=\s*\{?\s*"\*"/, /allowedOrigin(?:Pattern)?s\(\s*"\*"/, /setAllowedOrigin(?:Pattern)?s\([^)]*"\*"/], credentials: [/allowCredentials\(\s*true|setAllowCredentials\(\s*true|allowCredentials\s*=\s*true/] },
  { framework: 'Ktor', exts: ['kt'], marker: /io\.ktor/, any: [/\banyHost\(\)/], credentials: [/allowCredentials\s*=\s*true/] },
  { framework: 'ASP.NET', exts: ['cs'], marker: /AddCors|UseCors|CorsPolicy/, any: [/\.AllowAnyOrigin\(\)/, /SetIsOriginAllowed\(\s*\w+\s*=>\s*true\s*\)/], credentials: [/\.AllowCredentials\(\)/] },
  { framework: 'Rails', exts: ['rb'], marker: /Rack::Cors|rack-cors/, any: [/\borigins\s*\(?\s*['"]\*['"]/], credentials: [/credentials:\s*true/] },
  { framework: 'Laravel', exts: ['php'], marker: /allowed_origins|supports_credentials/, any: [/['"]allowed_origins['"]\s*=>\s*\[\s*['"]\*['"]/, /['"]allowed_origins_patterns['"]\s*=>\s*\[\s*['"]\/\.\*\/['"]/], credentials: [/['"]supports_credentials['"]\s*=>\s*true/] },
  { framework: 'axum or actix', exts: ['rs'], marker: /tower_http|actix_cors|CorsLayer|actix-cors/, any: [/\.allow_origin\(\s*(?:tower_http::cors::)?Any\s*\)/, /Cors(?:Layer)?::permissive\(\)/, /\.allow_any_origin\(\)/], credentials: [/\.allow_credentials\(\s*true|\.supports_credentials\(\)/] },
  { framework: 'Phoenix', exts: ['ex', 'exs'], marker: /CORSPlug|Corsica/, any: [/origin:\s*(?:\[\s*)?["']\*["']/, /origins:\s*(?:\[\s*)?["']\*["']/], credentials: [/(?:allow_)?credentials:\s*true/] },
  { framework: 'Vapor', exts: ['swift'], marker: /CORSMiddleware/, any: [/allowedOrigin:\s*\.all/], credentials: [/allowCredentials:\s*true/] },
  { framework: 'Express', exts: ['js', 'jsx', 'ts', 'tsx', 'mjs', 'cjs'], marker: /\bcors\b/, any: [/\borigin\s*:\s*(?:['"]\*['"]|true\b)/, /allowedOrigins\s*:\s*\[\s*['"]\*['"]/, /\borigin\s*:\s*\([^)]*\)\s*=>\s*[^;\n]*\bcb\(\s*null\s*,\s*true\s*\)/], credentials: [/\bcredentials\s*:\s*true\b/] },
];

const COMMENT_LINE = /^\s*(?:\/\/|#|\*|\/\*|--|%|;)/;
// A development settings file may allow everything on a developer's own machine.
const DEV_CONFIG = /(?:^|\/)(?:dev|local|development)(?:\.[a-z]+)?$|(?:^|\/)(?:dev|local|development)[_-]?settings|settings[_.-](?:dev|local|development)/i;
const SIGN_IN_MARKER = /\b(?:login|log_in|signin|sign_in|sign-in|authenticate|passport|jsonwebtoken|bcrypt|login_required|current_user|session)\b/i;
const MAX_LINE = 1000;

const ext = (rel: string): string => rel.slice(rel.lastIndexOf('.') + 1).toLowerCase();
const codeLines = (file: SrcFile): { text: string; n: number }[] => file.lines.map((text, i) => ({ text, n: i + 1 })).filter((l) => l.text.length <= MAX_LINE && !COMMENT_LINE.test(l.text));

function hasSignIn(ctx: Ctx, except: string): boolean {
  if (ctx.entries.some((entry) => entry.guard === 'seen')) return true;
  return ctx.files.some((file) => file.rel !== except && isCode(file.rel) && !isTestPath(file.rel) && SIGN_IN_MARKER.test(file.text));
}

/** `already` holds files the older config.cors_credentials rule reports, so a file is never reported twice. */
export function corsAnyOrigin(ctx: Ctx, already: ReadonlySet<string>): Finding[] {
  const out: Finding[] = [];
  for (const file of ctx.files) {
    if (!isCode(file.rel) || !languageOf(file.rel) || isTestPath(file.rel) || isExampleFile(file.rel) || DEV_CONFIG.test(file.rel) || already.has(file.rel)) continue;
    const rows = ROWS.filter((row) => (row.exts.length === 0 || row.exts.includes(ext(file.rel))) && (!row.marker || row.marker.test(file.text)));
    const lines = codeLines(file);
    const hit = lines.find((l) => rows.some((row) => row.any.some((re) => re.test(l.text))));
    if (!hit) continue;
    const withCredentials = lines.some((l) => rows.some((row) => row.credentials.some((re) => re.test(l.text))));
    if (!withCredentials && !hasSignIn(ctx, file.rel)) continue;
    const guess = 'Stanch guessed the framework from the library names in this file, which is a heuristic.';
    out.push(mk(ctx, { check: 'config.cors_any_origin', resource: file.rel, severity: withCredentials ? 'high' : 'medium', confidence: withCredentials ? 'certain' : 'likely', file: file.rel, line: hit.n,
      title: withCredentials ? 'CORS allows any origin together with credentials' : 'CORS allows any origin on an app that has a sign-in',
      evidence: hit.text, fix: `Allow a fixed list of your own origins instead of any origin${withCredentials ? ', and never together with credentials' : ''}. ${guess}` }));
  }
  return out;
}
