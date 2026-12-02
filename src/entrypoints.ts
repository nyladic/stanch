import type { EntryPoint, SrcFile } from './types.js';
import { languageOf } from './langs.js';

/**
 * Route and handler markers per framework, one row each. This is a small pattern table, not a parser: it finds where requests
 * enter the app so the AI passes read those files first. `auth` is a heuristic and says only whether an auth marker sits near
 * the route; `none-seen` is a lead for the AI pass, never a verdict.
 */
interface Row {
  framework: string;
  exts: readonly string[];
  /** The file path must match, when given (route files that live in a fixed place). */
  path?: RegExp;
  /** The file text must match, when given (the framework's import). */
  hint?: RegExp;
  /** A line that declares a route. */
  route?: RegExp;
  /** A line that declares a whole controller class: the first capture group is its name. */
  classRoute?: RegExp;
  /** An auth marker in the lines around one route. */
  auth: RegExp;
  /** An auth marker that covers the whole file, such as a class-level attribute or a controller filter. */
  fileAuth?: RegExp;
  /** How many lines before a route belong to it (decorators, blocks, attributes). */
  before?: number;
  /** A row with a lower number claims a line first: gin and echo before plain net/http. */
  priority?: number;
}

const GO_AUTH = /[Aa]uthenticat|[Aa]uthori[sz]|RequireAuth|requireAuth|AuthMiddleware|authMiddleware|JWT|jwt|Bearer|session\./;

const ROWS: readonly Row[] = [
  { framework: 'FastAPI', exts: ['py'], hint: /\bfastapi\b/i, route: /^\s*@\w+\.(?:get|post|put|patch|delete|options|head|websocket)\(/, auth: /Depends\(|Security\(|login_required|current_user|HTTPBearer|OAuth2/ },
  { framework: 'Flask', exts: ['py'], hint: /\bflask\b/i, route: /^\s*@\w+\.(?:route|get|post|put|patch|delete)\(/, auth: /login_required|jwt_required|auth_required|token_required|require_auth|current_user|verify_jwt/ },
  { framework: 'Django', exts: ['py'], path: /(?:^|\/)urls\.py$/, route: /^\s*(?:path|re_path|url)\(\s*r?['"]/, auth: /login_required|permission_required|staff_member_required|IsAuthenticated|LoginRequiredMixin/ },
  { framework: 'Go net/http', exts: ['go'], hint: /net\/http|gorilla\/mux/, route: /\.(?:HandleFunc|Handle)\(\s*["`]/, auth: GO_AUTH, priority: 9 },
  { framework: 'gin', exts: ['go'], hint: /gin-gonic\/gin/, route: /\.(?:GET|POST|PUT|PATCH|DELETE|Any|Handle)\(\s*"/, auth: GO_AUTH, priority: 1 },
  { framework: 'echo', exts: ['go'], hint: /labstack\/echo/, route: /\.(?:GET|POST|PUT|PATCH|DELETE|Any)\(\s*"/, auth: GO_AUTH, priority: 1 },
  { framework: 'chi', exts: ['go'], hint: /go-chi\/chi/, route: /\.(?:Get|Post|Put|Patch|Delete|Handle|HandleFunc|Method)\(\s*"/, auth: GO_AUTH, priority: 1 },
  { framework: 'Rails', exts: ['rb'], path: /(?:^|\/)config\/routes(?:\/[^/]+)?\.rb$/, route: /^\s*(?:get|post|put|patch|delete|match|root|resources?|namespace|mount)\b/, auth: /authenticate\s+:|devise_scope|constraints/ },
  { framework: 'Rails', exts: ['rb'], path: /(?:^|\/)app\/controllers\/.+\.rb$/, classRoute: /^\s*class\s+(\w+Controller)\b/, auth: /authenticate_\w+!?|require_login|before_action\s+:(?:authenticate|authorize|require)/, fileAuth: /before_action\s+:(?:authenticate|authorize|require_login|require_user)|authenticate_\w+!/ },
  { framework: 'Laravel', exts: ['php'], path: /(?:^|\/)routes\/[^/]+\.php$/, route: /Route::(?:get|post|put|patch|delete|any|match|resource|apiResource)\(/, auth: /middleware\(\s*\[?\s*['"](?:auth|verified|can:)|auth:(?:sanctum|api)|\bauth\b\s*['"\]]/, before: 8 },
  { framework: 'Spring', exts: ['java', 'kt'], hint: /org\.springframework/, route: /@(?:Get|Post|Put|Patch|Delete|Request)Mapping\b/, auth: /@PreAuthorize|@PostAuthorize|@Secured|@RolesAllowed|hasRole\(/, fileAuth: /@(?:PreAuthorize|Secured|RolesAllowed)[^\n]*\n(?:@\w+[^\n]*\n)*\s*(?:public\s+|open\s+)?class\b/ },
  { framework: 'Ktor', exts: ['kt'], hint: /io\.ktor/, route: /^\s*(?:get|post|put|patch|delete|route|webSocket)\(\s*"/, auth: /authenticate\s*[({]|call\.principal|JWTPrincipal/ },
  { framework: 'ASP.NET', exts: ['cs'], route: /\[Http(?:Get|Post|Put|Patch|Delete)\b|\.Map(?:Get|Post|Put|Patch|Delete)\(\s*"/, auth: /\[Authorize|\.RequireAuthorization\(/, fileAuth: /\[Authorize[^\]]*\]\s*(?:\[[^\]]+\]\s*)*(?:public\s+)?(?:sealed\s+)?class\b/ },
  { framework: 'axum', exts: ['rs'], hint: /\baxum\b/, route: /\.route\(\s*"/, auth: /AuthUser|Claims|[Bb]earer|jwt|require_auth|auth_middleware/i },
  { framework: 'actix', exts: ['rs'], hint: /actix_web|actix-web/, route: /#\[(?:get|post|put|patch|delete)\(\s*"|\.route\(\s*"/, auth: /HttpAuthentication|BearerAuth|Claims|jwt|Authorization/i },
  { framework: 'Phoenix', exts: ['ex'], path: /(?:^|\/)router\.ex$/, route: /^\s*(?:get|post|put|patch|delete|resources|live|forward)\s+["']/, auth: /pipe_through[^\n]*:\w*(?:auth|authenticated|require_\w+)|plug\s+:?\w*[Aa]uth/ },
  { framework: 'Vapor', exts: ['swift'], hint: /import Vapor/, route: /\b\w+\.(?:get|post|put|patch|delete|on)\(\s*"/, auth: /grouped\([^)]*(?:Auth|Guard|Token|Bearer)|req\.auth\.|guardMiddleware/ },
  { framework: 'Express', exts: ['js', 'jsx', 'ts', 'tsx', 'mjs', 'cjs'], hint: /require\(\s*['"]express['"]\s*\)|from\s+['"]express['"]|\bRouter\(\)/, route: /\b(?:app|router|\w+Router)\.(?:get|post|put|patch|delete|all)\(\s*['"`]\//, auth: /requireAuth|authenticate|passport\.|verifyToken|isAuthenticated|ensureAuth|authMiddleware|\bjwt\b|\bprotect\b/i },
];

/** Frameworks Stanch has route rules for, per language name, in table order. */
export function frameworksFor(language: string): string[] {
  const names = ROWS.filter((row) => row.exts.some((ext) => languageOf(`x.${ext}`)?.name === language)).map((row) => row.framework);
  return [...new Set(names)];
}

const MAX_LINE = 1000;
const MAX_ENTRIES_PER_FILE = 200;
const MAX_BODY_LINES = 40;
// An import line names things such as login_required without using them, so it never counts as an auth marker.
const IMPORT_LINE = /^\s*(?:import|from\s+\S+\s+import|use|using|require|include|package|#include|#import)\b/;
const QUOTED = /['"`]([^'"`]{0,200})['"`]/;

interface Hit { line: number; row: Row; route: string }

const routeText = (line: string): string => QUOTED.exec(line)?.[1] ?? line.trim().slice(0, 80);

function hitsOf(file: SrcFile, rows: Row[]): Hit[] {
  const taken = new Map<number, Hit>();
  const ordered = [...rows].sort((a, b) => (a.priority ?? 5) - (b.priority ?? 5));
  file.lines.forEach((text, index) => {
    if (text.length > MAX_LINE || taken.size >= MAX_ENTRIES_PER_FILE) return;
    for (const row of ordered) {
      const classMatch = row.classRoute?.exec(text);
      if (classMatch) { taken.set(index + 1, { line: index + 1, row, route: classMatch[1] ?? 'controller' }); return; }
      if (row.route?.test(text)) { taken.set(index + 1, { line: index + 1, row, route: routeText(text) }); return; }
    }
  });
  return [...taken.values()].sort((a, b) => a.line - b.line);
}

/** Route and handler entry points of one file, with whether an auth marker sits in the lines that belong to each. */
function entriesOf(file: SrcFile): EntryPoint[] {
  const language = languageOf(file.rel);
  if (!language) return [];
  const ext = file.rel.slice(file.rel.lastIndexOf('.') + 1).toLowerCase();
  const rows = ROWS.filter((row) => row.exts.includes(ext) && (!row.path || row.path.test(file.rel)) && (!row.hint || row.hint.test(file.text)));
  if (rows.length === 0) return [];
  const hits = hitsOf(file, rows);
  return hits.map((hit, i) => {
    const before = hit.row.before ?? 6;
    const previous = hits[i - 1];
    const next = hits[i + 1];
    const start = Math.max(hit.line - before, previous ? previous.line + 1 : 1);
    const nextStart = next ? Math.max(next.line - (next.row.before ?? 6), hit.line + 1) : file.lines.length + 1;
    const end = Math.min(nextStart - 1, hit.line + MAX_BODY_LINES);
    const region = file.lines.slice(start - 1, end).filter((l) => l.length <= MAX_LINE && !IMPORT_LINE.test(l)).join('\n');
    const seen = hit.row.auth.test(region) || (hit.row.fileAuth?.test(file.text) ?? false);
    return { file: file.rel, line: hit.line, framework: hit.row.framework, language: language.name, route: hit.route, guard: seen ? 'seen' : 'none-seen' } satisfies EntryPoint;
  });
}

/** Every entry point in the project, in file and line order. */
export function findEntryPoints(files: readonly SrcFile[]): EntryPoint[] {
  return files.flatMap(entriesOf).sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
}
