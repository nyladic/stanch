import { replay } from './checks/database.js';
import { extractClaims } from './checks/claims.js';

import { isCode } from './context.js';
import { buildScopePlan } from './plan.js';
import { applyRecheck, withHashes } from './recheck.js';
import { buildCoverage } from './coverage.js';
import { collectMobile } from './checks/mobile.js';
import type { Carried, Ctx, Finding, FullRunBaseline, Map as StanchMap, ScopePlan } from './types.js';
import { captured } from './text.js';

// Standard env readers per language. Each pattern captures the variable name. A reader is a call or lookup on the language's own env API,
// so a lookalike such as `myos.Getenv2(...)` or `ENVIRONMENT[...]` is not one.
const Q = String.raw`\(\s*['"]`;
const NAME = String.raw`([A-Za-z_][A-Za-z0-9_]*)['"]`;
const ENV_USE = [
  /process\.env\.([A-Z_][A-Z0-9_]*)/g, /process\.env\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]/g, /import\.meta\.env\.([A-Z_][A-Z0-9_]*)/g,
  /Deno\.env\.get\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]/g, /\bBun\.env\.([A-Z_][A-Z0-9_]*)/g,
  /os\.environ(?:\.get)?[\[(]\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]/g, /os\.getenv\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]/g,
  new RegExp(String.raw`\bos\.(?:Getenv|LookupEnv)${Q}${NAME}`, 'g'),
  new RegExp(String.raw`\bENV(?:\.fetch${Q}|\[\s*['"])${NAME}`, 'g'),
  new RegExp(String.raw`(?<![\w$.])(?:getenv|env)${Q}${NAME}`, 'g'), new RegExp(String.raw`\$_(?:ENV|SERVER)\[\s*['"]${NAME}`, 'g'),
  new RegExp(String.raw`\bSystem\.getenv${Q}${NAME}`, 'g'), new RegExp(String.raw`\bsys\.env(?:\.get)?${Q}${NAME}`, 'g'),
  new RegExp(String.raw`\bEnvironment\.GetEnvironmentVariable${Q}${NAME}`, 'g'),
  new RegExp(String.raw`\b(?:std::)?env::var(?:_os)?${Q}${NAME}`, 'g'), new RegExp(String.raw`\benv!${Q}${NAME}`, 'g'), new RegExp(String.raw`\bdotenv::var${Q}${NAME}`, 'g'),
  new RegExp(String.raw`\bProcessInfo\.processInfo\.environment\[\s*['"]${NAME}`, 'g'),
  new RegExp(String.raw`\b(?:Platform\.environment|dotenv\.env)\[\s*['"]${NAME}`, 'g'), new RegExp(String.raw`\bString\.fromEnvironment${Q}${NAME}`, 'g'), new RegExp(String.raw`\bdotenv\.get${Q}${NAME}`, 'g'),
  new RegExp(String.raw`\bSystem\.(?:get_env|fetch_env!?)${Q}${NAME}`, 'g'),
];

const ENV_DECLARATION = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/;

const MAP_ENV_FILE = /(^|\/)\.env(\.[\w.]+)?$/;

const MAP_ENTRY_CAP = 400;

type EnvEntry = StanchMap['env'][number];

/** Every environment variable the project declares in a .env file or reads in code, by name. */
function collectEnv(ctx: Ctx): EnvEntry[] {
  const env = new Map<string, EnvEntry>();
  const entry = (name: string): EnvEntry => {
    const known = env.get(name);
    if (known) return known;
    const created: EnvEntry = { name, declared: false, uses: [] };
    env.set(name, created);
    return created;
  };
  for (const f of ctx.files) {
    if (MAP_ENV_FILE.test(f.rel)) {
      for (const line of f.lines) {
        const declaration = ENV_DECLARATION.exec(line);
        if (declaration) entry(captured(declaration, 1)).declared = true;
      }
      continue;
    }
    if (!isCode(f.rel)) continue;
    f.lines.forEach((line, i) => {
      if (line.trim() === '') return; // a blank line holds no env read; 17 patterns over 50,000 blank lines cost seconds
      for (const pattern of ENV_USE) for (const match of line.matchAll(pattern)) entry(captured(match, 1)).uses.push({ file: f.rel, line: i + 1 });
    });
  }
  return [...env.values()].sort((a, b) => a.name.localeCompare(b.name));
}

export interface RecheckInput { baseline: FullRunBaseline | null }

/** The plan for this run: light as asked; otherwise full, narrowed to what changed when a re-check was asked for. */
function planFor(ctx: Ctx, claims: ReturnType<typeof extractClaims>, opts: { light: boolean; findings: Finding[]; recheck?: RecheckInput | undefined }, out: { carried?: Carried }): ScopePlan {
  const full = buildScopePlan(ctx, claims, { light: opts.light, findings: opts.findings });
  if (opts.light) return full;
  if (opts.recheck === undefined) return withHashes(ctx, full);
  const result = applyRecheck({ ctx, full, claims, baseline: opts.recheck.baseline });
  if (result.carried) out.carried = result.carried;
  return result.plan;
}

export function buildMap(ctx: Ctx, { light = false, findings = [], fingerprint = null, recheck, out = {} }: { light?: boolean; findings?: Finding[]; fingerprint?: string | null; recheck?: RecheckInput | undefined; out?: { carried?: Carried } } = {}): StanchMap {
  const state = replay(ctx);
  const tables = [...state.tables.values()].filter((t) => t.declared).sort((a, b) => a.name.localeCompare(b.name))
    .map((t) => ({ name: t.name, file: t.file, line: t.line, columns: t.columns, rls: t.rls, policies: [...t.policies.keys()].sort() }));
  const claims = extractClaims(ctx);
  return {
    stanch: '0.1',
    stack: { name: ctx.stack.name, supported: ctx.stack.supported, genericOnly: !ctx.stack.supported },
    routes: ctx.routes.map((r) => ({ kind: r.kind, path: r.path, file: r.file, ...(r.methods ? { methods: r.methods } : {}) })),
    migrations: state.files.map((file: string) => ({ file, tables: tables.filter((t) => t.file === file).map((t) => t.name) })),
    tables,
    buckets: [...state.buckets.values()].map((b) => ({ name: b.name, public: b.public, file: b.file, line: b.line })).sort((a, b) => a.name.localeCompare(b.name)),
    env: collectEnv(ctx),
    claims,
    clientFiles: [...ctx.browser].sort(),
    entryPoints: ctx.entries.slice(0, MAP_ENTRY_CAP),
    mobile: collectMobile(ctx),
    coverage: buildCoverage(ctx, light),
    fingerprint,
    scopePlan: { ...planFor(ctx, claims, { light, findings, recheck }, out), fingerprint },
  };
}
