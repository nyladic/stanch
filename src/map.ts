import { replay } from './checks/database.js';
import { extractClaims } from './checks/claims.js';

import { buildScopePlan } from './plan.js';
import { buildCoverage } from './coverage.js';
import { collectMobile } from './checks/mobile.js';
import type { Ctx, Finding, Map as StanchMap } from './types.js';
import { captured } from './text.js';

const ENV_USE = [/process\.env\.([A-Z_][A-Z0-9_]*)/g, /process\.env\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]/g, /import\.meta\.env\.([A-Z_][A-Z0-9_]*)/g,
  /os\.environ(?:\.get)?[\[(]\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]/g, /os\.getenv\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]/g];

const ENV_DECLARATION = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/;

const ENV_USE_FILE = /\.(js|jsx|ts|tsx|mjs|cjs|mts|vue|svelte|py)$/;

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
    if (!ENV_USE_FILE.test(f.rel)) continue;
    f.lines.forEach((line, i) => {
      for (const pattern of ENV_USE) for (const match of line.matchAll(pattern)) entry(captured(match, 1)).uses.push({ file: f.rel, line: i + 1 });
    });
  }
  return [...env.values()].sort((a, b) => a.name.localeCompare(b.name));
}

export function buildMap(ctx: Ctx, { light = false, findings = [], fingerprint = null }: { light?: boolean; findings?: Finding[]; fingerprint?: string | null } = {}): StanchMap {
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
    coverage: buildCoverage(ctx),
    fingerprint,
    scopePlan: { ...buildScopePlan(ctx, claims, { light, findings }), fingerprint },
  };
}
