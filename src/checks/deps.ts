import { spawnSync } from 'node:child_process';
import type { Ctx, Finding, Severity } from '../types.js';
import { mk } from '../finding.js';
import { StanchError } from '../errors.js';
import { isRecord, parseJson } from '../parse.js';
import { auditSnapshotPath, npmAuditFindings } from './deps-npm.js';
import { NPM_LOCKFILE, BUN_LOCKFILE, OSV_VERSION_TIMEOUT_MS, OSV_SCAN_TIMEOUT_MS, OSV_MAX_BUFFER, OSV_IDS_SHOWN, AUDIT_SEVERITY } from '../config.js';
import { emptyToUndefined } from '../text.js';

const CHECK = 'config.dependency_advisory';

const LOCKFILES: ReadonlySet<string> = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'poetry.lock', 'Cargo.lock', 'Gemfile.lock', 'composer.lock', 'uv.lock', 'go.sum']);

const OSV_DEFAULT_BIN = 'osv-scanner';

const OSV_DEFAULT_SEVERITY = 'moderate';

const SEVERITY_ORDER: readonly Severity[] = ['critical', 'high', 'medium', 'low'];

const BUN_NOTE = 'bun.lockb is a binary lockfile that no scanner here reads, so its dependencies were not checked for advisories (run "bun install --save-text-lockfile" and scan again, or run "bun audit")';

const NO_LOCKFILE_NOTE = 'no lockfile found (package-lock.json, pnpm-lock.yaml, yarn.lock or bun.lockb), so installed dependency versions were not checked for advisories';

const NOT_APPLICABLE_NOTE = 'no package.json or lockfile, so there are no dependencies to check';

const base = (rel: string): string => rel.split('/').pop() ?? '';

// ---- osv-scanner, for the lockfiles npm audit does not cover

interface OsvPackage { name: string; version: string; advisoryIds: string[]; severities: Severity[] }

const listOf = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);

function osvSeverity(advisory: unknown): Severity {
  const details = isRecord(advisory) && isRecord(advisory['database_specific']) ? advisory['database_specific']['severity'] : undefined;
  const label = typeof details === 'string' && details ? details : OSV_DEFAULT_SEVERITY;
  return AUDIT_SEVERITY.get(label.toLowerCase()) ?? 'medium';
}

function parseOsvPackage(raw: unknown): OsvPackage | null {
  if (!isRecord(raw) || !isRecord(raw['package'])) return null;
  const { name, version } = raw['package'];
  if (typeof name !== 'string' || typeof version !== 'string') return null;
  const advisories = listOf(raw['vulnerabilities']);
  if (!advisories.length) return null;
  const advisoryIds = advisories.map((advisory) => (isRecord(advisory) && typeof advisory['id'] === 'string' ? advisory['id'] : ''));
  return { name, version, advisoryIds, severities: advisories.map(osvSeverity) };
}

/** Every vulnerable package an osv-scanner JSON report lists, or null when the text is not JSON. */
function parseOsvReport(text: string): OsvPackage[] | null {
  let json: unknown;
  try {
    json = parseJson(text);
  } catch (error) {
    if (error instanceof StanchError) return null;
    throw error;
  }
  const results = isRecord(json) ? listOf(json['results']) : [];
  return results.flatMap((result) => (isRecord(result) ? listOf(result['packages']) : [])).map(parseOsvPackage).filter((pkg): pkg is OsvPackage => pkg !== null);
}

const osvBinary = (ctx: Ctx): string => emptyToUndefined(ctx.opts.osvBin) ?? OSV_DEFAULT_BIN;

function osvFinding(ctx: Ctx, pkg: OsvPackage, lockfile: string): Finding | null {
  const top = SEVERITY_ORDER.find((severity) => pkg.severities.includes(severity)) ?? 'medium';
  if (top === 'low') return null;
  return mk(ctx, { check: CHECK, resource: pkg.name, severity: top, confidence: 'certain', file: lockfile, line: 1,
    title: `${pkg.name} ${pkg.version} has ${pkg.advisoryIds.length} known advisories`, evidence: pkg.advisoryIds.slice(0, OSV_IDS_SHOWN).join(', '), fix: 'Upgrade to a patched version.' });
}

function osvFindings(ctx: Ctx, lockfiles: string[]): Finding[] {
  const notRun = (rel: string, message: string): number => ctx.notRun.push({ check: CHECK, why: `${rel}: ${message}` });
  const scannable = lockfiles.filter((rel) => {
    if (base(rel) !== BUN_LOCKFILE) return true;
    notRun(rel, BUN_NOTE);
    return false;
  });
  if (!scannable.length) return [];
  const binary = osvBinary(ctx);
  if (spawnSync(binary, ['--version'], { encoding: 'utf8', timeout: OSV_VERSION_TIMEOUT_MS }).error) {
    ctx.tools['osvScanner'] = 'not installed';
    for (const rel of scannable) notRun(rel, 'osv-scanner is not installed, so this lockfile was not checked for advisories');
    return [];
  }
  ctx.tools['osvScanner'] = 'ran';
  const npmRan = ctx.tools['npmAudit'] === 'ran' || ctx.tools['npmAudit'] === 'snapshot';
  const out: Finding[] = [];
  for (const rel of scannable) {
    const run = spawnSync(binary, ['scan', '--format', 'json', '-L', rel], { cwd: ctx.root, encoding: 'utf8', timeout: OSV_SCAN_TIMEOUT_MS, maxBuffer: OSV_MAX_BUFFER });
    const packages = parseOsvReport(run.stdout);
    if (!packages) {
      ctx.tools['osvScanner'] = 'failed: no JSON';
      ctx.errors.push(`osv-scanner returned no JSON for ${rel}`);
      notRun(rel, 'osv-scanner returned no JSON');
      continue;
    }
    if (npmRan && base(rel) === NPM_LOCKFILE) continue;
    for (const pkg of packages) {
      const finding = osvFinding(ctx, pkg, rel);
      if (finding) out.push(finding);
    }
  }
  return out;
}

// ---- which scanners apply

function markNotApplicable(ctx: Ctx): void {
  ctx.tools['npmAudit'] = 'not applicable: no package.json';
  (ctx.notApplicable ??= []).push({ check: CHECK, why: NOT_APPLICABLE_NOTE });
}

export function advisories(ctx: Ctx): Finding[] {
  // No package.json means there is no dependency list to audit: not applicable, which is different from skipped.
  if (!ctx.byRel.has('package.json') && !ctx.allPaths.some((rel) => LOCKFILES.has(base(rel)))) { markNotApplicable(ctx); return []; }
  if (ctx.opts.audit === false) {
    ctx.tools['npmAudit'] = 'skipped: disabled';
    ctx.tools['osvScanner'] = 'skipped: disabled';
    ctx.notRun.push({ check: CHECK, why: 'dependency advisories disabled (--no-audit)' });
    return [];
  }
  const lockfiles = ctx.allPaths.filter((rel) => LOCKFILES.has(base(rel)));
  const snapshot = auditSnapshotPath(ctx);
  if (!lockfiles.length && !snapshot) {
    ctx.tools['npmAudit'] = 'skipped: no package-lock.json';
    ctx.notRun.push({ check: CHECK, why: NO_LOCKFILE_NOTE });
    return [];
  }
  const out: Finding[] = [];
  if (lockfiles.includes(NPM_LOCKFILE) || snapshot) out.push(...npmAuditFindings(ctx));
  else ctx.tools['npmAudit'] = 'skipped: no package-lock.json';
  const npmOk = ctx.tools['npmAudit'] === 'ran' || ctx.tools['npmAudit'] === 'snapshot';
  const rest = lockfiles.filter((rel) => rel !== NPM_LOCKFILE || !npmOk);
  if (rest.length) out.push(...osvFindings(ctx, rest));
  return out;
}
