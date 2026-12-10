// Reads `npm audit` (or a saved copy of its JSON) and turns each vulnerable package into a finding.
import os from 'node:os';
import { runTool, untrustedRoots, type ToolResult } from '../exec.js';
import { readEnv } from '../env.js';
import { AUDIT_SNAPSHOT_ENV } from '../config.js';
import fs from 'node:fs';
import path from 'node:path';
import { readInside } from '../fsutil.js';
import type { Ctx, Finding, Severity } from '../types.js';
import { mk, isTestPath } from '../finding.js';
import { isJs } from '../context.js';
import { ERROR_CODES, StanchError } from '../errors.js';
import { isRecord, parseJson } from '../parse.js';
import { compareVersions, formatVersion, parseVersion, patchedFrom } from './deps-version.js';
import type { Version } from './deps-version.js';
import { SHRINKWRAP_NAME, AUDIT_SEVERITY, MEDIUM_RANK, NPM_AUDIT_TIMEOUT_MS, AUDIT_MAX_BUFFER, LOCKFILE_NAME, PACKAGE_JSON, ERROR_SUMMARY_LENGTH, IDS_SHOWN, TITLES_SHOWN, AFFECTED_SHOWN } from '../config.js';
import { emptyToUndefined, errorDetail } from '../text.js';

const NPM_AUDIT_ARGS = ['audit', '--json', '--package-lock-only'] as const;

const ADVISORY_ID = /GHSA-[a-z0-9-]+/i;

const IMPORT_SOURCE = /(?:\bfrom\s*|\bimport\s*(?:\(\s*)?|\brequire\s*\(\s*)['"]((?:@[\w.-]+\/)?[\w.-]+)(?:\/[^'"]*)?['"]/g;

const BUILD_FILE_NAME = /(^|\/)(?:[\w.-]+\.config|\.eslintrc|\.prettierrc|postcss\.config|babel\.config)[\w.-]*\.[cm]?[jt]s$/;

const BUILD_FOLDER = /(^|\/)(?:scripts?|tools|bin|e2e|\.github)\//;

// Build and test tooling: with no lockfile saying otherwise, one that is not a runtime dependency is dev-only.
const BUILD_TOOLS: ReadonlySet<string> = new Set(['glob', 'minimatch', 'postcss', 'esbuild', 'rollup', 'vite', 'webpack', 'terser', 'rimraf', 'picomatch', 'braces', 'micromatch', 'babel', 'browserslist', 'brace-expansion', 'esbuild-wasm', 'vitest', 'jest', 'eslint']);

// Import reachability. A package that no runtime source file imports, and that is either build tooling or
// imported only by build files (config files, scripts, tests), cannot reach a deployed server or browser.
const BUILD_TIME: ReadonlySet<string> = new Set([...BUILD_TOOLS, 'typescript', 'tailwindcss', 'autoprefixer', 'prettier', 'postcss-load-config', 'cssnano', 'sass', 'ts-node', 'tsx']);

const DEPS_NPM_SEVERITY_RANK: readonly Severity[] = ['low', 'medium', 'high', 'critical'];

const textOf = (value: unknown): string | undefined => (typeof value === 'string' ? value : undefined);

// ---- the audit report

interface AuditVia { url: string; title: string; range: string }
interface AuditFix { name: string; version: string }
interface AuditVuln { severity: string; range: string; isDirect: boolean; via: AuditVia[]; viaNames: string[]; fix: AuditFix | null }
type AuditReport = { ok: true; vulnerabilities: Map<string, AuditVuln> } | { ok: false; reason: string };

function parseVia(raw: unknown): AuditVia | null {
  return isRecord(raw) ? { url: textOf(raw['url']) ?? '', title: textOf(raw['title']) ?? '', range: textOf(raw['range']) ?? '' } : null;
}

function parseFix(raw: unknown): AuditFix | null {
  if (!isRecord(raw)) return null;
  return { name: textOf(raw['name']) ?? '', version: textOf(raw['version']) ?? '' };
}

function parseVuln(raw: unknown): AuditVuln {
  const o = isRecord(raw) ? raw : {};
  const via: unknown[] = Array.isArray(o['via']) ? o['via'] : [];
  return {
    severity: textOf(o['severity']) ?? '', range: textOf(o['range']) ?? '', isDirect: Boolean(o['isDirect']),
    via: via.map(parseVia).filter((entry): entry is AuditVia => entry !== null), viaNames: via.filter((entry): entry is string => typeof entry === 'string'),
    fix: parseFix(o['fixAvailable']),
  };
}

function parseAuditReport(raw: string): AuditReport {
  let json: unknown;
  try {
    json = parseJson(raw);
  } catch (error) {
    if (error instanceof StanchError) return { ok: false, reason: 'npm audit returned no JSON' };
    throw error;
  }
  const report = isRecord(json) ? json : {};
  const vulnerabilities = report['vulnerabilities'];
  if (report['error'] || !isRecord(vulnerabilities)) {
    const error = isRecord(report['error']) ? report['error'] : {};
    const summary = emptyToUndefined(textOf(error['summary'])) ?? emptyToUndefined(textOf(error['code'])) ?? 'no vulnerabilities field';
    return { ok: false, reason: `npm audit failed: ${summary.slice(0, ERROR_SUMMARY_LENGTH)}` };
  }
  return { ok: true, vulnerabilities: new Map(Object.entries(vulnerabilities).map(([name, vuln]) => [name, parseVuln(vuln)])) };
}

function failAudit(ctx: Ctx, message: string): Finding[] {
  ctx.tools['npmAudit'] = `failed: ${message}`;
  ctx.errors.push(message);
  ctx.notRun.push({ check: 'config.dependency_advisory', why: message });
  return [];
}

/**
 * The one lockfile npm reads: `npm-shrinkwrap.json` takes precedence over `package-lock.json` when both exist. A link counts
 * as present, so it is refused by name rather than skipped for the other file.
 */
export function auditedLockfile(root: string): string {
  try { fs.lstatSync(path.join(root, SHRINKWRAP_NAME)); return SHRINKWRAP_NAME; } catch { return LOCKFILE_NAME; }
}

/**
 * Run `run` in a fresh folder that holds copies of package.json and the lockfile and an empty project `.npmrc`. npm reads a
 * project `.npmrc` from the folder it runs in, and in the project that file could name a registry and send a token from the
 * environment to it. The user's own npm config (their home folder and the environment) still applies, so the audit goes
 * where the user's npm would send it. A package.json or lockfile that is a link is refused, and the folder is always removed.
 */
export function auditInIsolation<T>(root: string, run: (cwd: string) => T): T {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-npm-audit-'));
  try {
    // Only package.json and the one lockfile npm reads are copied, never a `.npmrc` and never the lockfile npm would ignore.
    for (const name of [PACKAGE_JSON, auditedLockfile(root)]) {
      const from = path.join(root, name);
      let stat: fs.Stats;
      try { stat = fs.lstatSync(from); } catch { continue; }
      if (!stat.isFile()) throw new StanchError(ERROR_CODES.invalidInput, `${name} is a link or not a plain file, so npm audit did not read it`);
      fs.copyFileSync(from, path.join(dir, name), fs.constants.COPYFILE_EXCL);
    }
    // A lockfile alone leaves npm without a project, and npm then looks in parent folders for one.
    if (!fs.existsSync(path.join(dir, PACKAGE_JSON))) fs.writeFileSync(path.join(dir, PACKAGE_JSON), `${JSON.stringify({ name: 'stanch-audit', version: '0.0.0', private: true })}\n`);
    fs.writeFileSync(path.join(dir, '.npmrc'), '');
    return run(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** The audit JSON text, or null after recording why it could not be had. */
function readAuditText(ctx: Ctx, snapshot: string | undefined): string | null {
  if (snapshot) {
    try {
      const text = fs.readFileSync(snapshot, 'utf8');
      ctx.tools['npmAudit'] = 'snapshot';
      return text;
    } catch (error) {
      failAudit(ctx, `cannot read audit snapshot: ${errorDetail(error)}`);
      return null;
    }
  }
  let result: ToolResult;
  try {
    result = auditInIsolation(ctx.root, (cwd) => runTool(emptyToUndefined(ctx.opts.npmBin) ?? 'npm', [...NPM_AUDIT_ARGS], untrustedRoots(ctx.root), { cwd, timeout: NPM_AUDIT_TIMEOUT_MS, maxBuffer: AUDIT_MAX_BUFFER }));
  } catch (error) {
    failAudit(ctx, `npm audit could not run: ${error instanceof StanchError ? error.message : errorDetail(error)}`);
    return null;
  }
  if (result.error) {
    failAudit(ctx, `npm audit could not run: ${errorDetail(result.error)}`);
    return null;
  }
  ctx.tools['npmAudit'] = 'ran';
  ctx.tools['npmAuditLockfile'] = auditedLockfile(ctx.root);
  return result.stdout;
}

// ---- what the project says about each package

interface LockInfo { version: Version | null; dev: boolean | null }
type LockLookup = (name: string) => LockInfo;
const UNKNOWN_LOCK: LockInfo = { version: null, dev: null };

function readLockPackages(root: string): Map<string, { version: string | undefined; dev: unknown }> | null {
  let json: unknown;
  try {
    json = parseJson(readInside(root, auditedLockfile(root)).toString('utf8'));
  } catch (error) {
    // No readable lockfile only means the lookup has no answers; the advisory then falls back to package.json.
    if (error instanceof StanchError || error instanceof Error) return null;
    throw error;
  }
  const packages = isRecord(json) ? json['packages'] : undefined;
  if (!isRecord(packages)) return new Map();
  return new Map(Object.entries(packages).map(([key, entry]) => [key, isRecord(entry) ? { version: textOf(entry['version']), dev: entry['dev'] } : { version: undefined, dev: undefined }]));
}

function readLock(ctx: Ctx): LockLookup {
  const packages = readLockPackages(ctx.root);
  if (!packages) return () => UNKNOWN_LOCK;
  return (name) => {
    const keys = [...packages.keys()].filter((key) => key === `node_modules/${name}` || key.endsWith(`/node_modules/${name}`));
    const first = keys[0];
    if (first === undefined) return UNKNOWN_LOCK;
    const top = packages.get(`node_modules/${name}`) ?? packages.get(first);
    return { version: parseVersion(top?.version), dev: keys.every((key) => packages.get(key)?.dev === true) };
  };
}

const isDirectDev = (ctx: Ctx, name: string): boolean => Boolean(ctx.pkg?.devDependencies?.[name] && !ctx.pkg.dependencies?.[name] && !ctx.pkg.optionalDependencies?.[name]);
const isNotRuntime = (ctx: Ctx, name: string): boolean => BUILD_TOOLS.has(name) && !ctx.pkg?.dependencies?.[name] && !ctx.pkg?.optionalDependencies?.[name] && !ctx.pkg?.peerDependencies?.[name];
const lineInPackage = (ctx: Ctx, name: string): number => {
  const index = ctx.byRel.get(PACKAGE_JSON)?.lines.findIndex((line) => line.includes(`"${name}"`)) ?? -1;
  return index < 0 ? 1 : index + 1;
};
const isBuildFile = (rel: string): boolean => isTestPath(rel) || BUILD_FILE_NAME.test(rel) || BUILD_FOLDER.test(rel);

function importUse(ctx: Ctx): { runtime: Set<string>; build: Set<string> } {
  if (ctx.cache.importUse) return ctx.cache.importUse;
  const runtime = new Set<string>();
  const build = new Set<string>();
  for (const file of ctx.files) {
    if (!isJs(file.rel)) continue;
    const target = isBuildFile(file.rel) ? build : runtime;
    for (const match of file.text.matchAll(IMPORT_SOURCE)) target.add(match[1] ?? '');
  }
  ctx.cache.importUse = { runtime, build };
  return ctx.cache.importUse;
}

// ---- grouping

interface Group { rank: number; dependents: Set<string>; direct: boolean }

function rootsOf(vulns: ReadonlyMap<string, AuditVuln>, name: string, seen = new Set<string>()): string[] {
  const vuln = vulns.get(name);
  if (seen.has(name) || !vuln) return [];
  seen.add(name);
  if (vuln.via.length) return [name];
  return vuln.viaNames.flatMap((via) => rootsOf(vulns, via, seen));
}

/** Packages that are vulnerable only through another package are folded into that package's group. */
function groupByRoot(vulns: ReadonlyMap<string, AuditVuln>): Map<string, Group> {
  const groups = new Map<string, Group>();
  for (const [name, vuln] of vulns) {
    const roots = rootsOf(vulns, name);
    for (const root of roots.length ? roots : [name]) {
      const group = groups.get(root) ?? { rank: 0, dependents: new Set<string>(), direct: false };
      groups.set(root, group);
      group.rank = Math.max(group.rank, DEPS_NPM_SEVERITY_RANK.indexOf(AUDIT_SEVERITY.get(vuln.severity) ?? 'low'));
      if (name !== root) group.dependents.add(name);
      if (vuln.isDirect) group.direct = true;
    }
  }
  return groups;
}

// ---- one finding per vulnerable root

function firstPatched(vuln: AuditVuln, root: string, installed: Version | null): Version | null {
  const patched = vuln.via.map((via) => patchedFrom(via.range, installed)).filter((version): version is Version => version !== null);
  const highest = patched.sort(compareVersions).pop();
  const candidate = highest ?? (vuln.fix?.name === root ? parseVersion(vuln.fix.version) : null);
  return candidate && installed && compareVersions(candidate, installed) <= 0 ? null : candidate;
}

/** The sentence offering to upgrade a different package that carries the fix, when that would change the installed version. */
function alternativeFix(vuln: AuditVuln, root: string, lock: LockLookup): string {
  const fix = vuln.fix;
  if (!fix || fix.name === root) return '';
  const fixVersion = parseVersion(fix.version);
  const fixInstalled = lock(fix.name).version;
  return fixVersion && (!fixInstalled || compareVersions(fixVersion, fixInstalled) > 0) ? ` Or upgrade ${fix.name} to ${fix.version}.` : '';
}

function advisoryFinding(ctx: Ctx, root: string, group: Group, vuln: AuditVuln, lock: LockLookup): Finding | null {
  let severity: Severity = DEPS_NPM_SEVERITY_RANK[group.rank] ?? 'low';
  if (severity === 'low') return null;
  const ids = [...new Set(vuln.via.map((via) => ADVISORY_ID.exec(via.url)?.[0]).filter((id): id is string => Boolean(id)))].sort();
  const titles = [...new Set(vuln.via.map((via) => via.title).filter(Boolean))].sort();
  const installed = lock(root).version;
  const isDev = lock(root).dev ?? (isDirectDev(ctx, root) || isNotRuntime(ctx, root));
  const use = importUse(ctx);
  const isBuildOnly = !use.runtime.has(root) && (use.build.has(root) || (BUILD_TIME.has(root) && !ctx.pkg?.dependencies?.[root]));
  if ((isDev || isBuildOnly) && DEPS_NPM_SEVERITY_RANK.indexOf(severity) > MEDIUM_RANK) severity = 'medium';
  const fix = firstPatched(vuln, root, installed);
  const alternative = alternativeFix(vuln, root, lock);
  const count = ids.length || titles.length || 1;
  const scope = isDev ? ' (dev dependency)' : isBuildOnly ? ' (build-time only: no app code imports it)' : '';
  const finding = mk(ctx, { check: 'config.dependency_advisory', resource: root, severity, confidence: 'certain', file: PACKAGE_JSON, line: lineInPackage(ctx, root),
    title: `${root} ${vuln.range} has ${count} known advisories${group.direct || vuln.isDirect ? '' : ' (indirect)'}${scope}`.replace(/\s+/g, ' '),
    evidence: `${ids.slice(0, IDS_SHOWN).join(', ')}${ids.length ? '; ' : ''}${titles.slice(0, TITLES_SHOWN).join('; ')}${group.dependents.size ? `; also affects ${[...group.dependents].sort().slice(0, AFFECTED_SHOWN).join(', ')}` : ''}`,
    fix: fix ? `Upgrade ${root} to ${formatVersion(fix)} or later.${alternative}` : `Upgrade ${root} to a patched version.${alternative}` });
  return isDev || isBuildOnly ? { ...finding, devOnly: true } : finding;
}

/** The saved audit JSON to read instead of running npm, from the scan option or the environment. */
export const auditSnapshotPath = (ctx: Ctx): string | undefined => emptyToUndefined(ctx.opts.auditSnapshot) ?? emptyToUndefined(readEnv(AUDIT_SNAPSHOT_ENV));

export function npmAuditFindings(ctx: Ctx): Finding[] {
  const snapshot = auditSnapshotPath(ctx);
  const raw = readAuditText(ctx, snapshot);
  if (raw === null) return [];
  const report = parseAuditReport(raw);
  if (!report.ok) return failAudit(ctx, report.reason);
  const lock = readLock(ctx);
  const out: Finding[] = [];
  for (const [root, group] of [...groupByRoot(report.vulnerabilities)].sort(([a], [b]) => a.localeCompare(b))) {
    const vuln = report.vulnerabilities.get(root);
    const finding = vuln ? advisoryFinding(ctx, root, group, vuln, lock) : null;
    if (finding) out.push(finding);
  }
  return out;
}
