import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { findTool, pathKey, trustedPath } from '../exec.js';
import { copyEnv } from '../env.js';
import type { Ctx, Finding, Severity } from '../types.js';
import { mk } from '../finding.js';
import { StanchError } from '../errors.js';
import { isRecord, parseJson } from '../parse.js';
import { auditSnapshotPath, npmAuditFindings } from './deps-npm.js';
import { NPM_LOCKFILE, BUN_LOCKFILE, OSV_VERSION_TIMEOUT_MS, OSV_SCAN_TIMEOUT_MS, OSV_MAX_BUFFER, OSV_IDS_SHOWN, ADVISORY_EVIDENCE_MAX_LENGTH, AUDIT_SEVERITY } from '../config.js';
import { emptyToUndefined } from '../text.js';
import { collectMobile } from './mobile.js';

const CHECK = 'config.dependency_advisory';

// Every file osv-scanner documents, one call each. go.mod is the Go file (osv-scanner does not read go.sum). requirements.txt and pom.xml are manifests, so their versions are best effort.
const LOCKFILES: ReadonlySet<string> = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'bun.lock', 'go.mod', 'requirements.txt', 'poetry.lock', 'Pipfile.lock', 'pdm.lock', 'pylock.toml', 'uv.lock', 'Cargo.lock', 'Gemfile.lock', 'composer.lock',
  'pom.xml', 'gradle.lockfile', 'packages.lock.json', 'packages.config', 'pubspec.lock', 'mix.lock', 'conan.lock']);

// Swift and CocoaPods files osv-scanner cannot read. Trivy reads them when it is installed.
const TRIVY_FILES: ReadonlySet<string> = new Set(['Package.resolved', 'Podfile.lock']);

const TRIVY_DEFAULT_BIN = 'trivy';

const TRIVY_SEVERITY: ReadonlyMap<string, Severity> = new Map<string, Severity>([['critical', 'critical'], ['high', 'high'], ['medium', 'medium'], ['low', 'low'], ['unknown', 'medium']]);

const OSV_DEFAULT_BIN = 'osv-scanner';

const OSV_DEFAULT_SEVERITY = 'moderate';

const SEVERITY_ORDER: readonly Severity[] = ['critical', 'high', 'medium', 'low'];

const BUN_NOTE = 'bun.lockb is a binary lockfile that no scanner here reads, so its dependencies were not checked for advisories (run "bun install --save-text-lockfile" and scan again, or run "bun audit")';

const NO_LOCKFILE_NOTE = 'no lockfile found (package-lock.json, pnpm-lock.yaml, yarn.lock or bun.lockb), so installed dependency versions were not checked for advisories';

const NOT_APPLICABLE_NOTE = 'no package.json or lockfile, so there are no dependencies to check';

const base = (rel: string): string => rel.split('/').pop() ?? '';

// Each dependency manifest and the lockfiles that pin it. A manifest with none of them in its own folder or a parent
// folder (a workspace keeps one lockfile at its root) has versions nobody can check, so the report says so.
const MANIFEST_LOCKS: ReadonlyMap<string, readonly string[]> = new Map([
  ['package.json', ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb']],
  ['composer.json', ['composer.lock']],
  ['Gemfile', ['Gemfile.lock']],
  ['Cargo.toml', ['Cargo.lock']],
  ['pubspec.yaml', ['pubspec.lock']],
  ['pyproject.toml', ['poetry.lock', 'uv.lock', 'pdm.lock', 'pylock.toml', 'requirements.txt']],
  ['Pipfile', ['Pipfile.lock']],
  ['mix.exs', ['mix.lock']],
  ['build.gradle', ['gradle.lockfile']],
  ['build.gradle.kts', ['gradle.lockfile']],
]);

const folderOf = (rel: string): string => rel.split('/').slice(0, -1).join('/');
const orList = (names: readonly string[]): string => (names.length <= 1 ? names.join('') : `${names.slice(0, -1).join(', ')} or ${names.at(-1) ?? ''}`);

const WRAPPER_GRADLE = /^(.*\/)?android\/(app\/)?build\.gradle(\.kts)?$/;
const BY_HAND_CHECK = 'dependency_advisory_by_hand';

/**
 * The Android wrapper Gradle file of a Flutter, React Native or Expo app: android/build.gradle or android/app/build.gradle (or .kts)
 * in the folder that holds the app's pubspec.yaml (Flutter) or package.json (React Native or Expo). The platforms come from
 * collectMobile, the detection mobile.ts already has (pubspec.yaml with flutter, package.json with react-native or expo), not a new guess.
 * The app's own dependencies are in pubspec.lock or the JS lockfile, which are checked, so this file is a note to check by hand, not a blocker.
 */
function wrapperGradle(ctx: Ctx): (rel: string) => boolean {
  const platforms = new Set(collectMobile(ctx).platforms);
  const present = new Set(ctx.allPaths);
  return (rel) => {
    const match = WRAPPER_GRADLE.exec(rel);
    if (!match) return false;
    const home = match[1] ?? '';
    return (platforms.has('flutter') && present.has(`${home}pubspec.yaml`)) || ((platforms.has('react-native') || platforms.has('expo')) && present.has(`${home}package.json`));
  };
}

const BY_HAND_NOTE = (rel: string): string => `${rel}: this Android wrapper has no gradle.lockfile, so its Gradle dependencies were not checked (the app's own dependencies are in its pubspec.lock or JS lockfile, which were). To check them, run "cd android && ./gradlew dependencies --write-locks", then scan again.`;

/** Manifests whose lockfile is missing from their folder and every parent folder, with the note for each. A wrapper Gradle file goes to byHand. */
function unlockedManifests(paths: readonly string[], isWrapper: (rel: string) => boolean = () => false): { rel: string; why: string; byHand?: true }[] {
  const present = new Set(paths);
  const out: { rel: string; why: string; byHand?: true }[] = [];
  for (const rel of paths) {
    const locks = MANIFEST_LOCKS.get(base(rel));
    if (!locks || rel.includes('node_modules/') || rel.includes('vendor/')) continue;
    const parts = folderOf(rel).split('/').filter(Boolean);
    let pinned = false;
    for (let depth = parts.length; depth >= 0 && !pinned; depth -= 1) {
      const dir = parts.slice(0, depth).join('/');
      pinned = locks.some((lock) => present.has(dir ? `${dir}/${lock}` : lock));
    }
    if (!pinned && isWrapper(rel)) out.push({ rel, why: BY_HAND_NOTE(rel), byHand: true });
    else if (!pinned) out.push({ rel, why: `${rel}: not checked: no lockfile (${orList(locks)}), so its dependency versions were not checked for advisories` });
  }
  return out;
}

// ---- osv-scanner, for the lockfiles npm audit does not cover

/** One advisory as every name it is known by: the database id first, then each alias (CVE, GHSA, RUSTSEC, PYSEC and so on). */
type AdvisoryNames = string[];

interface OsvPackage { name: string; version: string; advisories: AdvisoryNames[]; severities: Severity[] }

const listOf = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);

function osvSeverity(advisory: unknown): Severity {
  const details = isRecord(advisory) && isRecord(advisory['database_specific']) ? advisory['database_specific']['severity'] : undefined;
  const label = typeof details === 'string' && details ? details : OSV_DEFAULT_SEVERITY;
  return AUDIT_SEVERITY.get(label.toLowerCase()) ?? 'medium';
}

function namesOf(advisory: unknown): AdvisoryNames {
  if (!isRecord(advisory)) return [];
  const id = typeof advisory['id'] === 'string' ? [advisory['id']] : [];
  const aliases = listOf(advisory['aliases']).filter((alias): alias is string => typeof alias === 'string' && alias !== '');
  return [...new Set([...id, ...aliases])];
}

/** The evidence line: each advisory shown with every alias, so a user searching a CVE finds it. */
function advisoryEvidence(pkg: OsvPackage): string {
  const shown = pkg.advisories.slice(0, OSV_IDS_SHOWN).map(([id = '', ...aliases]) => (aliases.length ? `${id} (${aliases.join(', ')})` : id));
  const more = pkg.advisories.length - OSV_IDS_SHOWN;
  return `${shown.join('; ')}${more > 0 ? `; and ${more} more` : ''}`;
}

function parseOsvPackage(raw: unknown): OsvPackage | null {
  if (!isRecord(raw) || !isRecord(raw['package'])) return null;
  const { name, version } = raw['package'];
  if (typeof name !== 'string' || typeof version !== 'string') return null;
  const advisories = listOf(raw['vulnerabilities']);
  if (!advisories.length) return null;
  return { name, version, advisories: advisories.map(namesOf), severities: advisories.map(osvSeverity) };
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

/**
 * Run a scanner from an empty temp folder that holds only a copy of the one file it scans, at the same relative path, and
 * an empty config file. The repository's own osv-scanner.toml, trivy.yaml and .trivyignore are then never read, and the
 * caller also passes the empty files by flag. A file that is a link or cannot be copied throws, and the caller reports
 * the check as not run. The folder is always removed.
 */
function inIsolatedFolder(root: string, rel: string, run: (cwd: string, emptyFile: string) => SpawnSyncReturns<string>): SpawnSyncReturns<string> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-scan-'));
  try {
    const from = path.join(root, rel);
    if (!fs.lstatSync(from).isFile()) throw new Error('it is a link or not a plain file');
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.copyFileSync(from, path.join(dir, rel), fs.constants.COPYFILE_EXCL);
    const emptyFile = path.join(dir, '.stanch-empty');
    fs.writeFileSync(emptyFile, '');
    return run(dir, emptyFile);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const isolationFailure = (error: unknown): string => (error instanceof Error ? error.message : String(error)).split('\n')[0] ?? 'unknown error';

function osvFinding(ctx: Ctx, pkg: OsvPackage, lockfile: string): Finding | null {
  const top = SEVERITY_ORDER.find((severity) => pkg.severities.includes(severity)) ?? 'medium';
  if (top === 'low') return null;
  return mk(ctx, { check: CHECK, resource: pkg.name, severity: top, confidence: 'certain', file: lockfile, line: 1,
    title: `${pkg.name} ${pkg.version} has ${pkg.advisories.length} known ${pkg.advisories.length === 1 ? 'advisory' : 'advisories'}`, evidence: advisoryEvidence(pkg), evidenceMax: ADVISORY_EVIDENCE_MAX_LENGTH, fix: 'Upgrade to a patched version.' });
}

function osvFindings(ctx: Ctx, lockfiles: string[]): Finding[] {
  const notRun = (rel: string, message: string): number => ctx.notRun.push({ check: CHECK, why: `${rel}: ${message}` });
  const scannable = lockfiles.filter((rel) => {
    if (base(rel) !== BUN_LOCKFILE) return true;
    notRun(rel, BUN_NOTE);
    return false;
  });
  if (!scannable.length) return [];
  const binary = findTool(osvBinary(ctx), ctx.root);
  if (binary === null || spawnSync(binary, ['--version'], { env: toolEnv(ctx.root), encoding: 'utf8', timeout: OSV_VERSION_TIMEOUT_MS }).error) {
    ctx.tools['osvScanner'] = 'not installed';
    for (const rel of scannable) notRun(rel, 'osv-scanner is not installed, so this lockfile was not checked for advisories');
    return [];
  }
  ctx.tools['osvScanner'] = 'ran';
  const npmRan = ctx.tools['npmAudit'] === 'ran' || ctx.tools['npmAudit'] === 'snapshot';
  const out: Finding[] = [];
  for (const rel of scannable) {
    let run: SpawnSyncReturns<string>;
    try {
      run = inIsolatedFolder(ctx.root, rel, (cwd, empty) => spawnSync(binary, ['scan', '--config', empty, '--format', 'json', '-L', rel], { cwd, env: toolEnv(ctx.root), encoding: 'utf8', timeout: OSV_SCAN_TIMEOUT_MS, maxBuffer: OSV_MAX_BUFFER }));
    } catch (error) {
      notRun(rel, `osv-scanner could not run in isolation (${isolationFailure(error)}), so this lockfile was not checked for advisories`);
      continue;
    }
    const packages = parseOsvReport(run.stdout);
    if (!packages) {
      ctx.tools['osvScanner'] = 'failed: no JSON';
      ctx.errors.push(`osv-scanner returned no JSON for ${rel}`);
      notRun(rel, 'osv-scanner returned no JSON');
      continue;
    }
    if (npmRan && rel === NPM_LOCKFILE) continue; // npm audit covers only the root lockfile; nested ones keep their osv findings
    for (const pkg of packages) {
      const finding = osvFinding(ctx, pkg, rel);
      if (finding) out.push(finding);
    }
  }
  return out;
}

// ---- Trivy, for Package.resolved and Podfile.lock

/** Every vulnerable package a Trivy JSON report lists (Results[].Vulnerabilities[]), or null when the text is not JSON. */
function parseTrivyReport(text: string): OsvPackage[] | null {
  let json: unknown;
  try {
    json = parseJson(text);
  } catch (error) {
    if (error instanceof StanchError) return null;
    throw error;
  }
  const byPackage = new Map<string, OsvPackage>();
  for (const result of isRecord(json) ? listOf(json['Results']) : []) {
    for (const vuln of isRecord(result) ? listOf(result['Vulnerabilities']) : []) {
      if (!isRecord(vuln) || typeof vuln['PkgName'] !== 'string' || typeof vuln['VulnerabilityID'] !== 'string') continue;
      const version = typeof vuln['InstalledVersion'] === 'string' ? vuln['InstalledVersion'] : '';
      const key = `${vuln['PkgName']}\0${version}`;
      const pkg = byPackage.get(key) ?? { name: vuln['PkgName'], version, advisories: [], severities: [] };
      pkg.advisories.push([vuln['VulnerabilityID']]); // Trivy names each vulnerability once, with no alias list
      pkg.severities.push(TRIVY_SEVERITY.get(String(vuln['Severity']).toLowerCase()) ?? 'medium');
      byPackage.set(key, pkg);
    }
  }
  return [...byPackage.values()];
}

/** The environment for a scanner: PATH holds only folders outside the scanned project. */
const toolEnv = (root: string): Record<string, string> => ({ ...copyEnv(), [pathKey()]: trustedPath(root) });

function trivyFindings(ctx: Ctx, files: string[]): Finding[] {
  const notRun = (rel: string, message: string): number => ctx.notRun.push({ check: CHECK, why: `${rel}: not checked: ${message}` });
  const binary = findTool(emptyToUndefined(ctx.opts.trivyBin) ?? TRIVY_DEFAULT_BIN, ctx.root);
  if (binary === null || spawnSync(binary, ['--version'], { env: toolEnv(ctx.root), encoding: 'utf8', timeout: OSV_VERSION_TIMEOUT_MS }).error) {
    ctx.tools['trivy'] = 'not installed';
    for (const rel of files) notRun(rel, 'osv-scanner cannot read it and Trivy is not installed');
    return [];
  }
  ctx.tools['trivy'] = 'ran';
  const out: Finding[] = [];
  for (const rel of files) {
    let run: SpawnSyncReturns<string>;
    try {
      run = inIsolatedFolder(ctx.root, rel, (cwd, empty) => spawnSync(binary, ['fs', '--config', empty, '--ignorefile', empty, '--scanners', 'vuln', '--format', 'json', '--quiet', rel], { cwd, env: toolEnv(ctx.root), encoding: 'utf8', timeout: OSV_SCAN_TIMEOUT_MS, maxBuffer: OSV_MAX_BUFFER }));
    } catch (error) {
      notRun(rel, `trivy could not run in isolation (${isolationFailure(error)})`);
      continue;
    }
    const packages = parseTrivyReport(run.stdout);
    if (!packages) {
      ctx.tools['trivy'] = 'failed: no JSON';
      ctx.errors.push(`trivy returned no JSON for ${rel}`);
      notRun(rel, 'trivy returned no JSON');
      continue;
    }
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
  const all = unlockedManifests(ctx.allPaths, wrapperGradle(ctx));
  const unlocked = all.filter((entry) => !entry.byHand);
  if (!ctx.byRel.has('package.json') && !unlocked.length && !ctx.allPaths.some((rel) => LOCKFILES.has(base(rel)) || TRIVY_FILES.has(base(rel)))) { markNotApplicable(ctx); return []; }
  if (ctx.opts.audit === false) {
    ctx.tools['npmAudit'] = 'skipped: disabled';
    ctx.tools['osvScanner'] = 'skipped: disabled';
    if (ctx.allPaths.some((rel) => TRIVY_FILES.has(base(rel)))) ctx.tools['trivy'] = 'skipped: disabled';
    ctx.notRun.push({ check: CHECK, why: 'dependency advisories disabled (--no-audit)' });
    return [];
  }
  for (const { why } of all.filter((entry) => entry.byHand)) (ctx.notApplicable ??= []).push({ check: BY_HAND_CHECK, why });
  const lockfiles = ctx.allPaths.filter((rel) => LOCKFILES.has(base(rel)));
  const trivyFiles = ctx.allPaths.filter((rel) => TRIVY_FILES.has(base(rel)));
  const snapshot = auditSnapshotPath(ctx);
  if (!lockfiles.length && !trivyFiles.length && !snapshot) {
    ctx.tools['npmAudit'] = 'skipped: no package-lock.json';
    if (ctx.byRel.has('package.json')) ctx.notRun.push({ check: CHECK, why: NO_LOCKFILE_NOTE });
    for (const { rel, why } of unlocked) if (rel !== 'package.json' || !ctx.byRel.has('package.json')) ctx.notRun.push({ check: CHECK, why });
    return [];
  }
  for (const { rel, why } of unlocked) if (!(rel === 'package.json' && snapshot)) ctx.notRun.push({ check: CHECK, why });
  const out: Finding[] = [];
  if (lockfiles.includes(NPM_LOCKFILE) || snapshot) out.push(...npmAuditFindings(ctx));
  else ctx.tools['npmAudit'] = 'skipped: no package-lock.json';
  const npmOk = ctx.tools['npmAudit'] === 'ran' || ctx.tools['npmAudit'] === 'snapshot';
  const rest = lockfiles.filter((rel) => rel !== NPM_LOCKFILE || !npmOk);
  if (rest.length) out.push(...osvFindings(ctx, rest));
  if (trivyFiles.length) out.push(...trivyFindings(ctx, trivyFiles));
  return out;
}
