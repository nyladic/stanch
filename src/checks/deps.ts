import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runTool, untrustedRoots, type ToolResult } from '../exec.js';
import type { Ctx, Finding, Severity } from '../types.js';
import { mk } from '../finding.js';
import { StanchError } from '../errors.js';
import { isRecord, parseJson } from '../parse.js';
import { auditSnapshotPath, auditedLockfile, npmAuditFindings } from './deps-npm.js';
import { LOCKFILES, TRIVY_FILES, SHRINKWRAP_NAME, NPM_LOCKFILE, BUN_LOCKFILE, OSV_VERSION_TIMEOUT_MS, OSV_SCAN_TIMEOUT_MS, OSV_MAX_BUFFER, OSV_IDS_SHOWN, ADVISORY_EVIDENCE_MAX_LENGTH, AUDIT_SEVERITY } from '../config.js';
import { emptyToUndefined } from '../text.js';
import { declaresDependencies, remedyFor } from './manifests.js';
import { collectMobile } from './mobile.js';

const CHECK = 'config.dependency_advisory';

const TRIVY_DEFAULT_BIN = 'trivy';

const TRIVY_SEVERITY: ReadonlyMap<string, Severity> = new Map<string, Severity>([['critical', 'critical'], ['high', 'high'], ['medium', 'medium'], ['low', 'low'], ['unknown', 'medium']]);

const OSV_DEFAULT_BIN = 'osv-scanner';

const OSV_DEFAULT_SEVERITY = 'moderate';

const SEVERITY_ORDER: readonly Severity[] = ['critical', 'high', 'medium', 'low'];

const BUN_NOTE = 'bun.lockb is a binary lockfile that no scanner here reads, so its dependencies were not checked for advisories (run "bun install --save-text-lockfile" and scan again, or run "bun audit")';

const NOT_APPLICABLE_NOTE = 'no package.json or lockfile, so there are no dependencies to check';

const base = (rel: string): string => rel.split('/').pop() ?? '';

// Each dependency manifest and the lockfiles that pin it. A manifest with none of them in its own folder or a parent
// folder (a workspace keeps one lockfile at its root) has versions nobody can check, so the report says so.
const MANIFEST_LOCKS: ReadonlyMap<string, readonly string[]> = new Map([
  ['package.json', ['package-lock.json', SHRINKWRAP_NAME, 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb']],
  ['composer.json', ['composer.lock']],
  ['Gemfile', ['Gemfile.lock']],
  ['Cargo.toml', ['Cargo.lock']],
  ['pubspec.yaml', ['pubspec.lock']],
  ['pyproject.toml', ['poetry.lock', 'uv.lock', 'pdm.lock', 'pylock.toml', 'requirements.txt']],
  ['setup.py', ['poetry.lock', 'uv.lock', 'pdm.lock', 'pylock.toml', 'requirements.txt']],
  ['Pipfile', ['Pipfile.lock']],
  ['mix.exs', ['mix.lock']],
  ['build.gradle', ['gradle.lockfile']],
  ['build.gradle.kts', ['gradle.lockfile']],
]);

const folderOf = (rel: string): string => rel.split('/').slice(0, -1).join('/');
const NESTED_SHRINKWRAP_NOTE = (rel: string): string => `${rel}: not checked for advisories, because the scan reads only the ${SHRINKWRAP_NAME} in the top folder. It pins that folder's versions, so there is no missing-lockfile finding for it. Run "cd ${folderOf(rel)} && npm audit" to check it`;
/** An npm-shrinkwrap.json below the top folder: the npm audit is never pointed at it, so it counts as pinned but not scanned. */
const nestedShrinkwraps = (paths: readonly string[]): string[] => paths.filter((rel) => rel !== SHRINKWRAP_NAME && base(rel) === SHRINKWRAP_NAME && !rel.includes('node_modules/') && !rel.includes('vendor/'));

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

const BY_HAND_NOTE = (rel: string): string => `${rel}: this Android wrapper has no gradle.lockfile, so its Gradle dependencies were not checked. The app's own dependencies are in its pubspec.lock or JS lockfile and are covered only if those files were scanned (see their own lines). To check the wrapper ones, run "cd android && ./gradlew dependencies --write-locks", then scan again.`;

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
    else if (!pinned) out.push({ rel, why: `${rel}: advisories were not checked because there is no lockfile (${orList(locks)})` });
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
function inIsolatedFolder(root: string, rel: string, run: (cwd: string, emptyFile: string) => ToolResult): ToolResult {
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
  const notRun = (rel: string, message: string): number => ctx.notRun.push({ check: CHECK, why: `${rel}: ${message}`, file: rel });
  const scannable = lockfiles.filter((rel) => {
    if (base(rel) !== BUN_LOCKFILE) return true;
    notRun(rel, BUN_NOTE);
    return false;
  });
  if (!scannable.length) return [];
  const roots = untrustedRoots(ctx.root);
  if (runTool(osvBinary(ctx), ['--version'], roots, { cwd: ctx.root, timeout: OSV_VERSION_TIMEOUT_MS }).error) {
    ctx.tools['osvScanner'] = 'not installed';
    for (const rel of scannable) notRun(rel, 'osv-scanner is not installed, so this lockfile was not checked for advisories');
    return [];
  }
  ctx.tools['osvScanner'] = 'ran';
  const npmRan = ctx.tools['npmAudit'] === 'ran' || ctx.tools['npmAudit'] === 'snapshot';
  const out: Finding[] = [];
  for (const rel of scannable) {
    let run: ToolResult;
    try {
      run = inIsolatedFolder(ctx.root, rel, (cwd, empty) => runTool(osvBinary(ctx), ['scan', '--config', empty, '--format', 'json', '-L', rel], roots, { cwd, timeout: OSV_SCAN_TIMEOUT_MS, maxBuffer: OSV_MAX_BUFFER }));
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
    if (npmRan && rel === auditedLockfile(ctx.root)) continue; // npm audit covers only the root lockfile it read; nested ones and the one it ignored keep their osv findings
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

function trivyFindings(ctx: Ctx, files: string[]): Finding[] {
  const notRun = (rel: string, message: string): number => ctx.notRun.push({ check: CHECK, why: `${rel}: not checked: ${message}`, file: rel });
  const roots = untrustedRoots(ctx.root);
  const trivy = emptyToUndefined(ctx.opts.trivyBin) ?? TRIVY_DEFAULT_BIN;
  if (runTool(trivy, ['--version'], roots, { cwd: ctx.root, timeout: OSV_VERSION_TIMEOUT_MS }).error) {
    ctx.tools['trivy'] = 'not installed';
    for (const rel of files) notRun(rel, 'osv-scanner cannot read it and Trivy is not installed');
    return [];
  }
  ctx.tools['trivy'] = 'ran';
  const out: Finding[] = [];
  for (const rel of files) {
    let run: ToolResult;
    try {
      run = inIsolatedFolder(ctx.root, rel, (cwd, empty) => runTool(trivy, ['fs', '--config', empty, '--ignorefile', empty, '--scanners', 'vuln', '--format', 'json', '--quiet', rel], roots, { cwd, timeout: OSV_SCAN_TIMEOUT_MS, maxBuffer: OSV_MAX_BUFFER }));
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

/** A manifest that lists packages but has no lockfile is a finding as well as a not-run note: the versions are unpinned, so a later install can pull a different or a hijacked release. The fix names the lockfile of the manager that manifest belongs to. */
function noLockfileFindings(ctx: Ctx, unlocked: readonly { rel: string }[]): Finding[] {
  return unlocked.filter(({ rel }) => declaresDependencies(ctx.byRel.get(rel)?.text, base(rel))).map(({ rel }) => {
    const remedy = remedyFor(base(rel), ctx.byRel.get(rel)?.text);
    return mk(ctx, {
      check: 'config.no_lockfile', resource: rel, severity: 'medium', confidence: 'certain', file: rel, line: 1,
      title: `No lockfile for ${rel}, so the versions of your dependencies are not pinned and could not be checked`, evidence: `${rel} lists dependencies and no ${orList(MANIFEST_LOCKS.get(base(rel)) ?? [])} sits beside it or above it`,
      fix: remedy ? `Install your dependencies once (${remedy.command}), commit the lockfile (${remedy.lockfile}), and scan again.` : 'Install your dependencies once, commit the lockfile, and scan again.' });
  });
}

export function advisories(ctx: Ctx): Finding[] {
  // No package.json means there is no dependency list to audit: not applicable, which is different from skipped.
  const all = unlockedManifests(ctx.allPaths, wrapperGradle(ctx));
  const unlocked = all.filter((entry) => !entry.byHand);
  const nested = nestedShrinkwraps(ctx.allPaths);
  if (!ctx.byRel.has('package.json') && !unlocked.length && !nested.length && !ctx.allPaths.some((rel) => LOCKFILES.has(base(rel)) || TRIVY_FILES.has(base(rel)) || rel === SHRINKWRAP_NAME)) { markNotApplicable(ctx); return []; }
  const noLock = noLockfileFindings(ctx, unlocked);
  // A manifest with no lockfile is recorded as not checked on every path below (--no-audit, no scanner, an audit snapshot): the lockfile is what pins the versions, whatever else was read.
  for (const { rel, why } of unlocked) ctx.notRun.push({ check: CHECK, why, file: rel });
  for (const rel of nested) ctx.notRun.push({ check: CHECK, why: NESTED_SHRINKWRAP_NOTE(rel), file: rel });
  if (ctx.opts.audit === false) {
    ctx.tools['npmAudit'] = 'skipped: disabled';
    ctx.tools['osvScanner'] = 'skipped: disabled';
    if (ctx.allPaths.some((rel) => TRIVY_FILES.has(base(rel)))) ctx.tools['trivy'] = 'skipped: disabled';
    ctx.notRun.push({ check: CHECK, why: 'dependency advisories disabled (--no-audit)' });
    return noLock;
  }
  for (const { why } of all.filter((entry) => entry.byHand)) (ctx.notApplicable ??= []).push({ check: BY_HAND_CHECK, why });
  const lockfiles = ctx.allPaths.filter((rel) => LOCKFILES.has(base(rel)));
  const trivyFiles = ctx.allPaths.filter((rel) => TRIVY_FILES.has(base(rel)));
  const snapshot = auditSnapshotPath(ctx);
  if (!lockfiles.length && !trivyFiles.length && !snapshot && !ctx.allPaths.includes(SHRINKWRAP_NAME)) {
    ctx.tools['npmAudit'] = 'skipped: no package-lock.json';
    return noLock;
  }
  const out: Finding[] = [...noLock];
  if (lockfiles.includes(NPM_LOCKFILE) || ctx.allPaths.includes(SHRINKWRAP_NAME) || snapshot) out.push(...npmAuditFindings(ctx));
  else ctx.tools['npmAudit'] = 'skipped: no package-lock.json';
  const npmOk = ctx.tools['npmAudit'] === 'ran' || ctx.tools['npmAudit'] === 'snapshot';
  const audited = auditedLockfile(ctx.root);
  const rest = lockfiles.filter((rel) => rel !== audited || !npmOk);
  if (rest.length) out.push(...osvFindings(ctx, rest));
  if (trivyFiles.length) out.push(...trivyFindings(ctx, trivyFiles));
  return out;
}
