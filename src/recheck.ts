// Re-check: what changed since the last complete full run, and what that run's review still covers.
// Hashes are of file bytes, not of git, so an uncommitted edit counts as a change.
import crypto from 'node:crypto';
import path from 'node:path';
import { FILES, AI_PASSES, RECHECK_MAX_SHARE, WINDOW_LINES } from './config.js';
import { readMaskedValue } from './envelope.js';
import { privateFile, readInside } from './fsutil.js';
import { stateDir } from './state-dir.js';
import { shard } from './plan.js';
import { isRecord } from './parse.js';
import { ownGet, ownSet } from './text.js';
import { isPathHashes, mapPasses } from './shapes.js';
import type { PathHash, Carried, ChecklistFile, ChecklistItem, Claim, Ctx, Finding, FullRunBaseline, PassPlan, ScopePlan, StoredFinding } from './types.js';

export { RECHECK_MAX_SHARE, WINDOW_LINES };

/**
 * Which coverage rule a full run followed. 2 is the rule where a planned file a shard only excludes counts as not read.
 * A baseline saved under an earlier rule may stand for files nobody read, so it is never trusted.
 */
export const COVERAGE_VERSION = 2;

const sha256 = (data: Buffer | string): string => crypto.createHash('sha256').update(data).digest('hex');

export const toRecords = (hashes: Readonly<Record<string, string>>): PathHash[] => Object.entries(hashes).map(([path, hash]) => ({ path, hash }));
export const toMap = (records: readonly PathHash[]): Record<string, string> => Object.fromEntries(records.map((r) => [r.path, r.hash]));

/** sha256 of the bytes of each file that can be read, by path. */
export function hashFiles(root: string, rels: readonly string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rel of rels) {
    try { ownSet(out, rel, sha256(readInside(root, rel))); } catch { /* outside the repo, a link or a missing file has no hash */ }
  }
  return out;
}

/** sha256 of the lines around `line`, or null when the file cannot be read. */
export function windowHash(root: string, file: string, line: number): string | null {
  try {
    const lines = readInside(root, file).toString('utf8').split('\n');
    return sha256(lines.slice(Math.max(0, line - 1 - WINDOW_LINES), line + WINDOW_LINES).join('\n'));
  } catch { return null; }
}

/** What defines the scan's plan: the passes and the entry-point files. A change here means the plan itself changed. */
export function planSignature(ctx: Ctx): string {
  return sha256(JSON.stringify({ passes: AI_PASSES, markupPages: 'flows', entries: [...new Set(ctx.entries.map((e) => e.file))].sort() }));
}

const isBaseline = (d: unknown): d is FullRunBaseline =>
  isRecord(d) && d['version'] === 1 && typeof d['date'] === 'string' && isPathHashes(d['fileHashes']) && typeof d['planSignature'] === 'string' && Array.isArray(d['findings']) && Array.isArray(d['judged']) && Array.isArray(d['claims']) && isRecord(d['windows']);

export function readBaseline(dir: string): FullRunBaseline | null {
  const d = readMaskedValue(path.join(stateDir(dir), FILES.baseline)).data;
  return isBaseline(d) ? d : null; // only the per-user state folder is read; a baseline from another machine or the repo is absent, so the run is a full check
}

/**
 * The baseline that was in force when this scan ran. The scan copies it to earlier.json, so building the report again
 * after a report wrote a new baseline.json still compares with the same earlier run.
 */
export function readEarlier(dir: string, fingerprint: string): FullRunBaseline | null {
  const d = readMaskedValue(path.join(stateDir(dir), FILES.earlier)).data;
  return isRecord(d) && d['fingerprint'] === fingerprint && isBaseline(d['baseline']) ? d['baseline'] : null;
}

export function writeBaseline(dir: string, baseline: FullRunBaseline): void {
  privateFile(path.join(stateDir(dir), FILES.baseline), JSON.stringify(baseline) + '\n');
}

// ---- importers (HEURISTIC)

const IMPORT_LINE = /^\s*(?:import\b|from\b|use\b|using\b|require\b|require_relative\b|include\b|#\s*include\b|extern\s+crate\b|mod\b|@import\b|export\b[^\n]*\bfrom\b)|\brequire\s*\(|\bimport\s*\(|\bfrom\s+['"]|\bload\s*\(?\s*['"]/;
const GENERIC_STEMS: ReadonlySet<string> = new Set(['index', 'main', 'mod', '__init__', 'init', 'lib', 'app', 'default']);
const escapeRe = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Words an import of this file would use: its path without extension, the same with dots, and its name (its folder for index-like names). */
function moduleNames(rel: string): string[] {
  const noExt = rel.replace(/\.[^./]+$/, '');
  const parts = noExt.split('/');
  const stem = parts[parts.length - 1] ?? noExt;
  const name = GENERIC_STEMS.has(stem) && parts.length > 1 ? (parts[parts.length - 2] ?? stem) : stem;
  return [...new Set([noExt, noExt.replace(/\//g, '.'), name])];
}

/**
 * HEURISTIC, not parsing: a planned file imports a changed file when an import line of it names the changed file's
 * path or module name as a whole word. It can miss an import written another way and can name a file that only
 * shares a word. The report says so. Returns the importing files, never a changed file itself.
 */
export function importersOf(ctx: Ctx, changed: readonly string[], planned: ReadonlySet<string>): string[] {
  const patterns = changed.flatMap((rel) => moduleNames(rel).map((name) => ({ rel, re: new RegExp(`(?<![\\w])${escapeRe(name)}(?![\\w])`) })));
  const changedSet = new Set(changed);
  const hits: string[] = [];
  for (const file of ctx.files) {
    if (!planned.has(file.rel) || changedSet.has(file.rel)) continue;
    const importLines = file.lines.filter((line) => IMPORT_LINE.test(line));
    if (patterns.some((p) => p.rel !== file.rel && importLines.some((line) => p.re.test(line)))) hits.push(file.rel);
  }
  return hits.sort();
}

// ---- the re-check plan

const DATE_LENGTH = 10;
const plannedFiles = (plan: ScopePlan): string[] => [...new Set(Object.values(plan.passes).flatMap((pass) => pass.files))].sort();
const skippedPass = (): PassPlan => ({ files: [], shards: [], skipped: true });

/** The full plan with its file hashes, which is what a full run stores for the next re-check. */
export function withHashes(ctx: Ctx, full: ScopePlan): ScopePlan {
  return { ...full, fileHashes: toRecords(hashFiles(ctx.root, plannedFiles(full))), planSignature: planSignature(ctx) };
}

interface RecheckArgs { ctx: Ctx; full: ScopePlan; claims: Pick<Claim, 'claim_id' | 'file' | 'text'>[]; baseline: FullRunBaseline | null; }

export function applyRecheck({ ctx, full, claims, baseline }: RecheckArgs): { plan: ScopePlan; carried?: Carried } {
  const hashed = withHashes(ctx, full);
  const hashes = toMap(hashed.fileHashes ?? []);
  const planned = Object.keys(hashes).sort();
  if (!baseline) return { plan: { ...hashed, recheck: { state: 'fallback', reason: 'There is no earlier complete full check to compare with, so this is a full check.' } } };
  if (baseline.coverageVersion !== COVERAGE_VERSION) return { plan: { ...hashed, recheck: { state: 'fallback', reason: 'The earlier full check was saved by an older version of Stanch that counted skipped files as read, so this is a full check.' } } };
  const allSkipped = mapPasses(skippedPass);
  const needsFull = (reason: string, changed: number): { plan: ScopePlan } => ({ plan: { ...hashed, mode: 'recheck', passes: allSkipped, recheck: { state: 'needs-full', reason, changed, planned: planned.length } } });
  if (baseline.planSignature !== planSignature(ctx)) return needsFull('The scan plan changed since the full check (new passes or entry points).', 0);

  const old = toMap(baseline.fileHashes);
  const changed = planned.filter((rel) => ownGet(old, rel) !== ownGet(hashes, rel));
  const deleted = Object.keys(old).filter((rel) => !Object.hasOwn(hashes, rel)).sort();
  if (changed.length + deleted.length > RECHECK_MAX_SHARE * Math.max(planned.length, Object.keys(old).length)) {
    return needsFull(`More than a third of the planned files changed (${changed.length + deleted.length} of ${Math.max(planned.length, Object.keys(old).length)}).`, changed.length + deleted.length);
  }
  const plannedSet = new Set(planned);
  const importers = importersOf(ctx, [...changed, ...deleted], plannedSet).filter((rel) => !changed.includes(rel));
  const reviewed = new Set([...changed, ...importers]);
  // A claim that is new, moved or reworded cannot keep its old outcome: its file is read again.
  const oldClaims = new Map(baseline.claims.map((c) => [c.claim_id, c]));
  const keptClaims = new Set(claims.filter((c) => { const o = oldClaims.get(c.claim_id); return o?.file === c.file && o.text === c.text; }).map((c) => c.claim_id));
  for (const claim of claims) if (!keptClaims.has(claim.claim_id) && plannedSet.has(claim.file)) reviewed.add(claim.file);
  const eligible = new Set(claims.filter((c) => keptClaims.has(c.claim_id) && !reviewed.has(c.file)).map((c) => c.claim_id));
  const carriedFiles = planned.filter((rel) => !reviewed.has(rel)).map((rel): PathHash => ({ path: rel, hash: ownGet(hashes, rel) ?? '' }));
  const carriedSet = new Set(carriedFiles.map((c) => c.path));

  const narrow = (pass: PassPlan): PassPlan => { const files = pass.files.filter((rel) => reviewed.has(rel)); return files.length === 0 ? skippedPass() : { files, shards: shard(files) }; };
  const passes = mapPasses((name) => narrow(full.passes[name]));
  const claimFiles = passes.claims.files;
  if (!passes.claims.skipped) passes.claims = { files: claimFiles, shards: shard(claimFiles).map((s) => ({ ...s, claims: claims.filter((c) => s.files.includes(c.file)).map((c) => c.claim_id) })) };

  const date = baseline.date.slice(0, DATE_LENGTH);
  const deletedSet = new Set(deleted);
  const carriedFindings = baseline.findings.filter((g) => carriedSet.has(g.file)).map((g): Finding => ({ ...g, carried: date }));
  const notCarried = baseline.findings.filter((g) => !carriedSet.has(g.file) && !reviewed.has(g.file) && !deletedSet.has(g.file)).length;
  const claimIds = new Set(claims.map((c) => c.claim_id));
  const judged = baseline.judged.filter((j) => !claimIds.has(j.o.claim_id) || eligible.has(j.o.claim_id));
  const plan: ScopePlan = {
    ...hashed, mode: 'recheck', passes,
    recheck: { state: 'active', baselineDate: baseline.date, baselineCommit: baseline.commit, changed, added: changed.filter((rel) => !Object.hasOwn(old, rel)), deleted, importers, reviewed: [...reviewed].sort(), carriedFiles },
  };
  return { plan, carried: { fingerprint: null, date, findings: carriedFindings, judged, notCarried } };
}

// ---- the checklist: the last run's open findings, handed to the passes

const OPEN_STATUSES: ReadonlySet<string> = new Set(['open', 'in_progress', 'failed', 'unverified', 'fixed']);

/**
 * For the files a re-check reviews: the last run's open AI findings as a checklist, and the findings the user left as
 * wont_fix. Stanch has no "not a problem" status; wont_fix ("You decided to leave it") is the nearest one and is used as it is.
 */
/** Whether the findings memory holds this record from an AI pass: its check says so, or the last full run's baseline lists it. */
export const isAiRecord = (r: StoredFinding, baselineIds: ReadonlySet<string>): boolean => baselineIds.has(r.id) || (r.check ?? '').startsWith('ai.');
export const isOpenRecord = (r: StoredFinding): boolean => OPEN_STATUSES.has(r.status);

/** `reviewed` is every file the passes will read: the changed files of a re-check, or every planned file of a full run. */
export function buildChecklist(root: string, baseline: FullRunBaseline | null, reviewed: ReadonlySet<string>, records: readonly StoredFinding[], fingerprint: string | null): ChecklistFile {
  const bySid = new Map((baseline?.findings ?? []).flatMap((g) => (g.sid === undefined ? [] : [[g.sid, g] as const])));
  const isAi = (r: StoredFinding): boolean => isAiRecord(r, new Set(bySid.keys()));
  const inScope = records.filter((r) => r.file !== undefined && reviewed.has(r.file) && isAi(r));
  const items = inScope.filter((r) => OPEN_STATUSES.has(r.status)).map((r): ChecklistItem => ({
    id: r.id, file: r.file ?? '', line: r.line ?? 1, check: r.check ?? '', resource: r.resource ?? '', class: r.class ?? 'config', severity: r.severity ?? 'medium', confidence: r.confidence ?? 'likely',
    title: r.title ?? '', cause: r.evidence ?? '', fix: bySid.get(r.id)?.fix ?? '',
  }));
  const currentHash = hashFiles(root, [...reviewed]);
  const oldHashes = toMap(baseline?.fileHashes ?? []);
  const doNotRaise = inScope.filter((r) => r.status === 'wont_fix').map((r) => {
    const file = r.file ?? '';
    const before = baseline?.windows[r.id];
    const changed = baseline === null ? true : before !== undefined ? windowHash(root, file, r.line ?? 1) !== before : ownGet(currentHash, file) !== ownGet(oldHashes, file);
    return { id: r.id, file, line: r.line ?? 1, check: r.check ?? '', resource: r.resource ?? '', title: r.title ?? '', changed };
  });
  return { fingerprint, items, doNotRaise };
}
