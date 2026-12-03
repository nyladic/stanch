import path from 'node:path';
import { mergeFindings, verdictFor } from './merge.js';
import { renderReport } from './render.js';
import { maskSecrets } from '../secret.js';
import { renderHtml } from './html.js';
import { groupFindings } from './group.js';
import { isFinding, readEnvelope, salvageEnvelope, salvageShape, validateEnvelope } from './validate.js';
import type { EnvelopeShape } from './validate.js';
import { open as openStore } from '../store/index.js';
import { currentHead, renamesSince } from '../git.js';
import { computeFingerprint } from '../fingerprint.js';
import { redactInPlace } from '../redact.js';
import { planProblems } from '../plan.js';
import { readMaskedValue, sweepStanch } from '../envelope.js';
import { privateDir, privateFile, harden } from '../fsutil.js';
import { normalizePath } from '../paths.js';
import { asText } from '../text.js';
import { FILES, STANCH_DIR } from '../config.js';
import { capUncitedPublic, capUnscenarioedLogic, claimsProblems, synthesizeClaims, contradictions } from './ai-rules.js';
import type { AiFinding, Judged, MapClaim } from './ai-rules.js';
import type { ClaimAnswer, Coverage, CoverageRow, Finding, JudgedClaim, ReportInput, ReportMeta, Status } from '../types.js';
import { REPORT_FILES, MAX_SHOWN_PROBLEMS, MAX_SHOWN_CLAIM_INDEXES, AI_PASSES } from '../config.js';
import { isRecord } from '../parse.js';

const DEFAULT_CHECKED = 'Deterministic scan';

const ANSWERS_PASS = 'money-data';

const STACK_STEP = 'stack';

/** The scan's note id for a file the user checks by hand (set in checks/deps.ts). */
const BY_HAND_CHECK = 'dependency_advisory_by_hand';

const INDEX_CLAIMS_PASS = 'claims';

export { mergeFindings, verdictFor, renderReport, renderHtml, groupFindings, validateEnvelope, salvageEnvelope };
export { AI_PASSES as PASSES };

/** A step that did not finish, and what to tell the reader about it. Steps return these; the caller joins them in order. */
interface Gaps { readonly unfinished: readonly string[]; readonly notRun: readonly string[] }

const NO_GAPS: Gaps = { unfinished: [], notRun: [] };
const joinGaps = (...parts: readonly Gaps[]): Gaps => ({ unfinished: parts.flatMap((part) => part.unfinished), notRun: parts.flatMap((part) => part.notRun) });
const didNotFinish = (step: string, why: string): Gaps => ({ unfinished: [step], notRun: [`${step} did not finish (${why})`] });

const fieldsOf = (value: unknown): Record<string, unknown> => (isRecord(value) ? value : {});
const isText = (value: unknown): value is string => typeof value === 'string';
const textList = (value: unknown): string[] => (Array.isArray(value) ? value.filter(isText) : []);
const plural = (count: number): string => (count > 1 ? 's' : '');
const errorSuffix = (errors: readonly unknown[]): string => (errors.length > 0 ? `: ${errors.join('; ')}` : '');

/** A map claim with a usable id. Anything else in map.json's claims list is dropped and reported. */
const isMapClaim = (claim: unknown): claim is MapClaim => {
  const { claim_id: id } = fieldsOf(claim);
  return typeof id === 'string' && id !== '';
};

// ---- map.json

interface MapInfo {
  /** Why map.json could not be read, when it could not. */
  error: string | undefined;
  /** `scopePlan`, when it is an object. */
  plan: Record<string, unknown> | undefined;
  rawClaims: unknown[] | null;
  mapClaims: MapClaim[] | null;
  claimText: ReadonlyMap<string, string>;
  light: boolean;
  claimFileCount: number;
  coverage: Coverage | undefined;
}

/** The coverage rows and the not-read list of map.json, read leniently: an older map has neither, and an odd entry is skipped. */
function readCoverage(value: unknown, notRead: unknown): Coverage | undefined {
  const rows = fieldsOf(value)['languages'];
  if (!Array.isArray(rows)) return undefined;
  const languages = rows.map(fieldsOf).filter((row) => isText(row['language'])).map((row): CoverageRow => ({
    language: asText(row['language']), files: typeof row['files'] === 'number' ? row['files'] : 0, ruleChecked: textList(row['ruleChecked']),
    aiReviewed: row['aiReviewed'] === 'yes' ? 'yes' : 'no', deep: textList(row['deep']), deepRules: textList(row['deepRules']),
  }));
  const skipped = (Array.isArray(notRead) ? notRead : []).map(fieldsOf).filter((entry) => isText(entry['file'])).map((entry) => ({ file: asText(entry['file']), why: asText(entry['why']) }));
  return { languages, notRead: skipped };
}

function readMap(stanchDir: string): MapInfo {
  const read = readMaskedValue(path.join(stanchDir, FILES.map));
  const data = fieldsOf(read.data);
  const plan = isRecord(data['scopePlan']) ? data['scopePlan'] : undefined;
  const rawClaims = Array.isArray(data['claims']) ? data['claims'] : null;
  const mapClaims = rawClaims ? rawClaims.filter(isMapClaim) : null;
  const claimsPass = fieldsOf(fieldsOf(plan?.['passes'])['claims']);
  return {
    error: read.error,
    plan,
    rawClaims,
    mapClaims,
    claimText: new Map((mapClaims ?? []).map((claim): [string, string] => [claim.claim_id, claim.text])),
    light: plan?.['mode'] === 'light',
    coverage: readCoverage(data['coverage'], plan?.['notRead']),
    claimFileCount: Array.isArray(claimsPass['files']) ? claimsPass['files'].length : 0,
  };
}

function checkPlan(map: MapInfo, currentFingerprint: string): Gaps {
  const { plan } = map;
  if (!plan || !isRecord(plan['passes'])) return didNotFinish('scope plan', `map.json ${map.error ?? 'has no scope plan'}, so planned files cannot be checked`);
  if (plan['fingerprint'] !== currentFingerprint) return didNotFinish('scope plan', 'stale: the plan in map.json was made for different files, so scan again');
  const problems = planProblems(plan, map.mapClaims);
  return problems.length > 0 ? didNotFinish('scope plan', `invalid: ${problems.slice(0, MAX_SHOWN_PROBLEMS).join('; ')}`) : NO_GAPS;
}

// The claims pass must cover the map's claim list. A missing list, a malformed entry, or claim files that no claim
// explains leave the run unfinished: nothing is silently discarded.
function checkClaimsCoverage(map: MapInfo): Gaps {
  const gaps: Gaps[] = [];
  const step = 'claims coverage';
  if (!map.mapClaims && !map.light) gaps.push(didNotFinish(step, `map.json ${map.error ?? 'has no claims list'}${map.claimFileCount ? ' although claim files exist' : ''}, so no claim can be checked`));
  if (map.rawClaims) {
    const badAt = map.rawClaims.flatMap((claim, index) => (isMapClaim(claim) ? [] : [index]));
    if (badAt.length > 0) gaps.push(didNotFinish(step, `dropped ${badAt.length} map claim${plural(badAt.length)} with no string id (claims[${badAt.slice(0, MAX_SHOWN_CLAIM_INDEXES).join('], claims[')}])`));
    if (!map.light && map.rawClaims.length === 0 && map.claimFileCount) gaps.push(didNotFinish(step, 'map.json lists no claims although claim files exist'));
  }
  return joinGaps(...gaps);
}

// ---- scan.json

interface ScanRead {
  gaps: Gaps;
  findings: Finding[];
  /** Advisories for development tools only never become problems; they are listed in a folded note. */
  devTools: Finding[];
  checked: string[];
  /** Scan notes the user checks by hand; they never touch the verdict. */
  byHand: string[];
  scope: string[];
  /** Set only when the scan is done and current, which is what makes a run complete. */
  fingerprint: string | null;
  footer: string;
}

function describeNotRun(entry: unknown): { check: string; line: string } {
  if (isText(entry)) return { check: entry, line: entry };
  const { check, why } = fieldsOf(entry);
  return { check: asText(check), line: `${asText(check)}: ${asText(why)}` };
}

function readFinishedScan(shape: EnvelopeShape): Omit<ScanRead, 'footer'> {
  const fields = shape.fields;
  const findings = shape.findings.filter(isFinding);
  const stack = fieldsOf(fields['stack']);
  const notRun = Array.isArray(fields['notRun']) ? fields['notRun'].map(describeNotRun) : [];
  // An unsupported stack is a note, not a gap: the verdict rests on what was covered (scan checks, every planned file read), not on the stack.
  const stackGaps: Gaps = stack['supported'] === false
    ? { unfinished: [], notRun: [`Unsupported stack (${isText(stack['name']) ? stack['name'] : 'unknown'}): only generic checks ran`] }
    : NO_GAPS;
  // A skipped deterministic check is missing coverage: the run is unfinished, whatever else it found.
  const coverageGaps: Gaps = { unfinished: notRun.some((entry) => entry.check !== STACK_STEP) ? ['scan coverage'] : [], notRun: [] };
  const excluded = shape.excluded.map((entry) => `Excluded ${asText(fieldsOf(entry)['path'])}: ${asText(fieldsOf(entry)['why'])}`);
  const notes: Gaps = { unfinished: [], notRun: [...excluded] };
  const byHand = (Array.isArray(fields['notApplicable']) ? fields['notApplicable'] : []).map(fieldsOf).filter((entry) => entry['check'] === BY_HAND_CHECK).map((entry) => asText(entry['why']));
  return {
    byHand,
    gaps: joinGaps(notes, stackGaps, coverageGaps, { unfinished: [], notRun: [...notRun.map((entry) => entry.line), ...shape.errors.map((error) => `scan: ${asText(error)}`)] }),
    findings: findings.filter((finding) => !finding.devOnly),
    devTools: findings.filter((finding) => finding.devOnly),
    checked: Array.isArray(fields['checked']) ? textList(fields['checked']) : [DEFAULT_CHECKED],
    scope: textList(shape.scope),
    fingerprint: shape.fingerprint,
  };
}

function readScan(stanchDir: string, currentFingerprint: string): ScanRead {
  const read = readMaskedValue(path.join(stanchDir, FILES.scan));
  const footer = fieldsOf(read.data)['footer'];
  const unread = (gaps: Gaps): ScanRead => ({ gaps, findings: [], devTools: [], checked: [], byHand: [], scope: [], fingerprint: null, footer: isText(footer) ? footer : '' });

  const envelope = read.error ? { ok: false as const, problems: [read.error] } : readEnvelope(read.data, { kind: 'scan', pass: 'scan' });
  if (!envelope.ok) return unread(didNotFinish('scan', `invalid: ${envelope.problems.slice(0, MAX_SHOWN_PROBLEMS).join('; ')}`));
  const { shape } = envelope;
  if (shape.status !== 'done') return unread(didNotFinish('scan', `status ${shape.status}${errorSuffix(shape.errors)}`));
  if (shape.fingerprint !== currentFingerprint) return unread(didNotFinish('scan', 'stale: the files changed after the scan (edited, added or removed), so scan again'));
  return { ...readFinishedScan(shape), footer: isText(footer) ? footer : '' };
}

// ---- ai-<pass>.json

const passStep = (pass: string): string => `AI pass ${pass}`;

interface PlannedShard { n: number; files: string[] | null }

function plannedShards(passPlan: unknown): PlannedShard[] {
  const shards = fieldsOf(passPlan)['shards'];
  if (!Array.isArray(shards) || shards.length === 0) return [{ n: 1, files: null }];
  return shards.map((shard: unknown, position): PlannedShard => {
    const { n, files } = fieldsOf(shard);
    return { n: typeof n === 'number' ? n : position + 1, files: Array.isArray(files) ? textList(files) : null };
  });
}

interface ShardRead {
  gaps: Gaps;
  /** False when the shard is missing, invalid, stale, failed or partial. */
  finished: boolean;
  findings: AiFinding[];
  outcomes: ClaimAnswer[];
  /** Paths the shard read or excluded with a reason. */
  covered: string[];
  /** Paths the shard read. */
  scope: string[];
  /** Files the plan gave this shard. */
  planned: string[];
}

const unfinishedShard = (gaps: Gaps): ShardRead => ({ gaps, finished: false, findings: [], outcomes: [], covered: [], scope: [], planned: [] });

function readShardFile(stanchDir: string, pass: string, shard: PlannedShard, isSharded: boolean) {
  const first = isSharded ? `ai-${pass}-${shard.n}.json` : `ai-${pass}.json`;
  const read = readMaskedValue(path.join(stanchDir, first));
  if (read.error === 'file missing' && !isSharded) {
    const alternative = `ai-${pass}-1.json`;
    const alternativeRead = readMaskedValue(path.join(stanchDir, alternative));
    if (!alternativeRead.error) return { file: alternative, read: alternativeRead };
  }
  return { file: first, read };
}

function readShard(stanchDir: string, pass: string, shard: PlannedShard, shardCount: number, currentFingerprint: string): ShardRead {
  const step = passStep(pass);
  const isSharded = shardCount > 1;
  const label = isSharded ? `shard ${shard.n}/${shardCount}: ` : '';
  const notFinished = (why: string): Gaps => didNotFinish(step, `${label}${why}`);
  const { file, read } = readShardFile(stanchDir, pass, shard, isSharded);
  if (read.error) return unfinishedShard(notFinished(`${read.error}: .stanch/${file}`));

  const envelope = readEnvelope(read.data, { kind: 'ai', pass, shard: isSharded ? shard.n : undefined, shardRequired: isSharded }, 'shape');
  if (!envelope.ok) return unfinishedShard(notFinished(`invalid envelope: ${envelope.problems.slice(0, MAX_SHOWN_PROBLEMS).join('; ')}`));
  const { shape } = envelope;
  if (shape.fingerprint !== currentFingerprint) return unfinishedShard(notFinished('stale: input fingerprint differs from the scan'));
  if (shape.status === 'failed') return unfinishedShard(notFinished(`status failed${errorSuffix(shape.errors)}`));

  const { findings, claims, dropped, notes: classNotes } = salvageShape(shape, pass);
  // A partial shard stopped early: what it found is still real, so keep it, but the pass is unfinished.
  const partialGaps = shape.status === 'partial' ? notFinished(`status partial${errorSuffix(shape.errors)}`) : NO_GAPS;
  const excluded = shape.excluded.map(fieldsOf);
  const notes: Gaps = {
    unfinished: dropped.length > 0 ? [step] : [], // partial: a go is not possible, a blocker still wins
    notRun: [
      ...excluded.map((entry) => `${step} excluded ${asText(entry['path'])}: ${asText(entry['why'])}`),
      ...shape.errors.map((error) => `${step}: ${asText(error)}`),
      ...dropped.map((note) => `${step} ${note}`),
      ...classNotes.map((note) => `${step} ${note}`),
    ],
  };
  // notRun order is by kind in the report, so the partial note comes first and the other notes follow.
  const excludedWithReason = excluded.filter((entry) => isText(entry['why']) && entry['why'].trim()).map((entry) => normalizePath(entry['path']));
  const scope = shape.scope.map(normalizePath);
  return {
    gaps: joinGaps(partialGaps, notes),
    finished: shape.status !== 'partial',
    findings: findings.map(capUncitedPublic).map(capUnscenarioedLogic),
    outcomes: claims,
    covered: [...excludedWithReason, ...scope],
    scope,
    planned: shard.files ?? [],
  };
}

type PassRead =
  | { skipped: true; pass: string }
  | { skipped: false; pass: string; gaps: Gaps; finished: boolean; findings: AiFinding[]; outcomes: ClaimAnswer[]; unreadFiles: string[]; scope: string[] };

function readAiPass(stanchDir: string, pass: string, map: MapInfo, currentFingerprint: string): PassRead {
  const passPlan = fieldsOf(fieldsOf(map.plan?.['passes'])[pass]);
  // Declared scope: not run by choice, so not a failure.
  if (map.light && passPlan['skipped']) return { skipped: true, pass };
  const shards = plannedShards(passPlan);
  const reads = shards.map((shard) => readShard(stanchDir, pass, shard, shards.length, currentFingerprint));
  const finished = reads.every((read) => read.finished);
  const outcomes = reads.flatMap((read) => read.outcomes);
  const step = passStep(pass);

  const claimsGaps = pass === INDEX_CLAIMS_PASS && map.mapClaims && finished ? claimsProblems(map.mapClaims, outcomes) : [];
  const covered = new Set(reads.flatMap((read) => read.covered));
  const unreadFiles = [...new Set(reads.flatMap((read) => read.planned).map(normalizePath))].filter((file) => !covered.has(file));
  const unreadGaps: Gaps = unreadFiles.length > 0
    ? { unfinished: [step], notRun: [`${step} did not read ${unreadFiles.length} planned file${plural(unreadFiles.length)} and did not exclude ${unreadFiles.length > 1 ? 'them' : 'it'} with a reason`] }
    : NO_GAPS;
  return {
    skipped: false,
    pass,
    gaps: joinGaps(...reads.map((read) => read.gaps), claimsGaps.length > 0 ? didNotFinish(step, claimsGaps.join('; ')) : NO_GAPS, unreadGaps),
    finished,
    findings: reads.flatMap((read) => read.findings),
    outcomes,
    unreadFiles,
    scope: reads.flatMap((read) => read.scope),
  };
}

interface AiPasses {
  gaps: Gaps;
  checked: string[];
  findings: AiFinding[];
  judged: Judged[];
  claims: JudgedClaim[];
  answers: JudgedClaim[];
  unread: { pass: string; files: string[] }[];
  skipped: string[];
  scope: string[];
}

function readAiPasses(stanchDir: string, map: MapInfo, currentFingerprint: string): AiPasses {
  const result: AiPasses = { gaps: NO_GAPS, checked: [], findings: [], judged: [], claims: [], answers: [], unread: [], skipped: [], scope: [] };
  const allGaps: Gaps[] = [];
  for (const pass of AI_PASSES) {
    const read = readAiPass(stanchDir, pass, map, currentFingerprint);
    if (read.skipped) { result.skipped.push(pass); continue; }
    allGaps.push(read.gaps);
    if (read.unreadFiles.length > 0) result.unread.push({ pass, files: read.unreadFiles });
    if (read.finished) result.checked.push(passStep(pass));
    result.findings.push(...read.findings);
    result.judged.push(...read.outcomes.map((o) => ({ pass, o })));
    result.scope.push(...read.scope);
    const shown = read.outcomes.map((outcome): JudgedClaim => ({ ...outcome, claim: isText(outcome['claim']) ? outcome['claim'] : map.claimText.get(outcome.claim_id) }));
    (pass === ANSWERS_PASS ? result.answers : result.claims).push(...shown);
  }
  result.gaps = joinGaps(...allGaps);
  return result;
}

// ---- the findings memory

/** Stable ids for the findings, and the earlier findings still stuck. A light run is never complete, so it never proves a finding gone. */
function recordRun(dir: string, findings: Finding[], run: { isComplete: boolean; fingerprint: string | null; coverage: string[] }): NonNullable<ReportInput['stuck']> {
  const store = openStore(dir);
  try {
    const previous = store.lastRun();
    const sync = store.syncRun({ complete: run.isComplete, fingerprint: run.fingerprint, head: currentHead(dir), renames: renamesSince(dir, previous?.head) }, findings, { files: run.coverage });
    findings.forEach((finding, index) => {
      const id = sync.ids[index];
      if (id) finding.sid = id;
      else delete finding.sid;
    });
    const isStuck = (status: Status): boolean => status === 'failed' || status === 'unverified';
    return store.list().filter((row) => isStuck(row.status)).map((row) => ({ id: row.id, status: row.status, ...(row.title === undefined ? {} : { title: row.title }) }));
  } finally { store.close(); }
}

function writeReports(stanchDir: string, view: ReportInput): { markdown: string; html: string } {
  const markdown = maskSecrets(renderReport(view));
  const html = renderHtml(view);
  privateDir(stanchDir);
  privateFile(path.join(stanchDir, REPORT_FILES.markdown), markdown);
  privateFile(path.join(stanchDir, REPORT_FILES.html), html);
  harden(stanchDir);
  return { markdown, html };
}

// Reads <dir>/.stanch/scan.json and ai-<pass>.json, validates every envelope,
// merges, applies the verdict rule and writes report.md (mode 0600).
// A step that is missing, malformed, stale, partial or failed is "unfinished":
// it never counts as zero findings, and its findings are not merged.
export interface ReportOptions { client?: string; objective?: string; codeDeletedOn?: string }

const SHORT_SHA_LENGTH = 7;
const longDate = (date: Date): string => date.toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

function metaFor(dir: string, options: ReportOptions): ReportMeta {
  const head = currentHead(dir);
  return {
    project: path.basename(path.resolve(dir)), commit: head ? head.slice(0, SHORT_SHA_LENGTH) : null, checkedOn: longDate(new Date()),
    ...(options.client ? { client: options.client } : {}),
    ...(options.objective ? { objective: options.objective } : {}),
    ...(options.codeDeletedOn ? { codeDeletedOn: options.codeDeletedOn } : {}),
  };
}

export function buildReport(dir = '.', options: ReportOptions = {}) {
  sweepStanch(dir);
  const stanchDir = path.join(dir, STANCH_DIR);
  const map = readMap(stanchDir);
  const currentFingerprint = computeFingerprint(path.resolve(dir)); // what the files are now, to compare with the scan and every AI envelope
  const scan = readScan(stanchDir, currentFingerprint);
  const passes = readAiPasses(stanchDir, map, currentFingerprint);
  const gaps = joinGaps(scan.gaps, checkPlan(map, currentFingerprint), checkClaimsCoverage(map), passes.gaps);

  const found = [...scan.findings, ...passes.findings];
  // A promise link only cites an existing finding and marks the claim in the list. It never creates a finding, never changes a
  // severity and never changes the verdict: the verdict reads the claims as the claims pass judged them.
  const links = map.mapClaims ? contradictions(map.mapClaims, passes.judged, found) : new Map<string, Finding>();
  const allFindings = map.mapClaims ? synthesizeClaims(map.mapClaims, passes.judged, found) : found;
  const cannotTell = new Set([...passes.claims, ...passes.answers].filter((claim) => claim.outcome === 'cannot_tell').map((claim) => claim.claim_id));
  if (links.size > 0) passes.claims = passes.claims.map((claim) => {
    const g = links.get(claim.claim_id);
    return g ? { ...claim, outcome: 'broken' as const, evidence: [{ file: g.file, line: g.line }], note: `Contradicted by a finding: "${g.title}" (${g.check})` } : claim;
  });
  const findings = mergeFindings(allFindings);
  const verdictInfo = verdictFor(findings, { unfinished: [...new Set(gaps.unfinished)], cannotTell, light: map.light });

  const coverage = new Set([...scan.scope.map(normalizePath), ...passes.scope]);
  const stuck = recordRun(dir, findings, { isComplete: gaps.unfinished.length === 0 && !!scan.fingerprint && !map.light, fingerprint: scan.fingerprint, coverage: [...coverage] });

  const view: ReportInput = structuredClone({
    meta: metaFor(dir, options), light: map.light, skipped: passes.skipped, stuck, devTools: scan.devTools, findings,
    checked: [...scan.checked, ...passes.checked], byHand: scan.byHand, notRun: [...gaps.notRun], claims: passes.claims, answers: passes.answers, unread: passes.unread,
    ...(map.coverage ? { coverage: map.coverage } : {}),
    verdictInfo, footer: scan.footer, scanDone: scan.fingerprint !== null,
  });
  redactInPlace(view);
  const { markdown, html } = writeReports(stanchDir, view);
  return { findings, markdown, html, ...verdictInfo };
}
