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
import { stateDir } from '../state-dir.js';
import { privateDir, privateFile, harden } from '../fsutil.js';
import { normalizePath } from '../paths.js';
import { asText, ownGet } from '../text.js';
import { FILES, STANCH_DIR } from '../config.js';
import { capNonProductionPath, capUncitedPublic, capUnscenarioedLogic, claimsProblems, synthesizeClaims, contradictions } from './ai-rules.js';
import type { AiFinding, Judged, MapClaim } from './ai-rules.js';
import type { StoredFinding, PathHash, Carried, ChecklistFile, ChecklistItem, ClaimAnswer, Coverage, CoverageRow, EstimateRecord, Finding, FullRunBaseline, JudgedClaim, RecheckPlan, RecheckView, ReportInput, ReportMeta, RunView, Status } from '../types.js';
import fs from 'node:fs';
import { isAiRecord, isOpenRecord, hashFiles, toMap, readEarlier, windowHash, writeBaseline, COVERAGE_VERSION } from '../recheck.js';
import { REPORT_FILES, MAX_SHOWN_PROBLEMS, MAX_SHOWN_CLAIM_INDEXES, AI_PASSES } from '../config.js';
import { isRecord } from '../parse.js';
import { roundsOf } from '../progress.js';
import { isScopePlan, isPathHashes, isCarried, isChecklistFile, isEstimateRecord, isRecheckPlan } from '../shapes.js';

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
  mode: string;
  recheck: RecheckPlan | undefined;
  estimate: EstimateRecord | undefined;
  fileHashes: PathHash[] | undefined;
  planSignature: string | undefined;
}

/** The coverage rows and the not-read list of map.json, read leniently: an older map has neither, and an odd entry is skipped. */
function readCoverage(value: unknown, notRead: unknown): Coverage | undefined {
  const rows = fieldsOf(value)['languages'];
  if (!Array.isArray(rows)) return undefined;
  const languages = rows.map(fieldsOf).filter((row) => isText(row['language'])).map((row): CoverageRow => ({
    language: asText(row['language']), files: typeof row['files'] === 'number' ? row['files'] : 0, ruleChecked: textList(row['ruleChecked']),
    aiReviewed: row['aiReviewed'] === 'yes' ? 'yes' : row['aiReviewed'] === 'flows only' ? 'flows only' : row['aiReviewed'] === 'none qualified' ? 'none qualified' : 'no', deep: textList(row['deep']), deepRules: textList(row['deepRules']),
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
    mode: isText(plan?.['mode']) ? plan['mode'] : 'full',
    recheck: isRecheckPlan(plan?.['recheck']) ? plan['recheck'] : undefined,
    estimate: isEstimateRecord(data['estimate']) ? data['estimate'] : undefined,
    fileHashes: isPathHashes(plan?.['fileHashes']) ? plan['fileHashes'] : undefined,
    planSignature: isText(plan?.['planSignature']) ? plan['planSignature'] : undefined,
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

// ---- re-check

interface RecheckRead { gaps: Gaps; carried: Carried | null; checklist: ChecklistFile | null }

const NO_RECHECK: RecheckRead = { gaps: NO_GAPS, carried: null, checklist: null };

/** The re-check's own conditions for a go: the plan asked for one, the carried material belongs to this scan, and every carried file still has the hash the full run gave it. */
function readRecheck(dir: string, stanchDir: string, map: MapInfo, currentFingerprint: string): RecheckRead {
  const plan = map.recheck;
  const listRead = readMaskedValue(path.join(stanchDir, FILES.checklist));
  const checklist = isChecklistFile(listRead.data) && listRead.data.fingerprint === currentFingerprint ? listRead.data : null;
  if (plan?.state === 'needs-full') return { ...NO_RECHECK, gaps: didNotFinish('re-check', `a full check is needed (${plan.reason}). Run /stanch:check full`) };
  if (plan?.state !== 'active') return { ...NO_RECHECK, checklist };
  const carriedRead = readMaskedValue(path.join(stanchDir, FILES.carried));
  const carried = isCarried(carriedRead.data) && carriedRead.data.fingerprint === currentFingerprint ? carriedRead.data : null;
  const gaps: Gaps[] = [];
  // The scan checked the baseline's coverage rule, but an older build may have started this re-check and this one is reporting it.
  const earlier = readEarlier(dir, currentFingerprint);
  if (earlier?.coverageVersion !== COVERAGE_VERSION) gaps.push(didNotFinish('re-check', 'the earlier full check is missing or was saved by an older version of Stanch that counted skipped files as read, so its review cannot be carried: run /stanch:check full'));
  if (!carried) gaps.push(didNotFinish('re-check', 'carried.json is missing or belongs to another scan, so the earlier review cannot be carried: scan again'));
  else if (carried.notCarried > 0) gaps.push(didNotFinish('re-check', `${carried.notCarried} earlier finding${plural(carried.notCarried)} sit in files that were not planned, so they could not be carried`));
  const now = hashFiles(dir, plan.carriedFiles.map((c) => c.path));
  const moved = plan.carriedFiles.filter((c) => ownGet(now, c.path) !== c.hash).map((c) => c.path);
  if (moved.length > 0) gaps.push({ unfinished: ['carried files'], notRun: moved.slice(0, MAX_SHOWN_PROBLEMS * 4).map((file) => `carried file ${file} no longer matches the hash it had at the full check, so its earlier review does not count`) });
  return { gaps: joinGaps(...gaps), carried, checklist };
}

/** A checklist answer is {id, answer: still_open|fixed, evidence: [{file, line}]}. Returns the problem with it, or null. */
function answerProblem(answer: unknown, item: ChecklistItem, moved: (file: string) => boolean): string | null {
  const a = fieldsOf(answer);
  if (a['answer'] !== 'still_open' && a['answer'] !== 'fixed') return 'rejected: the answer must be still_open or fixed';
  const evidence = Array.isArray(a['evidence']) ? a['evidence'] : [];
  const hasLine = evidence.some((e) => { const x = fieldsOf(e); return isText(x['file']) && x['file'] !== '' && typeof x['line'] === 'number' && Number.isInteger(x['line']) && x['line'] >= 1; });
  if (!hasLine) return 'rejected: no code line';
  if (a['answer'] === 'still_open') return null;
  // A fixed answer must point at the finding's own file, or at a file whose bytes changed since the full run (a fix made elsewhere, such as a middleware).
  const own = normalizePath(item.file);
  const points = evidence.some((e) => { const x = fieldsOf(e); const file = isText(x['file']) ? normalizePath(x['file']) : ''; return file !== '' && (file === own || moved(file)); });
  return points ? null : 'rejected: the evidence is in a file that is neither the finding\'s own nor changed since the last full check';
}

/** What a shard answered for the checklist items in its files, as problems and as the items it says are still open. */
function readChecklistAnswers(fields: Record<string, unknown>, planned: readonly string[], items: readonly ChecklistItem[], moved: (file: string) => boolean): { problems: string[]; open: ChecklistItem[]; fixed: string[] } {
  const mine = items.filter((item) => planned.includes(item.file));
  const answers = Array.isArray(fields['checklist']) ? fields['checklist'].map(fieldsOf) : [];
  const problems: string[] = [];
  const open: ChecklistItem[] = [];
  const fixed: string[] = [];
  for (const item of mine) {
    const given = answers.find((a) => a['id'] === item.id);
    const bad = given === undefined ? 'is missing' : answerProblem(given, item, moved);
    if (bad !== null) problems.push(`checklist answer for ${item.id} ${bad}`);
    else if (given?.['answer'] === 'still_open') open.push(item);
    else fixed.push(item.id);
  }
  return { problems, open, fixed };
}

// ---- scan.json

interface ScanRead {
  /** The scan's run token, which every AI shard must echo. Null when the scan was not read. */
  run: string | null;
  gaps: Gaps;
  findings: Finding[];
  /** Advisories for development tools only never become problems; they are listed in a folded note. */
  devTools: Finding[];
  /** Findings the scan saw and explained but does not count (a test-mode key in a test file, a public client key). */
  noted: Finding[];
  checked: string[];
  /** Every not-run note of the scan with the check id it names. */
  notRunChecks: { check: string; why: string }[];
  /** Scan notes the user checks by hand; they never touch the verdict. */
  byHand: string[];
  scope: string[];
  /** Set only when the scan is done and current, which is what makes a run complete. */
  fingerprint: string | null;
  footer: string;
}

function describeNotRun(entry: unknown): { check: string; why: string; line: string } {
  if (isText(entry)) return { check: entry, why: entry, line: entry };
  const { check, why } = fieldsOf(entry);
  return { check: asText(check), why: asText(why), line: `${asText(check)}: ${asText(why)}` };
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
    findings: findings.filter((finding) => !finding.devOnly && !finding.noted),
    devTools: findings.filter((finding) => finding.devOnly),
    noted: findings.filter((finding) => finding.noted && !finding.devOnly),
    checked: Array.isArray(fields['checked']) ? textList(fields['checked']) : [DEFAULT_CHECKED],
    notRunChecks: notRun.map(({ check, why }) => ({ check, why })),
    scope: textList(shape.scope),
    fingerprint: shape.fingerprint,
    run: isText(fields['run']) ? fields['run'] : null,
  };
}

function readScan(stanchDir: string, currentFingerprint: string): ScanRead {
  const read = readMaskedValue(path.join(stanchDir, FILES.scan));
  const footer = fieldsOf(read.data)['footer'];
  const unread = (gaps: Gaps): ScanRead => ({ gaps, findings: [], devTools: [], noted: [], checked: [], notRunChecks: [], byHand: [], scope: [], fingerprint: null, run: null, footer: isText(footer) ? footer : '' });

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
  /** Checklist items this shard confirmed as still open. */
  confirmed: ChecklistItem[];
  /** Checklist items this shard answered fixed with a code line. */
  fixed: string[];
}

const unfinishedShard = (gaps: Gaps): ShardRead => ({ gaps, finished: false, findings: [], outcomes: [], covered: [], scope: [], planned: [], confirmed: [], fixed: [] });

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

function readShard(stanchDir: string, pass: string, shard: PlannedShard, shardCount: number, currentFingerprint: string, run: string | null, checklist: readonly ChecklistItem[], moved: (file: string) => boolean): ShardRead {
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
  // The fingerprint can be worked out from the repository's files. The run token cannot: only this scan's agents were given it.
  if (run === null || shape.fields['run'] !== run) return unfinishedShard(notFinished('not from this scan: its run token is missing or differs from the scan\'s, so the file is ignored'));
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
  // A file the shard only excluded was not read, whatever reason it gave: the scanned code can talk an agent into excluding what it should read.
  const scope = shape.scope.map(normalizePath);
  const answered = readChecklistAnswers(shape.fields, shard.files ?? [], checklist, moved);
  const answerGaps = joinGaps(...answered.problems.map((problem) => notFinished(problem)));
  return {
    confirmed: answered.open,
    fixed: answered.fixed,
    gaps: joinGaps(partialGaps, notes, answerGaps),
    finished: shape.status !== 'partial',
    findings: findings.map(capUncitedPublic).map(capUnscenarioedLogic),
    outcomes: claims,
    covered: scope,
    scope,
    planned: shard.files ?? [],
  };
}

type PassRead =
  | { skipped: true; pass: string; byChoice: boolean; carriedOutcomes: ClaimAnswer[] }
  | { skipped: false; pass: string; gaps: Gaps; finished: boolean; findings: AiFinding[]; outcomes: ClaimAnswer[]; carriedOutcomes: ClaimAnswer[]; unreadFiles: string[]; scope: string[]; confirmed: ChecklistItem[]; fixed: string[]; shardsRead: number; roundOf: Map<Finding, number> };

interface ReadContext { run: string | null; stanchDir: string; map: MapInfo; fingerprint: string; carried: Carried | null; checklist: readonly ChecklistItem[]; second: ReadonlySet<string>; moved: (file: string) => boolean }

function readAiPass(pass: string, { run, stanchDir, map, fingerprint: currentFingerprint, carried, checklist, second, moved }: ReadContext): PassRead {
  const passPlan = fieldsOf(fieldsOf(map.plan?.['passes'])[pass]);
  // Outcomes an unchanged claim file keeps from the full run. A fresh outcome for the same claim replaces it.
  const carriedAll = (carried?.judged ?? []).filter((j) => j.pass === pass).map((j) => j.o);
  // Declared scope: not run by choice, so not a failure. A re-check skips a pass with no changed file the same way.
  if ((map.light || map.mode === 'recheck') && passPlan['skipped']) return { skipped: true, pass, byChoice: map.light, carriedOutcomes: carriedAll };
  const shards = plannedShards(passPlan);
  const reads = shards.map((shard) => readShard(stanchDir, pass, shard, shards.length, currentFingerprint, run, checklist, moved));
  const finished = reads.every((read) => read.finished);
  const fresh = reads.flatMap((read) => read.outcomes);
  const freshIds = new Set(fresh.map((o) => o.claim_id));
  const carriedOutcomes = carriedAll.filter((o) => !freshIds.has(o.claim_id));
  const outcomes = [...fresh, ...carriedOutcomes];
  const step = passStep(pass);

  const claimsGaps = pass === INDEX_CLAIMS_PASS && map.mapClaims && finished ? claimsProblems(map.mapClaims, outcomes) : [];
  const covered = new Set(reads.flatMap((read) => read.covered));
  const unreadFiles = [...new Set(reads.flatMap((read) => read.planned).map(normalizePath))].filter((file) => !covered.has(file));
  const unreadGaps: Gaps = unreadFiles.length > 0
    ? { unfinished: [step], notRun: [`${step} did not read ${unreadFiles.length} planned file${plural(unreadFiles.length)}`] }
    : NO_GAPS;
  return {
    skipped: false,
    pass,
    gaps: joinGaps(...reads.map((read) => read.gaps), claimsGaps.length > 0 ? didNotFinish(step, claimsGaps.join('; ')) : NO_GAPS, unreadGaps),
    finished,
    findings: reads.flatMap((read) => read.findings),
    outcomes,
    carriedOutcomes,
    confirmed: reads.flatMap((read) => read.confirmed),
    fixed: reads.flatMap((read) => read.fixed),
    shardsRead: reads.filter((read) => read.finished).length,
    roundOf: new Map(reads.flatMap((read, i) => read.findings.map((g): [Finding, number] => [g, second.has(`${pass}:${shards[i]?.n ?? 1}`) ? 2 : 1]))),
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
  confirmed: ChecklistItem[];
  fixed: string[];
  shardsRead: number;
  /** Which round (1 or 2) each AI finding was raised in. */
  roundOf: Map<Finding, number>;
}

function readAiPasses(context: ReadContext): AiPasses {
  const { map } = context;
  const result: AiPasses = { gaps: NO_GAPS, checked: [], findings: [], judged: [], claims: [], answers: [], unread: [], skipped: [], scope: [], confirmed: [], fixed: [], shardsRead: 0, roundOf: new Map() };
  const allGaps: Gaps[] = [];
  for (const pass of AI_PASSES) {
    const read = readAiPass(pass, context);
    if (read.skipped) {
      if (read.byChoice) result.skipped.push(pass);
      // A pass a re-check skipped keeps the full run's outcomes, and the claims pass must still answer every claim.
      const claimsGaps = pass === INDEX_CLAIMS_PASS && !read.byChoice && map.mapClaims ? claimsProblems(map.mapClaims, read.carriedOutcomes) : [];
      if (claimsGaps.length > 0) allGaps.push(didNotFinish(passStep(pass), claimsGaps.join('; ')));
      result.judged.push(...read.carriedOutcomes.map((o) => ({ pass, o })));
      const shown = read.carriedOutcomes.map((outcome): JudgedClaim => ({ ...outcome, claim: isText(outcome['claim']) ? outcome['claim'] : map.claimText.get(outcome.claim_id) }));
      (pass === ANSWERS_PASS ? result.answers : result.claims).push(...shown);
      continue;
    }
    result.confirmed.push(...read.confirmed);
    result.fixed.push(...read.fixed);
    result.shardsRead += read.shardsRead;
    allGaps.push(read.gaps);
    if (read.unreadFiles.length > 0) result.unread.push({ pass, files: read.unreadFiles });
    if (read.finished) result.checked.push(passStep(pass));
    result.findings.push(...read.findings);
    for (const [g, round] of read.roundOf) result.roundOf.set(g, round);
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
function recordRun(dir: string, findings: Finding[], run: { isComplete: boolean; fingerprint: string | null; coverage: string[]; hidden?: Finding[]; keepOpen?: ReadonlySet<string> }): { stuck: NonNullable<ReportInput['stuck']>; gone: string[] } {
  const store = openStore(dir);
  try {
    const previous = store.lastRun();
    // Findings the user left as wont_fix go to the memory too, so it keeps them; they are not shown.
    const sync = store.syncRun({ complete: run.isComplete, fingerprint: run.fingerprint, head: currentHead(dir), renames: renamesSince(dir, previous?.head), ...(run.keepOpen ? { keepOpen: run.keepOpen } : {}) }, [...findings, ...(run.hidden ?? [])], { files: run.coverage });
    findings.forEach((finding, index) => {
      const id = sync.ids[index];
      if (id) finding.sid = id;
      else delete finding.sid;
    });
    const isStuck = (status: Status): boolean => status === 'failed' || status === 'unverified';
    return { gone: sync.gone, stuck: store.list().filter((row) => isStuck(row.status)).map((row) => ({ id: row.id, status: row.status, ...(row.title === undefined ? {} : { title: row.title }) })) };
  } finally { store.close(); }
}

/** The findings memory's records, read without taking its lock. */
function storedRecords(dir: string): StoredFinding[] {
  const store = openStore(dir, { readonly: true });
  try { return store.list(); } finally { store.close(); }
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

const sameThing = (a: { file: string; check: string; resource: unknown }, b: { file: string; check: string; resource: unknown }): boolean => normalizePath(a.file) === normalizePath(b.file) && a.check === b.check && asText(a.resource) === asText(b.resource);

/** The earlier findings a pass confirmed as still open, as findings. The full run's own finding is used when there is one, so its key and id stay. */
function confirmedFindings(items: readonly ChecklistItem[], baseline: FullRunBaseline | null, already: readonly Finding[], carriedOn: string): Finding[] {
  const bySid = new Map((baseline?.findings ?? []).flatMap((g) => (g.sid === undefined ? [] : [[g.sid, g] as const])));
  const out: Finding[] = [];
  for (const item of items) {
    const known = bySid.get(item.id);
    const finding: Finding = known ? { ...known } : { id: `CK-${item.id}`, check: item.check, resource: item.resource, class: item.class, severity: item.severity, confidence: item.confidence, file: item.file, line: item.line, title: item.title, evidence: item.cause, fix: item.fix, sources: ['ai:recheck'] };
    if (!known) finding.carried = carriedOn;
    if ([...already, ...out].some((g) => sameThing(g, finding))) continue;
    out.push(finding);
  }
  return out;
}

const MS_PER_MINUTE = 60_000;

/**
 * A finding that names a checklist id in `same_as` is the same problem as that earlier finding. It binds when the file
 * is the same, and is rejected when the id belongs to a finding in another file. An id that is also a scan finding's id
 * and sits in another file stays a plain scan same_as. Nothing is matched by similarity.
 */
function bindSameAs(found: AiFinding[], items: readonly ChecklistItem[], scanFindings: readonly Finding[]): { bound: ChecklistItem[]; rest: AiFinding[]; gaps: Gaps } {
  const byId = new Map(items.map((item) => [item.id, item]));
  const scanIds = new Set(scanFindings.map((g) => g.id));
  const bound: ChecklistItem[] = [];
  const rest: AiFinding[] = [];
  const problems: string[] = [];
  for (const g of found) {
    const item = g.same_as === undefined ? undefined : byId.get(g.same_as);
    if (!item || g.same_as === undefined) { rest.push(g); continue; }
    if (normalizePath(item.file) === normalizePath(g.file)) { if (!bound.includes(item)) bound.push(item); continue; }
    if (scanIds.has(g.same_as)) { rest.push(g); continue; }
    problems.push(`same_as ${g.same_as} on ${g.file}:${g.line} names a finding in another file (${item.file}), so it is rejected`);
  }
  return { bound, rest, gaps: problems.length > 0 ? didNotFinish('AI passes', problems.slice(0, MAX_SHOWN_PROBLEMS).join('; ')) : NO_GAPS };
}

/**
 * Spec section 10, D1. A finding whose same_as names a scan finding or a first-round AI finding is a repeat the list
 * was meant to stop. It is counted as bound when both sit in one file. A same_as naming another file is not honoured:
 * the finding is kept and the report says so. Nothing is matched by similarity.
 */
function countRepeats(found: readonly AiFinding[], roundOf: ReadonlyMap<Finding, number>, scanFindings: readonly Finding[]): { bound: number; notes: string[] } {
  let bound = 0;
  const notes: string[] = [];
  for (const g of found) {
    if (g.same_as === undefined) continue;
    const mine = roundOf.get(g) ?? 1;
    const targets = [...scanFindings, ...found.filter((h) => h !== g && (roundOf.get(h) ?? 1) < mine)].filter((h) => h.id === g.same_as);
    if (targets.length === 0) continue;
    if (targets.some((h) => normalizePath(h.file) === normalizePath(g.file))) bound++;
    else notes.push(`same_as ${g.same_as} on ${g.file}:${g.line} names a finding in another file (${targets[0]?.file ?? ''}), so it was not applied and the finding is kept`);
  }
  return { bound, notes: notes.slice(0, MAX_SHOWN_PROBLEMS) };
}

const isAiCopy = (g: Finding): boolean => g.sources.length > 0 && g.sources.every((source) => source.startsWith('ai:')) && g.carried === undefined && !g.id.startsWith('CL-') && !g.id.startsWith('CK-');

/** Findings the merge folded into another one of the same file and class under another id, with no same_as linking them. */
function slippedRepeats(findings: readonly Finding[]): number {
  let slipped = 0;
  for (const g of findings) {
    const ids = new Set([g.id, ...(g.merged_from ?? []).map((c) => c.id)]);
    for (const copy of g.merged_from ?? []) {
      if (isAiCopy(copy) && copy.class === g.class && normalizePath(copy.file) === normalizePath(g.file) && copy.id !== g.id && !(copy.same_as !== undefined && ids.has(copy.same_as))) slipped++;
    }
  }
  return slipped;
}

/** What the re-check shows at the top of the report. */
function recheckView(map: MapInfo, carried: Carried | null, gone: readonly string[]): RecheckView | undefined {
  const rc = map.recheck;
  if (rc?.state !== 'active') return undefined;
  const why = (file: string): RecheckView['reviewed'][number]['why'] => (rc.added.includes(file) ? 'new' : rc.changed.includes(file) ? 'changed' : 'imports a changed file, a heuristic');
  return {
    date: rc.baselineDate, changedCount: rc.changed.length, deletedCount: rc.deleted.length, unchangedCount: rc.carriedFiles.length,
    reviewed: rc.reviewed.map((file) => ({ file, why: why(file) })), fixed: [...gone], carriedFindings: carried?.findings.length ?? 0,
  };
}

/** The baseline the next re-check compares with: only a complete full run leaves one. */
function leaveBaseline(dir: string, map: MapInfo, scan: ScanRead, passes: AiPasses, findings: Finding[]): void {
  if (map.fileHashes === undefined || map.planSignature === undefined || scan.fingerprint === null) return;
  const ai = findings.filter((g) => !g.id.startsWith('CL-') && g.sources.length > 0 && g.sources.every((source) => source.startsWith('ai:')));
  const windows = Object.fromEntries(ai.flatMap((g) => { const w = g.sid === undefined ? null : windowHash(dir, g.file, g.line); return g.sid !== undefined && w !== null ? [[g.sid, w] as const] : []; }));
  writeBaseline(dir, {
    version: 1, coverageVersion: COVERAGE_VERSION, date: new Date().toISOString(), commit: currentHead(dir), fingerprint: scan.fingerprint, planSignature: map.planSignature, fileHashes: map.fileHashes,
    claims: (map.mapClaims ?? []).map((c) => ({ claim_id: c.claim_id, file: c.file, text: asText(c.text) })), findings: ai, judged: passes.judged, windows,
  });
}

export function buildReport(dir = '.', options: ReportOptions = {}) {
  sweepStanch(dir);
  const stanchDir = path.join(dir, STANCH_DIR);
  const trust = stateDir(dir);
  const map = readMap(trust);
  const currentFingerprint = computeFingerprint(path.resolve(dir)); // what the files are now, to compare with the scan and every AI envelope
  const scan = readScan(trust, currentFingerprint);
  const recheck = readRecheck(path.resolve(dir), trust, map, currentFingerprint);
  const second = new Set(isScopePlan(map.plan) ? roundsOf(map.plan)[1].map((p) => `${p.pass}:${p.n}`) : []);
  const baseline = readEarlier(path.resolve(dir), currentFingerprint);
  const baselineHashes = toMap(baseline?.fileHashes ?? []);
  const moved = (file: string): boolean => baseline !== null && ownGet(hashFiles(path.resolve(dir), [file]), file) !== ownGet(baselineHashes, file); // changed, new or deleted since the last full check
  const passes = readAiPasses({ run: scan.run, stanchDir, map, fingerprint: currentFingerprint, carried: recheck.carried, checklist: recheck.checklist?.items ?? [], second, moved });
  const binding = bindSameAs(passes.findings, recheck.checklist?.items ?? [], scan.findings);
  passes.confirmed.push(...binding.bound.filter((item) => !passes.confirmed.some((c) => c.id === item.id)));
  const repeats = countRepeats(binding.rest, passes.roundOf, scan.findings);
  const stored = storedRecords(dir);
  const baselineIds = new Set((baseline?.findings ?? []).flatMap((g) => (g.sid === undefined ? [] : [g.sid])));
  const exists = (file: string | undefined): boolean => file !== undefined && fs.existsSync(path.join(dir, file));
  const aiOpen = stored.filter((r) => isOpenRecord(r) && isAiRecord(r, baselineIds) && exists(r.file));
  // The passes owe an answer for every open AI finding in the files they read. A checklist that is missing, stale or unreadable cannot be told from one that was never needed,
  // so with such findings held open the run is unfinished and no go can come from it.
  const owed = recheck.checklist === null && !map.light && map.recheck?.state !== 'needs-full' ? aiOpen.filter((r) => map.recheck?.state !== 'active' || (r.file !== undefined && map.recheck.reviewed.includes(r.file))) : [];
  const checklistGap = owed.length > 0 ? didNotFinish('checklist', `checklist.json is missing or belongs to another scan, and ${owed.length} open AI finding${plural(owed.length)} (${owed.slice(0, MAX_SHOWN_PROBLEMS).map((r) => r.id).join(', ')}) need an answer: scan again`) : NO_GAPS;
  let gaps = joinGaps(scan.gaps, checkPlan(map, currentFingerprint), checkClaimsCoverage(map), recheck.gaps, passes.gaps, binding.gaps, checklistGap);

  // A finding the user left as wont_fix is not raised again unless the code changed there.
  const keep = (recheck.checklist?.doNotRaise ?? []).filter((x) => !x.changed);
  const isHidden = (g: Finding): boolean => g.sources.some((source) => source.startsWith('ai:')) && keep.some((x) => sameThing(x, g));
  const hidden = binding.rest.filter(isHidden);
  const visible = binding.rest.filter((g) => !isHidden(g));
  const carriedOn = recheck.carried?.date ?? '';
  const carriedFindings = recheck.carried?.findings ?? [];
  const confirmed = confirmedFindings(passes.confirmed, baseline, carriedFindings, carriedOn);
  // A finding the checklist confirmed keeps the full run's own record, so its id holds even when the pass quotes other words.
  const raised = visible.filter((g) => !confirmed.some((c) => sameThing(c, g)));
  const hiddenNotes = hidden.length > 0 ? [`${hidden.length} AI finding${plural(hidden.length)} not raised again: the user left ${hidden.length > 1 ? 'them' : 'it'} as wont_fix and the code there did not change`] : [];

  // The earlier AI findings the memory holds open. One is marked gone only when a pass answered it fixed with a code line, or its file no longer exists.
  const answeredOpen = new Set(passes.confirmed.map((item) => item.id));
  const answeredFixed = new Set(passes.fixed.filter((id) => !answeredOpen.has(id)));
  const keepOpen = new Set(aiOpen.map((r) => r.id).filter((id) => !answeredFixed.has(id)));
  const shown = [...scan.findings, ...raised, ...carriedFindings, ...confirmed];
  const earlier = new Map((baseline?.findings ?? []).flatMap((g) => (g.sid === undefined ? [] : [[g.sid, g] as const])));
  // Held open but neither answered nor raised this run: listed again under its id and said so, never called fixed.
  const unconfirmed = aiOpen.filter((r) => keepOpen.has(r.id) && !answeredOpen.has(r.id) && !shown.some((g) => g.sid === r.id || sameThing(g, { file: r.file ?? '', check: r.check ?? '', resource: r.resource ?? '' })));
  const unconfirmedFindings = unconfirmed.flatMap((r) => { const g = earlier.get(r.id); return g ? [{ ...g, carried: (baseline?.date ?? '').slice(0, 10) }] : []; });
  // An unconfirmed record the last full run does not list (found in a re-check) has no finding to show, so the run cannot call it fixed or leave it out of a go.
  const lost = unconfirmed.filter((r) => !earlier.has(r.id));
  if (lost.length > 0) gaps = joinGaps(gaps, didNotFinish('open findings', `${lost.length} open finding${plural(lost.length)} (${lost.slice(0, MAX_SHOWN_PROBLEMS).map((r) => r.id).join(', ')}) found in an earlier re-check could not be confirmed or shown`));
  const unconfirmedNotes = unconfirmed.map((r) => `${r.id} was not confirmed this run: no pass answered or raised it, so it stays open`);
  const found = [...shown, ...unconfirmedFindings];
  // A promise link only cites an existing finding and marks the claim in the list. It never creates a finding, never changes a
  // severity and never changes the verdict: the verdict reads the claims as the claims pass judged them.
  const links = map.mapClaims ? contradictions(map.mapClaims, passes.judged, found) : new Map<string, Finding>();
  const allFindings = map.mapClaims ? synthesizeClaims(map.mapClaims, passes.judged, found) : found;
  const cannotTell = new Set([...passes.claims, ...passes.answers].filter((claim) => claim.outcome === 'cannot_tell').map((claim) => claim.claim_id));
  if (links.size > 0) passes.claims = passes.claims.map((claim) => {
    const g = links.get(claim.claim_id);
    return g ? { ...claim, outcome: 'broken' as const, evidence: [{ file: g.file, line: g.line }], note: `Contradicted by a finding: "${g.title}" (${g.check})` } : claim;
  });
  // The production-path cap runs here, once, on the merged list: fresh shard findings, carried and restored ones, checklist confirmations and synthesized claim findings all pass through it.
  const findings = mergeFindings(allFindings.map(capNonProductionPath));
  const verdictInfo = verdictFor(findings, { unfinished: [...new Set(gaps.unfinished)], cannotTell, light: map.light });

  // A re-check only proves a finding gone in the files it looked at again: changed, importing and deleted files.
  const lookedAt = map.recheck?.state === 'active' ? new Set([...map.recheck.reviewed, ...map.recheck.deleted]) : null;
  const deletedFiles = stored.flatMap((r) => (r.file !== undefined && !exists(r.file) ? [normalizePath(r.file)] : []));
  const coverage = new Set([...[...scan.scope.map(normalizePath), ...passes.scope].filter((file) => lookedAt === null || lookedAt.has(file)), ...deletedFiles]);
  const isComplete = gaps.unfinished.length === 0 && !!scan.fingerprint && !map.light;
  const { stuck, gone } = recordRun(dir, findings, { isComplete, fingerprint: scan.fingerprint, coverage: [...coverage], hidden: mergeFindings(hidden), keepOpen });
  if (isComplete && map.mode === 'full') leaveBaseline(path.resolve(dir), map, scan, passes, findings);

  const rv = recheckView(map, recheck.carried, gone);
  const checklistItems = recheck.checklist?.items ?? [];
  const withoutSameAs = visible.filter((g) => checklistItems.some((item) => sameThing(item, g))).length;
  const stats = checklistItems.length > 0 && !map.light ? { checklist: { items: checklistItems.length, withSameAs: binding.bound.length, withoutSameAs } } : {};
  const repeatStats = passes.shardsRead > 0 ? { repeats: { withSameAs: repeats.bound, slipped: slippedRepeats(findings) } } : {};
  const run: RunView | undefined = (map.estimate || checklistItems.length > 0 || passes.shardsRead > 0) && !map.light
    ? { ...stats, ...repeatStats, estimate: map.estimate ?? null, used: map.estimate ? { files: new Set(passes.scope).size, subagents: passes.shardsRead, minutes: Math.max(0, Math.round((Date.now() - Date.parse(map.estimate.startedAt)) / MS_PER_MINUTE)) } : null }
    : undefined;
  const view: ReportInput = structuredClone({
    meta: metaFor(dir, options), light: map.light, skipped: passes.skipped, stuck, devTools: scan.devTools, noted: scan.noted, findings,
    checked: [...scan.checked, ...passes.checked], scanNotRun: scan.notRunChecks, byHand: scan.byHand, notRun: [...gaps.notRun, ...hiddenNotes, ...unconfirmedNotes, ...repeats.notes], claims: passes.claims, answers: passes.answers, unread: passes.unread,
    ...(map.coverage ? { coverage: map.coverage } : {}),
    ...(rv ? { recheck: rv } : {}),
    ...(run ? { run } : {}),
    verdictInfo, footer: scan.footer, scanDone: scan.fingerprint !== null,
  });
  redactInPlace(view);
  const { markdown, html } = writeReports(stanchDir, view);
  return { findings, markdown, html, ...verdictInfo };
}
