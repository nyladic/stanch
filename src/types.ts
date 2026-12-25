import type { MobileInfo } from './checks/mobile.js';
// Shared types. Anything read from disk or from an agent is `unknown` until a validator has checked it.
import type { Masker } from './mask.js';
import type { SqlState } from './checks/database.js';

// Each closed set is written once, as a value list. The type is derived from it, so the list that guards JSON input
// (parse.ts) and the type the compiler checks can never disagree.
export const SEVERITY_VALUES = ['critical', 'high', 'medium', 'low'] as const;
export const CONFIDENCE_VALUES = ['certain', 'likely'] as const;
export const CLASS_VALUES = ['secrets', 'database', 'auth', 'flows', 'claims', 'config', 'logic'] as const;
export const ENVELOPE_STATUS_VALUES = ['done', 'partial', 'failed'] as const;
export const OUTCOME_VALUES = ['kept', 'broken', 'cannot_tell'] as const;
export const PASS_VALUES = ['access', 'money-data', 'flows', 'claims', 'logic', 'general'] as const;
/** The lifecycle of a stored finding. The allowed moves between these are in store/index.ts. */
export const STATUS_VALUES = ['open', 'in_progress', 'fixed', 'verified', 'unverified', 'failed', 'wont_fix', 'gone', 'rotated_by_user'] as const;
export const VERDICT_VALUES = ['go', 'not yet', 'inconclusive'] as const;

export type Severity = (typeof SEVERITY_VALUES)[number];
export type Confidence = (typeof CONFIDENCE_VALUES)[number];
export type FindingClass = (typeof CLASS_VALUES)[number];
export type EnvelopeStatus = (typeof ENVELOPE_STATUS_VALUES)[number];
export type ClaimOutcome = (typeof OUTCOME_VALUES)[number];
export type PassName = (typeof PASS_VALUES)[number];
export type Status = (typeof STATUS_VALUES)[number];
export type VerdictName = (typeof VERDICT_VALUES)[number];

/** One problem. Scan checks build it with `mk`; AI passes write the same shape into their envelopes. */
export interface Finding {
  id: string;
  check: string;
  resource: string;
  class: FindingClass;
  severity: Severity;
  confidence: Confidence;
  file: string;
  line: number;
  title: string;
  evidence: string;
  fix: string;
  sources: string[];
  end_line?: number;
  devOnly?: boolean;
  /** Seen and explained but not counted: it never becomes a problem and is listed under "Noted, not counted". */
  noted?: boolean;
  same_as?: string;
  claim_id?: string;
  why?: string;
  first_action?: string;
  who_acts?: string;
  /** Set by mergeFindings. */
  evidences?: string[];
  /** Set by mergeFindings: the other findings folded into this one, each kept whole so the report can list its own place. */
  merged_from?: Finding[];
  /** The member that stands as the entry's identity, as it was before merging: with `merged_from` it lets a merged entry be expanded back into its original members. */
  stood_as?: Finding;
  anchor?: string;
  /** Set on a re-check: the date (YYYY-MM-DD) of the full check whose review this finding keeps. */
  carried?: string;
  sid?: string;
  check_version?: string;
}

export interface ClaimAnswer { claim_id: string; outcome: ClaimOutcome; evidence?: unknown[]; [k: string]: unknown }
export interface Claim { claim_id: string; file: string; line: number; text: string; category?: string; [k: string]: unknown }
export interface Excluded { path: string; why: string }
/** A check that did not run (or not fully). `file` names the file it concerns, so a reader never has to cut the path out of `why`. */
export interface NotRun { check: string; why: string; file?: string }

interface EnvelopeBase {
  stanch: string;
  status: EnvelopeStatus;
  fingerprint: string;
  scope: string[];
  excluded: Excluded[];
  errors: string[];
  findings: Finding[];
  footer?: string;
}

/** `scan.json`: written by the scan, never carries claim answers. */
export interface ScanEnvelope extends EnvelopeBase {
  /** A random token made at scan time and kept only in the trusted state folder and the agents' copy. Every AI shard must echo it, so a shard a repository ships cannot pass as this scan's. */
  run?: string;
  kind: 'scan';
  pass: 'scan';
  claims: Claim[];
  stack: { name: string; supported: boolean };
  tools: Record<string, string>;
  checked: string[];
  notRun: NotRun[];
  notApplicable: NotRun[];
}

/** `ai-<pass>[-<n>].json` and `verify-*.json`: written by an agent, so claims are answers. */
export interface AiEnvelope extends EnvelopeBase {
  kind: 'ai' | 'verify';
  pass: string;
  shard?: number;
  claims: ClaimAnswer[];
}

export type Envelope = ScanEnvelope | AiEnvelope;

/** `.stanch/verify-<id>.json`, written by the fresh check. A field that is missing or not text is the empty string, which matches nothing. */
export interface VerifyEnvelope { run: string; stanch: string; kind: string; id: string; commit: string; check: string; result: string; evidence: string }

/** What a reader checks an envelope against. */
export interface EnvelopeSpec { kind: Envelope['kind']; pass: string; shard?: number | undefined; shardRequired?: boolean }

export interface SrcFile { rel: string; text: string; lines: string[] }

export interface Stack { name: string; supported: boolean; framework: string; supabase: boolean }

export interface Route { kind: 'page' | 'api'; path: string; file: string; router: string; methods?: string[] }

export interface ScanOptions { audit?: boolean; history?: boolean; light?: boolean; recheck?: boolean; model?: string; auditSnapshot?: string; npmBin?: string; osvBin?: string; trivyBin?: string }

/** A route or handler found by the framework table. `guard` says only whether an auth marker sits near it: a lead, never a verdict. (Not named `auth`, which the secret masker treats as a credential key.) */
export interface EntryPoint { file: string; line: number; framework: string; language: string; route: string; guard: 'seen' | 'none-seen' }

/** One row of the coverage table: what was read in a language, at three levels. */
export interface CoverageRow { language: string; files: number; ruleChecked: string[]; aiReviewed: 'yes' | 'no' | 'flows only' | 'none qualified'; deep: string[]; deepRules: string[] }

/** What was read, by language, and the source files no AI pass read (with the reason). Read from map.json. */
export interface Coverage { languages: CoverageRow[]; notRead: { file: string; why: string }[] }

export interface Ctx {
  root: string;
  opts: ScanOptions;
  files: SrcFile[];
  allPaths: string[];
  byRel: globalThis.Map<string, SrcFile>;
  /** Parsed package.json, or null when it is missing or not valid. */
  pkg: PackageJson | null;
  stack: Stack;
  masker: Masker;
  errors: string[];
  excluded: Excluded[];
  browser: Set<string>;
  routes: Route[];
  /** Route and handler markers found in any language, by framework. */
  entries: EntryPoint[];
  tools: Record<string, string>;
  notRun: NotRun[];
  notApplicable?: NotRun[];
  cache: ScanCache;
}

/** Results a check computes once and others reuse. */
export interface ScanCache { mobile?: MobileInfo; alias?: [string, string[]][]; importUse?: { runtime: Set<string>; build: Set<string> }; sql?: SqlState }

/** The parts of package.json Stanch reads. */
export interface PackageJson {
  name?: string;
  version?: string;
  scripts?: Record<string, string>;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
}

export interface CheckModule { id: string; run(ctx: Ctx): Finding[] }

export interface ShardPlan { n: number; files: string[]; claims?: string[] }
export interface PassPlan { files: string[]; shards: ShardPlan[]; skipped?: boolean }
/**
 * A file's hash as a record. Path-keyed data is stored as a list of these, never as an object keyed by path:
 * the secret masker reads a key such as "lib/auth/jwt.ts" as a credential name and would mask its value.
 */
export interface PathHash { path: string; hash: string }

/** What a re-check decided at scan time, kept in the scope plan so the report can state it. */
export type RecheckPlan =
  | { state: 'fallback'; reason: string }
  | { state: 'needs-full'; reason: string; changed: number; planned: number }
  | {
      state: 'active'; baselineDate: string; baselineCommit: string | null;
      /** Planned files whose bytes differ from the full run, or that are new. */
      changed: string[]; added: string[]; deleted: string[];
      /** Heuristic: files whose import lines name a changed or deleted file. */
      importers: string[];
      reviewed: string[];
      /** Every planned file that keeps the full run's review, with the hash it had then. */
      carriedFiles: PathHash[];
    };

/** The measured-run estimate of one run, stored in map.json so the report can show it beside what the run used. */
export interface EstimateRecord { files: number; subagents: number; minutes: [number, number]; costUsd: [number, number]; model: string; runs: number; basis: string; startedAt: string }

/** Earlier AI work a re-check keeps, written to carried.json at scan time. */
export interface Carried {
  fingerprint: string | null;
  date: string;
  findings: Finding[];
  /** Earlier findings that could not be carried: their file is neither unchanged, re-reviewed nor deleted. */
  notCarried: number;
  judged: { pass: string; o: ClaimAnswer & { note?: string; claim?: string } }[];
}

/** What a complete full run leaves in baseline.json for the next re-check. */
export interface FullRunBaseline {
  version: 1;
  /** The coverage rule the full run followed. A baseline without the current number is refused. */
  coverageVersion?: number;
  date: string;
  commit: string | null;
  fingerprint: string;
  planSignature: string;
  fileHashes: PathHash[];
  claims: { claim_id: string; file: string; text: string }[];
  findings: Finding[];
  judged: Carried['judged'];
  /** sha256 of the lines around each carried finding (by finding id) when the full run ended. */
  windows: Record<string, string>;
}

export interface ScopePlan {
  mode: 'full' | 'light' | 'recheck';
  /** sha256 of the bytes of every planned file (full and re-check plans). */
  fileHashes?: PathHash[];
  /** Hash of what defines the plan (passes and entry points); a re-check compares it with the full run's. */
  planSignature?: string;
  recheck?: RecheckPlan;
  shardMax: number;
  passes: Record<PassName, PassPlan>;
  /** Reviewable files no pass lists, each with the reason. Never dropped silently. */
  notRead?: { file: string; why: string }[];
  fingerprint?: string | null;
}

export interface Map {
  stanch: string;
  stack: { name: string; supported: boolean; genericOnly: boolean };
  routes: Pick<Route, 'kind' | 'path' | 'file' | 'methods'>[];
  migrations: { file: string; tables: string[] }[];
  tables: { name: string; file: string; line: number; columns: unknown; rls: unknown; policies: string[] }[];
  buckets: { name: string; public: boolean; file: string; line: number }[];
  env: { name: string; declared: boolean; uses: { file: string; line: number }[] }[];
  claims: Claim[];
  clientFiles: string[];
  entryPoints: EntryPoint[];
  mobile: MobileInfo;
  coverage: { languages: CoverageRow[] };
  fingerprint: string | null;
  scopePlan: ScopePlan;
  estimate?: EstimateRecord;
}

export interface ScanResult { scan: ScanEnvelope; map: Map; ctx: { fileCount: number }; carried?: Carried; checklist?: ChecklistFile; earlier?: FullRunBaseline }

/** The id the findings memory gives a finding: S-001, S-002, ... */
export type StoredFindingId = `S-${string}`;

export const isStoredFindingId = (value: string): value is StoredFindingId => /^S-\d+$/.test(value);

/** One finding as the findings memory keeps it. */
export interface StoredFinding {
  id: StoredFindingId;
  n: number;
  key: string;
  status: Status;
  firstSeen: string;
  lastSeen?: string;
  file?: string;
  line?: number;
  severity?: Severity;
  confidence?: Confidence;
  class?: FindingClass;
  check?: string;
  resource?: string;
  title?: string;
  evidence?: string;
  flags?: string[];
}
export interface RunRecord { at: string; complete: boolean; fingerprint: string | null; head: string | null; added: number; kept: number; gone: number }
export interface StoreState { schema: number; nextId: number; findings: Record<string, StoredFinding>; runs: RunRecord[] }

/** One line of `events.jsonl`: the store's append-only log. */
export type StoreEvent = { t: string } & (
  | { type: 'added'; id: string; status: 'open' }
  | { type: 'status'; id: string; from: Status; to: Status; why: string; by: string }
  | { type: 'moved'; id: string; from: string | undefined; to: string; why: string }
  | ({ type: 'run'; inconclusive: boolean } & RunRecord)
);

/**
 * Invariants verdictFor keeps: `go` has no blockers, doubts or unfinished work; `not yet` has at least one blocker;
 * only `inconclusive` carries doubts. Not a union because readers call `.includes` on these lists for any verdict.
 */
export interface Verdict { verdict: VerdictName; blockers: Finding[]; doubtful: Finding[]; unfinished: string[] }

/** The PreToolUse payload that arrives as JSON on stdin. Every field may be absent. */
export interface HookInput { cwd?: string; agent_type?: string; tool_name?: string; tool_input?: { file_path?: string; notebook_path?: string } }

/** One root cause: findings grouped by report/group.ts. */
export interface Problem {
  key: string;
  top: Finding;
  items: Finding[];
  id: string;
  class: FindingClass;
  severity: Severity;
  confidence: Confidence;
  secret: boolean;
  testOnly: boolean;
  exposed: boolean;
  keys: string[];
}

export type WhoKey = 'code' | 'supabase' | 'payments' | 'provider' | 'hosting';
/** The plain-language wording for a finding (report/plain.ts). */
export interface Plain { known: boolean; head: string; why: string; who: WhoKey; whoLabel: string; first: string }

/** A fix scope, as `.stanch-fix/scope.json` holds it. */
export interface FixScope {
  version: number;
  id: string;
  branch: string;
  base: string;
  projectDir: string;
  allowedFiles: string[];
  allowedDirs: string[];
  denied: string[];
  deniedExisting: string[];
}

/** What `.stanch-fix/baseline.json` holds (an older layout was a bare list of findings). */
export interface BaseEntry { key: string; check: string; severity: string }
export interface BaselineFile { status?: string; checked?: string[]; notRun?: string[]; findings?: BaseEntry[] }

/** `.stanch-fix/result.json`: what fix-finish found, read again by fix-verify. */
export interface FixResult {
  id: string;
  commit: string;
  base: string;
  requiredCheck: { check: string; resource: string; file: string };
  awaiting: boolean;
  checkComplete: boolean;
  aiOnly: boolean;
  coverage: { baselineComplete: boolean; postFixComplete: boolean; postFixStatus: string; postFixNotRun: string[] };
  checkStillPresent: boolean;
  newHigh: string[];
}

/** A claim or question outcome joined with the claim text. */
export type JudgedClaim = ClaimAnswer & { claim?: string | undefined };

/** What buildReport hands to the renderers. */
/** What the report page says about the run itself. Client and code copy are shown only when given. */
export interface ReportMeta {
  project: string;
  commit: string | null;
  checkedOn: string;
  client?: string;
  objective?: string;
  codeDeletedOn?: string;
}

export interface ReportInput {
  meta?: ReportMeta;
  light?: boolean;
  skipped?: string[];
  stuck?: { id: string; title?: string; status: Status }[];
  devTools?: Finding[];
  /** Scan findings that are explained but not counted. */
  noted?: Finding[];
  findings: Finding[];
  checked?: string[];
  notRun?: string[];
  /** The scan's own not-run notes with the check id each one names: the one source of "did this check run" (see report/coverage-truth.ts). */
  scanNotRun?: { check: string; why: string }[];
  /** Notes to check by hand: shown in their own section, never counted in the verdict. */
  byHand?: string[];
  claims?: JudgedClaim[];
  answers?: JudgedClaim[];
  unread?: { pass: string; files: string[] }[];
  coverage?: Coverage;
  verdictInfo?: Verdict;
  footer?: string;
  scanDone?: boolean;
  /** Set on a re-check: what was reviewed again and what kept the full run's review. */
  recheck?: RecheckView;
  /** The estimate made before the run, next to what the run used. */
  run?: RunView;
}

export interface RecheckView {
  date: string;
  /** Changed and new planned files that exist now. */
  changedCount: number;
  deletedCount: number;
  unchangedCount: number;
  /** Files reviewed now, with why. */
  reviewed: { file: string; why: 'changed' | 'new' | 'imports a changed file, a heuristic' }[];
  fixed: string[];
  carriedFindings: number;
}

export interface RunView {
  estimate: EstimateRecord | null;
  used: { files: number; subagents: number; minutes: number } | null;
  /** How the passes handled the checklist: items given, re-raised with same_as, re-raised without it. */
  checklist?: { items: number; withSameAs: number; withoutSameAs: number };
  /** Repeats across passes: raised with same_as bound to an earlier finding, and merged although no same_as linked them. */
  repeats?: { withSameAs: number; slipped: number };
}

/** What a known key format means for severity: live keys are the worst, test keys the mildest. */
export type KeyKind = 'live' | 'test' | 'webhook' | 'jwt' | 'pem';
export interface KeyPattern { type: string; label: string; re: RegExp; kind: KeyKind }

/** One open finding of the last run, as a re-check pass gets it in its checklist. */
export interface ChecklistItem { id: string; file: string; line: number; check: string; resource: string; class: FindingClass; severity: Severity; confidence: Confidence; title: string; cause: string; fix: string }
/** A finding the user left with status wont_fix: not raised again unless the code changed there. */
export interface DoNotRaise { id: string; file: string; line: number; check: string; resource: string; title: string; changed: boolean }
/** checklist.json: written by a re-check scan, read by `stanch checklist` and the report. */
export interface ChecklistFile { fingerprint: string | null; items: ChecklistItem[]; doNotRaise: DoNotRaise[] }
