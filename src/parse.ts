// The edge of the program. Everything read from disk, from an agent or from stdin is `unknown` until one of these
// functions has checked it. Each throws a StanchError that names the first thing wrong, as a path like `findings[2].line`.
import { ERROR_CODES, StanchError } from './errors.js';
import { isObjectId } from './ids.js';
import { isStoredFindingId, CLASS_VALUES, CONFIDENCE_VALUES, ENVELOPE_STATUS_VALUES, OUTCOME_VALUES, PASS_VALUES, SEVERITY_VALUES, STATUS_VALUES } from './types.js';
import type {
  AiEnvelope, BaseEntry, BaselineFile, Claim, ClaimAnswer, Envelope, EnvelopeSpec, Excluded, Finding, FixResult, FixScope, HookInput, NotRun, PackageJson, PassPlan, RunRecord,
  ScanEnvelope, ScopePlan, ShardPlan, Status, StoreEvent, StoredFinding, StoredFindingId, StoreState, VerifyEnvelope,
} from './types.js';


/** Any object that is not an array. */
export const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
type Obj = Record<string, unknown>;
const bad = (where: string, problem: string): never => {
  throw new StanchError(ERROR_CODES.invalidInput, `${where} ${problem}.`, 'Delete the file and run the check again, or fix that field.');
};

const isObj = isRecord;

/** Parse JSON text. A syntax error becomes a StanchError, so callers handle one error type. */
export function parseJson(text: string, where = 'json'): unknown {
  try { return JSON.parse(text); } catch { return bad(where, 'is not valid JSON'); }
}

function obj(v: unknown, where: string): Obj {
  return isObj(v) ? v : bad(where, 'must be an object');
}
function str(v: unknown, where: string): string {
  return typeof v === 'string' ? v : bad(where, 'must be a string');
}
function nonEmpty(v: unknown, where: string): string {
  const s = str(v, where);
  return s.length > 0 ? s : bad(where, 'must not be empty');
}
function num(v: unknown, where: string): number {
  return typeof v === 'number' && Number.isFinite(v) ? v : bad(where, 'must be a number');
}
function int(v: unknown, where: string, min = 0): number {
  return typeof v === 'number' && Number.isInteger(v) && v >= min ? v : bad(where, `must be an integer of ${min} or more`);
}
function bool(v: unknown, where: string): boolean {
  return typeof v === 'boolean' ? v : bad(where, 'must be true or false');
}
function list<T>(v: unknown, where: string, item: (x: unknown, at: string) => T): T[] {
  if (!Array.isArray(v)) return bad(where, 'must be a list');
  return v.map((x: unknown, i) => item(x, `${where}[${i}]`));
}
function oneOf<T extends string>(values: readonly T[], v: unknown, where: string): T {
  const hit = values.find((x) => x === v);
  return hit ?? bad(where, `must be one of ${values.join(', ')}`);
}
/** The field of an object, or undefined when it is absent. */
const opt = <T>(o: Obj, key: string, where: string, read: (v: unknown, at: string) => T): T | undefined =>
  o[key] === undefined ? undefined : read(o[key], `${where}.${key}`);
const strings = (v: unknown, where: string): string[] => list(v, where, str);
function stringMap(v: unknown, where: string): Record<string, string> {
  return Object.fromEntries(Object.entries(obj(v, where)).map(([k, x]) => [k, str(x, `${where}.${k}`)]));
}

// ---- findings and claims

export function parseFinding(v: unknown, where = 'finding'): Finding {
  const o = obj(v, where);
  const sources = strings(o['sources'], `${where}.sources`);
  if (sources.length === 0) bad(`${where}.sources`, 'must not be empty');
  const f: Finding = {
    id: nonEmpty(o['id'], `${where}.id`),
    check: nonEmpty(o['check'], `${where}.check`),
    resource: nonEmpty(o['resource'], `${where}.resource`),
    class: oneOf(CLASS_VALUES, o['class'], `${where}.class`),
    severity: oneOf(SEVERITY_VALUES, o['severity'], `${where}.severity`),
    confidence: oneOf(CONFIDENCE_VALUES, o['confidence'], `${where}.confidence`),
    file: nonEmpty(o['file'], `${where}.file`),
    line: int(o['line'], `${where}.line`, 1),
    title: nonEmpty(o['title'], `${where}.title`),
    evidence: str(o['evidence'], `${where}.evidence`),
    fix: str(o['fix'], `${where}.fix`),
    sources,
  };
  const endLine = opt(o, 'end_line', where, (x, at) => int(x, at, 1));
  if (endLine !== undefined) f.end_line = endLine;
  const devOnly = opt(o, 'devOnly', where, bool);
  if (devOnly !== undefined) f.devOnly = devOnly;
  const noted = opt(o, 'noted', where, bool);
  if (noted !== undefined) f.noted = noted;
  for (const key of ['same_as', 'claim_id', 'why', 'first_action', 'who_acts', 'anchor', 'sid', 'check_version'] as const) {
    const s = opt(o, key, where, str);
    if (s !== undefined) f[key] = s;
  }
  const evidences = opt(o, 'evidences', where, strings);
  if (evidences !== undefined) f.evidences = evidences;
  return f;
}

export function parseClaim(v: unknown, where = 'claim'): Claim {
  const o = obj(v, where);
  const c: Claim = { ...o, claim_id: nonEmpty(o['claim_id'], `${where}.claim_id`), file: str(o['file'], `${where}.file`), line: int(o['line'], `${where}.line`, 1), text: str(o['text'], `${where}.text`) };
  const category = opt(o, 'category', where, str);
  if (category !== undefined) c.category = category;
  return c;
}

/** An agent's answer for one claim. Case and spacing slips in the outcome ("Cannot tell") are accepted; anything else is not. */
export function parseClaimAnswer(v: unknown, where = 'claim answer'): ClaimAnswer {
  const o = obj(v, where);
  const said = typeof o['outcome'] === 'string' ? o['outcome'].trim().toLowerCase().replace(/\s+/g, '_') : o['outcome'];
  const a: ClaimAnswer = { ...o, claim_id: nonEmpty(o['claim_id'], `${where}.claim_id`), outcome: oneOf(OUTCOME_VALUES, said, `${where}.outcome`) };
  const evidence = opt(o, 'evidence', where, (x, at) => list(x, at, (e) => e));
  if (evidence !== undefined) a.evidence = evidence;
  return a;
}

// ---- envelopes

const parseExcluded = (v: unknown, where: string): Excluded => { const o = obj(v, where); return { path: str(o['path'], `${where}.path`), why: str(o['why'], `${where}.why`) }; };
const parseNotRun = (v: unknown, where: string): NotRun => { const o = obj(v, where); return { check: str(o['check'], `${where}.check`), why: str(o['why'], `${where}.why`), ...(o['file'] === undefined ? {} : { file: str(o['file'], `${where}.file`) }) }; };

/** An envelope from a scan or an agent, checked against what the reader expects of it. */
export function parseEnvelope(v: unknown, spec: EnvelopeSpec, where = 'envelope'): Envelope {
  const o = obj(v, where);
  if (o['stanch'] !== '0.1') bad(`${where}.stanch`, 'must be "0.1"');
  if (o['kind'] !== spec.kind) bad(`${where}.kind`, `must be ${spec.kind}`);
  if (o['pass'] !== spec.pass) bad(`${where}.pass`, `must be ${spec.pass}`);
  const shard = opt(o, 'shard', where, (x, at) => int(x, at, 1));
  if (spec.shard !== undefined && (shard !== undefined || spec.shardRequired === true) && shard !== spec.shard) bad(`${where}.shard`, `must be ${spec.shard}`);
  const base = {
    stanch: '0.1',
    status: oneOf(ENVELOPE_STATUS_VALUES, o['status'], `${where}.status`),
    fingerprint: nonEmpty(o['fingerprint'], `${where}.fingerprint`),
    scope: strings(o['scope'], `${where}.scope`),
    excluded: list(o['excluded'], `${where}.excluded`, parseExcluded),
    errors: strings(o['errors'], `${where}.errors`),
    findings: list(o['findings'], `${where}.findings`, parseFinding),
  };
  const footer = opt(o, 'footer', where, str);
  if (spec.kind === 'scan') {
    const stack = obj(o['stack'], `${where}.stack`);
    const scan: ScanEnvelope = {
      ...base, kind: 'scan', pass: 'scan', ...(typeof o['run'] === 'string' ? { run: o['run'] } : {}),
      claims: list(o['claims'], `${where}.claims`, parseClaim),
      stack: { name: str(stack['name'], `${where}.stack.name`), supported: bool(stack['supported'], `${where}.stack.supported`) },
      tools: stringMap(o['tools'], `${where}.tools`),
      checked: strings(o['checked'], `${where}.checked`),
      notRun: list(o['notRun'], `${where}.notRun`, parseNotRun),
      notApplicable: list(o['notApplicable'], `${where}.notApplicable`, parseNotRun),
    };
    if (footer !== undefined) scan.footer = footer;
    return scan;
  }
  const ai: AiEnvelope = { ...base, kind: spec.kind, pass: spec.pass, claims: list(o['claims'], `${where}.claims`, parseClaimAnswer) };
  if (shard !== undefined) ai.shard = shard;
  if (footer !== undefined) ai.footer = footer;
  return ai;
}

// ---- the plan in map.json

function parseShard(v: unknown, where: string): ShardPlan {
  const o = obj(v, where);
  const s: ShardPlan = { n: int(o['n'], `${where}.n`, 1), files: strings(o['files'], `${where}.files`) };
  const claims = opt(o, 'claims', where, strings);
  if (claims !== undefined) s.claims = claims;
  return s;
}
function parsePassPlan(v: unknown, where: string): PassPlan {
  const o = obj(v, where);
  const p: PassPlan = { files: strings(o['files'], `${where}.files`), shards: list(o['shards'], `${where}.shards`, parseShard) };
  const skipped = opt(o, 'skipped', where, bool);
  if (skipped !== undefined) p.skipped = skipped;
  return p;
}

/** `scopePlan` of map.json, also what `buildScopePlan` returns. */
export function parseScopePlan(v: unknown, where = 'scopePlan'): ScopePlan {
  const o = obj(v, where);
  const mode = o['mode'] === 'full' || o['mode'] === 'light' ? o['mode'] : bad(`${where}.mode`, 'must be full or light');
  const passes = obj(o['passes'], `${where}.passes`);
  const read = (name: (typeof PASS_VALUES)[number]): PassPlan => parsePassPlan(passes[name], `${where}.passes.${name}`);
  const plan: ScopePlan = {
    mode, shardMax: int(o['shardMax'], `${where}.shardMax`, 1),
    passes: { access: read('access'), 'money-data': read('money-data'), flows: read('flows'), claims: read('claims'), logic: read('logic'), general: read('general') },
  };
  if (o['fingerprint'] !== undefined) plan.fingerprint = o['fingerprint'] === null ? null : str(o['fingerprint'], `${where}.fingerprint`);
  return plan;
}

/** What the shard check needs of one pass: whether it was skipped and its shard numbers. */
export interface PlannedPass { skipped: boolean; shards: { n: number }[] }

/**
 * The passes of map.json's scopePlan, read leniently: a map written by hand or by an older Stanch may list only some passes
 * or carry odd shards, and the shard check should then fall back to one shard, not fail.
 */
export function readPlannedPasses(v: unknown): Partial<Record<(typeof PASS_VALUES)[number], PlannedPass>> {
  const passes = isObj(v) && isObj(v['scopePlan']) && isObj(v['scopePlan']['passes']) ? v['scopePlan']['passes'] : {};
  const planned: Partial<Record<(typeof PASS_VALUES)[number], PlannedPass>> = {};
  for (const name of PASS_VALUES) {
    const p = passes[name];
    if (!isObj(p)) continue;
    const shards = Array.isArray(p['shards']) ? p['shards'].flatMap((x: unknown) => (isObj(x) && typeof x['n'] === 'number' ? [{ n: x['n'] }] : [])) : [];
    planned[name] = { skipped: Boolean(p['skipped']), shards };
  }
  return planned;
}

// ---- the store

function storedId(v: unknown, where: string): StoredFindingId {
  const id = str(v, where);
  return isStoredFindingId(id) ? id : bad(where, 'must look like S-001');
}

function parseStoredFinding(v: unknown, where: string): StoredFinding {
  const o = obj(v, where);
  const r: StoredFinding = {
    id: storedId(o['id'], `${where}.id`), n: int(o['n'], `${where}.n`, 1), key: str(o['key'], `${where}.key`),
    status: oneOf(STATUS_VALUES, o['status'], `${where}.status`), firstSeen: str(o['firstSeen'], `${where}.firstSeen`),
  };
  const lastSeen = opt(o, 'lastSeen', where, str);
  if (lastSeen !== undefined) r.lastSeen = lastSeen;
  const file = opt(o, 'file', where, str);
  if (file !== undefined) r.file = file;
  const line = opt(o, 'line', where, (x, at) => int(x, at, 0));
  if (line !== undefined) r.line = line;
  const severity = opt(o, 'severity', where, (x, at) => oneOf(SEVERITY_VALUES, x, at));
  if (severity !== undefined) r.severity = severity;
  const confidence = opt(o, 'confidence', where, (x, at) => oneOf(CONFIDENCE_VALUES, x, at));
  if (confidence !== undefined) r.confidence = confidence;
  const cls = opt(o, 'class', where, (x, at) => oneOf(CLASS_VALUES, x, at));
  if (cls !== undefined) r.class = cls;
  for (const key of ['check', 'resource', 'title', 'evidence'] as const) {
    const s = opt(o, key, where, str);
    if (s !== undefined) r[key] = s;
  }
  const flags = opt(o, 'flags', where, strings);
  if (flags !== undefined) r.flags = flags;
  return r;
}

function parseRunRecord(v: unknown, where: string): RunRecord {
  const o = obj(v, where);
  const nullable = (x: unknown, at: string): string | null => (x === null ? null : str(x, at));
  return {
    at: str(o['at'], `${where}.at`), complete: bool(o['complete'], `${where}.complete`), fingerprint: nullable(o['fingerprint'], `${where}.fingerprint`), head: nullable(o['head'], `${where}.head`),
    added: int(o['added'], `${where}.added`), kept: int(o['kept'], `${where}.kept`), gone: int(o['gone'], `${where}.gone`),
  };
}

/** `state.json`. The schema number is returned as read: migrating an older or refusing a newer one is the store's decision. */
export function parseStoreState(v: unknown, where = 'state.json'): StoreState {
  const o = obj(v, where);
  const findings = Object.fromEntries(Object.entries(obj(o['findings'], `${where}.findings`)).map(([id, r]) => [id, parseStoredFinding(r, `${where}.findings.${id}`)]));
  return { schema: int(o['schema'], `${where}.schema`), nextId: int(o['nextId'], `${where}.nextId`, 1), findings, runs: list(o['runs'], `${where}.runs`, parseRunRecord) };
}

function parseStatus(v: unknown, where: string): Status { return oneOf(STATUS_VALUES, v, where); }

/** One line of events.jsonl. */
export function parseStoreEvent(v: unknown, where = 'event'): StoreEvent {
  const o = obj(v, where);
  const t = str(o['t'], `${where}.t`);
  switch (o['type']) {
    case 'added': return { t, type: 'added', id: str(o['id'], `${where}.id`), status: oneOf(['open'], o['status'], `${where}.status`) };
    case 'status': return { t, type: 'status', id: str(o['id'], `${where}.id`), from: parseStatus(o['from'], `${where}.from`), to: parseStatus(o['to'], `${where}.to`), why: str(o['why'], `${where}.why`), by: str(o['by'], `${where}.by`) };
    case 'moved': return { t, type: 'moved', id: str(o['id'], `${where}.id`), from: opt(o, 'from', where, str), to: str(o['to'], `${where}.to`), why: str(o['why'], `${where}.why`) };
    case 'run': return { t, type: 'run', inconclusive: bool(o['inconclusive'], `${where}.inconclusive`), ...parseRunRecord(o, where) };
    default: return bad(`${where}.type`, 'must be added, status, moved or run');
  }
}

/** The whole events.jsonl. A blank line is skipped; a line that is not an event names its line number. */
export function parseEventsJsonl(text: string): StoreEvent[] {
  return text.split('\n').flatMap((line, i) => (line.trim() === '' ? [] : [parseStoreEvent(parseJson(line, `events.jsonl:${i + 1}`), `events.jsonl:${i + 1}`)]));
}

// ---- other files and input

/** What was read from package.json, and the fields that were dropped for holding the wrong type. */
export interface PackageJsonRead { pkg: PackageJson; problems: string[] }

/**
 * Each field is read on its own, so one wrong-typed field cannot hide the rest: a bad `version` must not skip the dependency checks.
 * In a map of strings, only the non-string entries are dropped.
 */
export function parsePackageJson(v: unknown, where = 'package.json'): PackageJsonRead {
  const o = obj(v, where);
  const pkg: PackageJson = {};
  const problems: string[] = [];
  const drop = (key: string, why: string): void => { problems.push(`${where} field ${key} ${why}`); };
  for (const key of ['name', 'version'] as const) {
    const value = o[key];
    if (value === undefined) continue;
    if (typeof value === 'string') pkg[key] = value; else drop(key, 'is not text and was ignored');
  }
  for (const key of ['scripts', 'dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'] as const) {
    const value = o[key];
    if (value === undefined) continue;
    if (!isObj(value)) { drop(key, 'is not an object and was ignored'); continue; }
    const entries = Object.entries(value);
    const kept = entries.flatMap(([name, entry]): [string, string][] => (typeof entry === 'string' ? [[name, entry]] : []));
    if (kept.length < entries.length) drop(key, `has ${entries.length - kept.length} entries that are not text, and those were ignored`);
    pkg[key] = Object.fromEntries(kept);
  }
  return { pkg, problems };
}

/** A full git object id, because the scope's base goes to git as an argument. */
function objectId(v: unknown, where: string): string {
  const text = str(v, where);
  if (!isObjectId(text)) throw new StanchError(ERROR_CODES.invalidInput, `${where} is not a full git commit id.`);
  return text;
}

/** `.stanch-fix/scope.json`. */
export function parseFixScope(v: unknown, where = 'scope.json'): FixScope {
  const o = obj(v, where);
  return {
    version: num(o['version'], `${where}.version`), id: str(o['id'], `${where}.id`), branch: str(o['branch'], `${where}.branch`), base: objectId(o['base'], `${where}.base`),
    projectDir: str(o['projectDir'], `${where}.projectDir`), allowedFiles: strings(o['allowedFiles'], `${where}.allowedFiles`), allowedDirs: strings(o['allowedDirs'], `${where}.allowedDirs`),
    denied: strings(o['denied'], `${where}.denied`), deniedExisting: strings(o['deniedExisting'], `${where}.deniedExisting`),
  };
}

/**
 * The PreToolUse payload from stdin. Only the fields the guard reads are kept, and a field of the wrong type is dropped
 * rather than rejected: the guard must see "no path" and deny, not crash. A wrong-typed path field is kept as the empty path.
 */
export function parseHookInput(v: unknown): HookInput {
  // A path that is present but not text becomes the empty path, so the guard refuses the write. It must never fall through to the other path field.
  const pathField = (x: unknown): string | undefined => (typeof x === 'string' ? x : x === undefined || x === null ? undefined : '');
  const o = isObj(v) ? v : {};
  const text = (x: unknown): string | undefined => (typeof x === 'string' ? x : undefined);
  const input: HookInput = {};
  const cwd = text(o['cwd']); if (cwd !== undefined) input.cwd = cwd;
  const agent = text(o['agent_type']); if (agent !== undefined) input.agent_type = agent;
  const tool = text(o['tool_name']); if (tool !== undefined) input.tool_name = tool;
  if (isObj(o['tool_input'])) {
    input.tool_input = {};
    const file = pathField(o['tool_input']['file_path']); if (file !== undefined) input.tool_input.file_path = file;
    const nb = pathField(o['tool_input']['notebook_path']); if (nb !== undefined) input.tool_input.notebook_path = nb;
  }
  return input;
}

/** `.stanch-fix/baseline.json`, in the current layout or the older bare list. */
export function parseBaseline(v: unknown, where = 'baseline.json'): BaseEntry[] | BaselineFile {
  const entry = (x: unknown, at: string): BaseEntry => { const o = obj(x, at); return { key: str(o['key'], `${at}.key`), check: str(o['check'], `${at}.check`), severity: str(o['severity'], `${at}.severity`) }; };
  if (Array.isArray(v)) return list(v, where, entry);
  const o = obj(v, where);
  const file: BaselineFile = {};
  const status = opt(o, 'status', where, str); if (status !== undefined) file.status = status;
  const checked = opt(o, 'checked', where, strings); if (checked !== undefined) file.checked = checked;
  const notRun = opt(o, 'notRun', where, strings); if (notRun !== undefined) file.notRun = notRun;
  const findings = opt(o, 'findings', where, (x, at) => list(x, at, entry)); if (findings !== undefined) file.findings = findings;
  return file;
}

/** The verify envelope, or null when the file is not an object. Each field is read on its own, so one wrong-typed field cannot hide the rest. */
export function parseVerifyEnvelope(v: unknown): VerifyEnvelope | null {
  if (!isObj(v)) return null;
  const text = (key: string): string => (typeof v[key] === 'string' ? v[key] : '');
  return { run: text('run'), stanch: text('stanch'), kind: text('kind'), id: text('id'), commit: text('commit'), check: text('check'), result: text('result'), evidence: text('evidence') };
}

/** `.stanch-fix/result.json`. */
export function parseFixResult(v: unknown, where = 'result.json'): FixResult {
  const o = obj(v, where);
  const req = obj(o['requiredCheck'], `${where}.requiredCheck`);
  const cov = obj(o['coverage'], `${where}.coverage`);
  return {
    id: str(o['id'], `${where}.id`), commit: str(o['commit'], `${where}.commit`), base: str(o['base'], `${where}.base`),
    requiredCheck: { check: str(req['check'], `${where}.requiredCheck.check`), resource: str(req['resource'], `${where}.requiredCheck.resource`), file: str(req['file'], `${where}.requiredCheck.file`) },
    awaiting: bool(o['awaiting'], `${where}.awaiting`), checkComplete: bool(o['checkComplete'], `${where}.checkComplete`), aiOnly: bool(o['aiOnly'], `${where}.aiOnly`),
    coverage: {
      baselineComplete: bool(cov['baselineComplete'], `${where}.coverage.baselineComplete`), postFixComplete: bool(cov['postFixComplete'], `${where}.coverage.postFixComplete`),
      postFixStatus: str(cov['postFixStatus'], `${where}.coverage.postFixStatus`), postFixNotRun: strings(cov['postFixNotRun'], `${where}.coverage.postFixNotRun`),
    },
    checkStillPresent: bool(o['checkStillPresent'], `${where}.checkStillPresent`), newHigh: strings(o['newHigh'], `${where}.newHigh`),
  };
}
