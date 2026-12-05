// Spec R2: validate an envelope before anything is merged from it.
import { CLASS_VALUES, CONFIDENCE_VALUES, ENVELOPE_STATUS_VALUES, OUTCOME_VALUES, SEVERITY_VALUES } from '../types.js';
import type { ClaimAnswer, EnvelopeSpec, EnvelopeStatus, Finding } from '../types.js';
import { MAX_PROBLEMS_PER_DROP, MAX_SHOWN_OUTCOME_LENGTH } from '../config.js';
import { isRecord } from '../parse.js';
import { maskThenCut } from '../secret.js';
import { ownGet } from '../text.js';

// Phase 3 moves these into config.ts.
const ENVELOPE_VERSION = '0.1';

const REQUIRED_TEXT_FIELDS = ['id', 'check', 'resource', 'title', 'file'] as const;

const LIST_FIELDS = ['scope', 'excluded', 'errors', 'claims', 'findings'] as const;

type Fields = Record<string, unknown>;

const isNonEmptyText = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const isOneOf = <T extends string>(values: readonly T[], value: unknown): value is T => values.some((candidate) => candidate === value);

const NO_FIELDS: Fields = {};

/** What is wrong with one finding in an envelope. Empty when the finding is usable. */
export function validateFinding(candidate: unknown, index: number): string[] {
  const at = `findings[${index}]`;
  const fields = isRecord(candidate) ? candidate : NO_FIELDS;
  const problems: string[] = [];
  for (const key of REQUIRED_TEXT_FIELDS) if (!isNonEmptyText(fields[key])) problems.push(`${at}.${key} missing`);
  if (!isOneOf(CLASS_VALUES, fields['class'])) problems.push(`${at}.class invalid`);
  if (!isOneOf(SEVERITY_VALUES, fields['severity'])) problems.push(`${at}.severity invalid`);
  if (!isOneOf(CONFIDENCE_VALUES, fields['confidence'])) problems.push(`${at}.confidence invalid`);
  if (typeof fields['line'] !== 'number' || !Number.isInteger(fields['line']) || fields['line'] < 1) problems.push(`${at}.line must be a positive integer`);
  if (typeof fields['evidence'] !== 'string') problems.push(`${at}.evidence missing`);
  if (typeof fields['fix'] !== 'string') problems.push(`${at}.fix missing`);
  const { sources } = fields;
  if (!Array.isArray(sources) || sources.length === 0 || !sources.every(isNonEmptyText)) problems.push(`${at}.sources must be a non-empty list`);
  if (fields['same_as'] !== undefined && !isNonEmptyText(fields['same_as'])) problems.push(`${at}.same_as must be a finding id`);
  return problems;
}

/** True when validateFinding finds nothing wrong. Optional fields it does not check are passed through as they came. */
export const isFinding = (candidate: unknown): candidate is Finding => validateFinding(candidate, 0).length === 0;

// Only obvious case and whitespace slips: "Kept " -> kept, "Cannot tell" -> cannot_tell.
// Anything else ("kept (safe)", "false") is returned unchanged and fails validation.
export function normalizeOutcome(value: unknown): unknown {
  if (typeof value !== 'string') return value;
  const normalized = value.trim().toLowerCase().replace(/\s+/g, '_');
  return isOneOf(OUTCOME_VALUES, normalized) ? normalized : value;
}

const shownOutcome = (outcome: unknown): string => (outcome === undefined ? 'undefined' : maskThenCut(JSON.stringify(outcome), MAX_SHOWN_OUTCOME_LENGTH));

/** What is wrong with one claim answer in an envelope. Empty when the answer is usable. */
export function validateClaim(candidate: unknown, index: number): string[] {
  if (!isRecord(candidate)) return [`claims[${index}] is not an object`];
  const at = `claims[${index}]`;
  const problems: string[] = [];
  if (!isNonEmptyText(candidate['claim_id'])) problems.push(`${at}.claim_id missing`);
  if (!isOneOf(OUTCOME_VALUES, candidate['outcome'])) problems.push(`${at}.outcome invalid (${shownOutcome(candidate['outcome'])})`);
  if (candidate['evidence'] !== undefined && !Array.isArray(candidate['evidence'])) problems.push(`${at}.evidence must be a list`);
  return problems;
}

const isClaimAnswer = (candidate: unknown): candidate is ClaimAnswer => validateClaim(candidate, 0).length === 0;

/** The top-level fields of an envelope that has the right shape. Items in the lists are not checked yet. */
export interface EnvelopeShape {
  status: EnvelopeStatus;
  fingerprint: string;
  scope: unknown[];
  excluded: unknown[];
  errors: unknown[];
  claims: unknown[];
  findings: unknown[];
  /** Every field as it came, for the fields that only some kinds of envelope carry. */
  fields: Fields;
}

export type EnvelopeRead = { ok: true; shape: EnvelopeShape } | { ok: false; problems: string[] };

function shapeProblems(env: Fields, { kind, pass, shard, shardRequired = false }: EnvelopeSpec): string[] {
  const problems: string[] = [];
  if (env['stanch'] !== ENVELOPE_VERSION) problems.push(`stanch must be "${ENVELOPE_VERSION}"`);
  if (env['kind'] !== kind) problems.push(`kind must be ${kind}`);
  if (env['pass'] !== pass) problems.push(`pass must be ${pass}`);
  if (shard !== undefined && (env['shard'] !== undefined || shardRequired) && env['shard'] !== shard) problems.push(`shard must be ${shard}`);
  if (!isOneOf(ENVELOPE_STATUS_VALUES, env['status'])) problems.push('status invalid');
  if (!isNonEmptyText(env['fingerprint'])) problems.push('fingerprint missing');
  for (const key of LIST_FIELDS) if (!Array.isArray(env[key])) problems.push(`${key} must be a list`);
  return problems;
}

function readShape(env: Fields): EnvelopeShape | undefined {
  const { status, fingerprint, scope, excluded, errors, claims, findings } = env;
  if (!isOneOf(ENVELOPE_STATUS_VALUES, status) || !isNonEmptyText(fingerprint)) return undefined;
  if (!Array.isArray(scope) || !Array.isArray(excluded) || !Array.isArray(errors) || !Array.isArray(claims) || !Array.isArray(findings)) return undefined;
  return { status, fingerprint, scope, excluded, errors, claims, findings, fields: env };
}

/**
 * Check an envelope against what the reader expects. `shape` stops after the top-level fields, so one bad finding
 * does not reject an agent's whole envelope. `full` also checks every finding and claim.
 */
export function readEnvelope(env: unknown, spec: EnvelopeSpec, depth: 'shape' | 'full' = 'full'): EnvelopeRead {
  if (!isRecord(env)) return { ok: false, problems: ['not an envelope object'] };
  const problems = shapeProblems(env, spec);
  const shape = readShape(env);
  if (problems.length > 0 || shape === undefined) return { ok: false, problems };
  if (depth === 'full') {
    shape.findings.forEach((finding, index) => { problems.push(...validateFinding(finding, index)); });
    shape.claims.forEach((claim, index) => { problems.push(...validateClaim(claim, index)); });
    if (problems.length > 0) return { ok: false, problems };
  }
  return { ok: true, shape };
}

export function validateEnvelope(env: unknown, spec: EnvelopeSpec, { shapeOnly = false }: { shapeOnly?: boolean } = {}): string[] {
  const read = readEnvelope(env, spec, shapeOnly ? 'shape' : 'full');
  return read.ok ? [] : read.problems;
}

const droppedNote = (problems: string[]): string => `dropped ${problems.slice(0, MAX_PROBLEMS_PER_DROP).join('; ')}`;

/** A pass that left out `sources` still reported the finding itself, so name the pass. */
function withSource(pass: string, finding: unknown): unknown {
  if (!isRecord(finding)) return finding;
  const { sources } = finding;
  const hasNoSources = sources === undefined || (Array.isArray(sources) && sources.length === 0);
  return hasNoSources ? { ...finding, sources: [`ai:${pass}`] } : finding;
}

export interface Salvaged { findings: Finding[]; claims: ClaimAnswer[]; dropped: string[]; notes: string[] }

// A pass name used as a class. The model sometimes writes the name of the access pass where the class auth belongs.
// It is the one name that can only mean one class, so it is read as that class and the report says so.
const CLASS_FROM_PASS_NAME: Record<string, string> = { access: 'auth' };

function withClassName(candidate: unknown, index: number, notes: string[]): unknown {
  if (!isRecord(candidate)) return candidate;
  const named = typeof candidate['class'] === 'string' ? ownGet(CLASS_FROM_PASS_NAME, candidate['class']) : undefined;
  if (!named) return candidate;
  notes.push(`findings[${index}].class ${String(candidate['class'])} read as ${named}`);
  return { ...candidate, class: named };
}

// For an AI envelope: structural problems make the whole envelope unfinished, but
// a bad single finding or claim is dropped on its own and reported in `dropped`.
export function salvageShape(shape: EnvelopeShape, pass: string): Salvaged {
  const findings: Finding[] = [];
  const claims: ClaimAnswer[] = [];
  const dropped: string[] = [];
  const notes: string[] = [];
  shape.findings.forEach((raw, index) => {
    const candidate = withClassName(withSource(pass, raw), index, notes);
    if (isFinding(candidate)) findings.push(candidate);
    else dropped.push(droppedNote(validateFinding(candidate, index)));
  });
  shape.claims.forEach((raw, index) => {
    const candidate = isRecord(raw) ? { ...raw, outcome: normalizeOutcome(raw['outcome']) } : raw;
    if (isClaimAnswer(candidate)) claims.push(candidate);
    else dropped.push(droppedNote(validateClaim(candidate, index)));
  });
  return { findings, claims, dropped, notes };
}

export function salvageEnvelope(env: unknown, spec: EnvelopeSpec): Salvaged & { errors: string[] } {
  const read = readEnvelope(env, spec, 'shape');
  if (!read.ok) return { errors: read.problems, findings: [], claims: [], dropped: [], notes: [] };
  return { errors: [], ...salvageShape(read.shape, spec.pass) };
}
