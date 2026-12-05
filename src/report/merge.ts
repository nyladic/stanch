import { isAiFinding } from './plain.js';
import { collapse } from '../text.js';
import { normalizePath } from '../paths.js';
import { isTableName } from './rank.js';
import type { Finding, Verdict } from '../types.js';
import { NEAR_LINE_GAP, NEARBY_LINE_GAP, SAME_PROBLEM_LINE_GAP, CROSS_CLASS_LINE_GAP, SHARED_WORDS_SAME_CLASS, SHARED_WORDS_CROSS_CLASS, STEM_LENGTH, MIN_SIGNIFICANT_WORD_LENGTH, MAX_EVIDENCE_LENGTH, MAX_EVIDENCES, CONFIDENCE_RANK as CONF, REPORT_SEVERITY_RANK as SEV } from '../config.js';
import { maskThenCut } from '../secret.js';

const IDENTIFIER = /^[a-z_][a-z0-9_]{2,}$/;

const QUALIFIED_NAME = /^[\w$"]+\.[\w$"]+$/;

const FAMILY_OF_CHECK = /^(?:ai\.[a-z-]+\.)?(secrets|db|auth)(?:[._]|$)/;

// Extra rule beside R3, for AI findings only: same class and file, lines within 5 of
// each other, and a shared key noun in resource or title. Two different tables never merge.
const NOUNS: ReadonlySet<string> = new Set(['card', 'webhook', 'delete', 'bucket', 'policy', 'rls', 'storage', 'payment', 'refund', 'session', 'cookie', 'token', 'signup', 'login', 'password', 'upload', 'invoice', 'subscription', 'checkout', 'admin', 'redirect', 'cors']);

const STEMS: ReadonlyMap<string, string> = new Map(Object.entries({ deletion: 'delete', deleted: 'delete', deletes: 'delete', deleting: 'delete', policies: 'policy', cards: 'card', webhooks: 'webhook', buckets: 'bucket', payments: 'payment', refunds: 'refund', tokens: 'token' }));

// Rule 3 (one problem, phrased several ways): findings from the AI passes that sit in one file within 3 lines
// and share at least 2 significant words across check, resource and title are one problem seen by
// several passes (any class). Different tables never merge. Words are cut to 5 letters so
// "subscription(s)", "cancel(led)" and "submit(s)" compare equal. This is a heuristic and says so here.
const STOP_WORDS: ReadonlySet<string> = new Set('a an the of is are was be to and or in on at with without not no never but for any all it its as by from that this so when even only can does do doesn did has have had will would should into than then there their they them you your user users page route function endpoint table row rows field fields value values data after before while still just also more most once same other new own get set via per each both either'.split(' '));

/** A finding being merged: it remembers the copies folded into it until the merge is done. */
type Kept = Finding & { evidences: string[]; merged?: Finding[] };

// Spec R3. Two findings are one when check and resource are the same, or when
// one names the other's id in same_as. Line distance never merges anything.
// A same_as binds only when both findings sit in one file: an id from another file is never honoured (spec section 10, D1).
const sameFile = (a: Finding, b: Finding): boolean => normalizePath(a.file) === normalizePath(b.file);
const same = (a: Finding, b: Finding): boolean =>
  (a.check === b.check && a.resource === b.resource) ||
  (!!b.same_as && b.same_as === a.id && sameFile(a, b)) ||
  (!!a.same_as && a.same_as === b.id && sameFile(a, b));
const words = (text: string): string[] => text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean).map((word) => STEMS.get(word) ?? word);
const nounsOf = (g: Finding): Set<string> => new Set(words(`${g.resource} ${g.title}`).filter((word) => NOUNS.has(word)));
const isQualified = (resource: string): boolean => QUALIFIED_NAME.test(resource);
const tableOf = (resource: string): string => resource.toLowerCase().split('.').at(-1) ?? '';
const lineGap = (a: Finding, b: Finding): number => Math.max(a.line, b.line) - Math.min(a.end_line ?? a.line, b.end_line ?? b.line);

// A shared place is not a shared cause. Two findings about one table, one file or a few lines apart are one problem only
// when they also share a significant word besides the resource itself (an unrelated constraint and a missing RLS rule on
// one table share nothing, so both stay). Same check and resource, and an explicit same_as, never need this.
const resourceWords = (g: Finding): Set<string> => new Set(words(g.resource).map(stem));
function sharesCause(a: Finding, b: Finding): boolean {
  const resourceOf = new Set([...resourceWords(a), ...resourceWords(b)]);
  const shared = [...significantWords(a)].filter((word) => significantWords(b).has(word) && !resourceOf.has(word));
  return shared.length > 0;
}

function near(a: Finding, b: Finding): boolean {
  if (!isAiFinding(a) || !isAiFinding(b) || a.class !== b.class || a.file !== b.file) return false;
  if (lineGap(a, b) > NEAR_LINE_GAP) return false;
  if (isQualified(a.resource) && isQualified(b.resource) && tableOf(a.resource) !== tableOf(b.resource)) return false;
  const nounsOfB = nounsOf(b);
  return [...nounsOf(a)].some((word) => nounsOfB.has(word)) || (tableOf(a.resource) === tableOf(b.resource) && IDENTIFIER.test(tableOf(a.resource)) && sharesCause(a, b));
}

// Rule 2 (same family in one place): findings in one file whose line ranges overlap and whose checks
// are in the same family (secrets.*, db.*, auth.*) are one problem seen twice. A scan and an AI
// finding in the same class and file within 3 lines are the same even when same_as is missing.
// Neither rule merges findings that are about two different tables.
const familyOf = (g: Finding): string | null => FAMILY_OF_CHECK.exec(g.check)?.[1] ?? null;
const differentTables = (a: Finding, b: Finding): boolean => isTableName(a.resource) && isTableName(b.resource) && tableOf(a.resource) !== tableOf(b.resource);
const isScan = (g: Finding): boolean => g.sources.some((source) => source.startsWith('scan:'));
const isAiOnly = (g: Finding): boolean => g.sources.length > 0 && g.sources.every((source) => source.startsWith('ai:'));

function nearby(a: Finding, b: Finding): boolean {
  if (a.file !== b.file || differentTables(a, b)) return false;
  const gap = lineGap(a, b);
  if (a.class === b.class && ((isScan(a) && isAiOnly(b)) || (isScan(b) && isAiOnly(a))) && gap <= NEARBY_LINE_GAP && sharesCause(a, b)) return true;
  const family = familyOf(a);
  return !!family && family === familyOf(b) && a.check !== b.check && gap <= 0;
}
const stem = (word: string): string => word.slice(0, STEM_LENGTH);
const significantWords = (g: Finding): Set<string> => {
  const checkName = g.check.split('.').at(-1) ?? '';
  const text = `${g.resource} ${checkName.replace(/[-_]/g, ' ')} ${g.title}`;
  return new Set(words(text).filter((word) => word.length > MIN_SIGNIFICANT_WORD_LENGTH && !STOP_WORDS.has(word) && !/^\d+$/.test(word)).map(stem));
};
const causeWords = (g: Finding): Set<string> => {
  const checkName = g.check.split('.').at(-1) ?? '';
  return new Set(words(`${checkName.replace(/[-_]/g, ' ')} ${g.title}`).filter((word) => word.length > MIN_SIGNIFICANT_WORD_LENGTH && !STOP_WORDS.has(word) && !/^\d+$/.test(word)).map(stem));
};
const sharedCount = (a: ReadonlySet<string>, b: ReadonlySet<string>): number => [...a].filter((word) => b.has(word)).length;

function sameProblem(a: Finding, b: Finding): boolean {
  if (!isAiFinding(a) && !isAiFinding(b)) return false;
  if (a.file !== b.file || differentTables(a, b) || lineGap(a, b) > SAME_PROBLEM_LINE_GAP) return false;
  if (a.claim_id && b.claim_id && a.claim_id !== b.claim_id) return false; // two different promises are two problems
  // A scan finding keeps its class; the AI passes file one problem under different classes, so between AI
  // copies a class change needs 3 shared words and a gap of at most 1 line.
  const isCrossClass = a.class !== b.class;
  if (isCrossClass && (isScan(a) || isScan(b) || lineGap(a, b) > CROSS_CLASS_LINE_GAP)) return false;
  // Across classes the words must be shared by the titles and check names themselves: a route both findings sit on is a place, not a cause
  // (an injectable sort parameter and a missing page size on one list endpoint are two problems).
  if (isCrossClass) return sharedCount(causeWords(a), causeWords(b)) >= SHARED_WORDS_CROSS_CLASS;
  return sharedCount(significantWords(a), significantWords(b)) >= SHARED_WORDS_SAME_CLASS;
}

const trimEvidence = (evidence: string): string => collapse(maskThenCut(collapse(evidence), MAX_EVIDENCE_LENGTH)); // cut, then collapse again so trimming twice changes nothing

/** Fold a duplicate into the finding that already stands for it: the higher rating wins, empty fields are filled. */
function absorb(into: Kept, duplicate: Finding): void {
  (into.merged ??= []).push(duplicate);
  for (const source of duplicate.sources) if (!into.sources.includes(source)) into.sources.push(source);
  for (const line of evidencesOf(duplicate)) if (!into.evidences.includes(line)) into.evidences.push(line);
  if (SEV[duplicate.severity] > SEV[into.severity]) into.severity = duplicate.severity;
  if (CONF[duplicate.confidence] > CONF[into.confidence]) into.confidence = duplicate.confidence;
  if (!into.fix && duplicate.fix) into.fix = duplicate.fix;
  if (!into.claim_id && duplicate.claim_id) into.claim_id = duplicate.claim_id;
  if (!into.why && duplicate.why) into.why = duplicate.why;
  if (!into.first_action && duplicate.first_action) into.first_action = duplicate.first_action;
  if (!into.who_acts && duplicate.who_acts) into.who_acts = duplicate.who_acts;
}

/** A total order on copies that never looks at the order they arrived in: evidence, file, line, id, then every identity field. */
/** Plain code-unit order: total over exact strings, 0 only for equal ones. Identity never uses locale collation, which ties strings that differ in bytes. */
export const compareExact = (x: string, y: string): number => (x < y ? -1 : x > y ? 1 : 0);
/** The canonical total order (spec section 11): class, check, resource, file, line, check version, anchor, evidence, id, then the rest. Absent and empty fields are one value. */
/** JSON with keys sorted at every level: the same text for equal findings whatever order their keys were written in. */
function exactJson(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) => (v && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([k1], [k2]) => compareExact(k1, k2))) : v));
}
const canonicalOrder = (x: Finding, y: Finding): number =>
  compareExact(x.class, y.class) || compareExact(x.check, y.check) || compareExact(x.resource, y.resource) || compareExact(x.file, y.file) || x.line - y.line ||
  compareExact(x.check_version ?? '', y.check_version ?? '') || compareExact(x.anchor ?? '', y.anchor ?? '') || compareExact(trimEvidence(x.evidence), trimEvidence(y.evidence)) ||
  compareExact(x.id, y.id) || compareExact(x.title, y.title) || compareExact(x.sources.join('\u0000'), y.sources.join('\u0000')) || compareExact(x.severity, y.severity) ||
  compareExact(exactJson(x), exactJson(y)); // last: every other field, so no two different findings tie
const stableOrder = canonicalOrder;

/** Evidence without lines that another line already contains, at most three, in sorted order. */
function distinctEvidence(evidences: string[]): string[] {
  const kept: string[] = [];
  for (const evidence of evidences.map(trimEvidence).sort()) {
    if (evidence && !kept.some((other) => other === evidence || other.includes(evidence) || evidence.includes(other))) kept.push(evidence);
  }
  return kept.slice(0, MAX_EVIDENCES);
}

function settle(merged: Kept): void {
  const copies = merged.merged ?? [];
  // The entry's title, why, fix and first action all come from one member: the lead: a scan finding if there is one, else the highest
  // severity one, ties broken by the canonical order. A field that member leaves empty stays empty: text from another member would describe another problem.
  // Whose identity the entry has, wholly one member (fields are never mixed): (a) the earliest stored copy, the lowest numeric sid (S-999 before S-1000)
  // among the copies that have a sid; (b) else the claims copy with the lowest claim_id, which lends identity even without an anchor (an absent anchor falls back to its own evidence, and
  // a promise finding has no other stable key before it is stored); (c) else the lead.
  const sidNumber = (copy: Finding): number => Number(/\d+/.exec(copy.sid ?? '')?.[0] ?? Infinity);
  const stored = copies.filter((copy) => copy.sid !== undefined).sort((x, y) => sidNumber(x) - sidNumber(y) || compareExact(x.sid ?? '', y.sid ?? '') || stableOrder(x, y)).at(0);
  const claimCopy = copies.filter((copy) => copy.class === 'claims' && !!copy.claim_id).sort((x, y) => compareExact(x.claim_id ?? '', y.claim_id ?? '') || stableOrder(x, y)).at(0);
  const earlier = stored ?? claimCopy;
  let lead: Finding | undefined;
  if (copies.length > 1) {
    const top = Math.max(...copies.map((copy) => SEV[copy.severity]));
    const leaders = copies.filter((copy) => SEV[copy.severity] === top);
    lead = copies.filter(isScan).sort(stableOrder).at(0) ?? [...leaders].sort(stableOrder).at(0); // a scan finding's own text stays (existing rule), whatever its severity
    if (lead) {
      merged.title = lead.title;
      merged.evidence = lead.evidence;
      if (lead.why) merged.why = lead.why; else delete merged.why;
      merged.fix = lead.fix;
      if (lead.first_action) merged.first_action = lead.first_action; else delete merged.first_action;
      if (lead.who_acts) merged.who_acts = lead.who_acts; else delete merged.who_acts;
      // Two kinds of field. Presentation (title, why, fix, first action, who acts) is the lead's. Identity is everything the store
      // keys or matches on (id, check, resource, class, check version, file, place, sid): the earliest stored copy's when one exists, else the lead's,
      // so merging in another order or with a stronger copy in another file never gives a carried finding a new id.
      const identity = earlier ?? lead;
      merged.id = identity.id;
      merged.class = identity.class;
      merged.check = identity.check;
      merged.resource = identity.resource;
      merged.file = identity.file;
      merged.line = identity.line;
      if (identity.end_line === undefined) delete merged.end_line; else merged.end_line = identity.end_line;
      if (identity.check_version) merged.check_version = identity.check_version; else delete merged.check_version; // absent and empty are one value
      if (identity.sid === undefined) delete merged.sid; else merged.sid = identity.sid;
    }
  }
  const stands = lead ? (earlier ?? lead) : copies[0]; // the copy the entry's identity is, listed apart from the others
  const folded = copies.filter((copy) => copy !== stands);
  if (stands && folded.length > 0) {
    const seen = new Set<string>();
    const place = (g: Finding): string => exactJson(g); // the whole finding, so two different members are never taken for one
    seen.add(place(stands));
    merged.merged_from = [...folded.flatMap((copy) => [copy, ...(copy.merged_from ?? [])]), ...(stands.merged_from ?? [])].filter((g) => !seen.has(place(g)) && !!seen.add(place(g)));
    merged.stood_as = stands;
  }
  merged.evidences = distinctEvidence(merged.evidences);
  // Identity anchor (spec 0.2 R1.3, revised): a fallback for a lone copy, the scan finding's own matched text, else the smallest
  // evidence line in sorted order. With a lead the anchor is the lead's own (set below), so identity never mixes members.
  const scanEvidence = copies.filter(isScan).map((copy) => copy.evidence).filter(Boolean).map(trimEvidence).sort();
  merged.evidences = [...merged.evidences].sort();
  merged.anchor = scanEvidence[0] ?? merged.evidences[0] ?? '';
  // An identity an earlier run already gave (a finding carried from it, which has an id) is kept, so merging again never moves it.
  // The anchor is the identity member's own: the earlier stored or claim copy's, else the lead's own anchor or its own evidence
  // (a scan lead's matched text). A lower finding's evidence never sets it. With no lead (one copy) the rule above stands.
  // An empty own anchor stays empty: a lower finding's quote must never become the lead's key (the store tells empty anchors apart by occurrence).
  if (earlier) merged.anchor = ownAnchor(earlier);
  else if (lead) merged.anchor = ownAnchor(lead);
  else if (copies[0]) merged.anchor = ownAnchor(copies[0]); // one copy that already carries an anchor keeps it, as when a duplicate is merged in
  delete merged.merged;
}

/** The evidence a finding carries: the lines an earlier merge collected, else its own. */
const evidencesOf = (g: Finding): string[] => (g.evidences?.length ? [...g.evidences] : g.evidence ? [g.evidence] : []);

const withoutAnchor = (g: Finding): Finding => { const copy = { ...g }; delete copy.anchor; return copy; };
/** A member's own anchor: the one it carries, else its own evidence. */
const ownAnchor = (g: Finding): string => g.anchor ?? trimEvidence(g.evidence);

/** Any link between two findings, in either direction: the same problem by the existing rules. */
const linkedPair = (a: Finding, b: Finding): boolean =>
  same(a, b) || near(a, b) || near(b, a) || nearby(a, b) || nearby(b, a) || sameProblem(a, b) || sameProblem(b, a);

/** Connected components over every link kind (union-find), so group membership never depends on which finding came first. */
function components(sorted: Finding[]): Finding[][] {
  const parent = sorted.map((_, i) => i);
  const root = (i: number): number => {
    let r = i;
    for (let next = parent[r] ?? r; next !== r; next = parent[r] ?? r) r = next;
    for (let c = i; c !== r;) { const next = parent[c] ?? r; parent[c] = r; c = next; }
    return r;
  };
  for (let i = 0; i < sorted.length; i++) {
    const a = sorted[i];
    for (let j = i + 1; j < sorted.length; j++) {
      const b = sorted[j];
      if (a && b && root(i) !== root(j) && linkedPair(a, b)) parent[root(j)] = root(i);
    }
  }
  const groups = new Map<number, Finding[]>();
  sorted.forEach((finding, i) => { const r = root(i); const g = groups.get(r); if (g) g.push(finding); else groups.set(r, [finding]); });
  return [...groups.values()];
}

export function mergeFindings(findings: Finding[]): Finding[] {
  const scanFirst = (g: Finding): number => (isScan(g) ? 0 : 1);
  // Spec section 11: a canonical input order first, so nothing after this step can depend on the order the passes were read.
  // An empty anchor is an absent anchor (rule 3, shared with the store): both fall back to the member's own evidence. A merged entry (it carries evidences) keeps its explicit anchor, empty or not, so merging it again changes nothing.
  // Idempotence by construction: an entry that carries merged_from is expanded back into its original members (its identity member as it was, then every folded one),
  // and only then are links computed, so a link never comes from the sources or title another member added to the entry.
  const originals = findings.flatMap((g): Finding[] => {
    if (!g.merged_from?.length) return [g];
    const { merged_from: folded, stood_as: stood, ...entry } = g;
    return [stood ?? entry, ...folded];
  });
  const sorted = originals.map((g) => (g.anchor === '' && g.evidences === undefined ? withoutAnchor(g) : g)).sort(canonicalOrder);
  const joined: Kept[] = [];
  for (const group of components(sorted)) {
    const [first, ...rest] = [...group].sort((a, b) => scanFirst(a) - scanFirst(b));
    if (!first) continue;
    const entry: Kept = { ...first, sources: [...first.sources], evidences: evidencesOf(first), merged: [first] };
    for (const member of rest) absorb(entry, member);
    joined.push(entry);
  }
  // Settle every group first, then give generated suffixes against the settled ids, in canonical group order, so ids are unique.
  for (const merged of joined) settle(merged);
  const used = new Set(joined.map((merged) => merged.id));
  const seen = new Set<string>();
  for (const merged of joined) {
    if (seen.has(merged.id)) {
      let n = 2;
      while (used.has(`${merged.id}-${n}`)) n++;
      merged.id = `${merged.id}-${n}`;
      used.add(merged.id);
    }
    seen.add(merged.id);
  }
  return joined.sort((a, b) => SEV[b.severity] - SEV[a.severity] || a.file.localeCompare(b.file) || a.line - b.line);
}

const isCriticalDoubt = (g: Finding, cannotTell: ReadonlySet<string>): boolean =>
  g.severity === 'critical' && g.confidence === 'likely' && !!g.claim_id && cannotTell.has(g.claim_id);

interface VerdictInput { unfinished?: string[]; cannotTell?: Set<string>; light?: boolean }

// Spec R1. Any critical or high blocks, certain or likely. A likely critical
// whose claim came back cannot_tell is not counted as a blocker; it makes the
// verdict inconclusive instead. A real blocker beats inconclusive.
export function verdictFor(findings: Finding[], { unfinished = [], cannotTell = new Set<string>(), light = false }: VerdictInput = {}): Verdict {
  const doubtful = findings.filter((g) => isCriticalDoubt(g, cannotTell));
  const blockers = findings.filter((g) => (g.severity === 'critical' || g.severity === 'high') && !doubtful.includes(g));
  // A light check has partial coverage, so it can never be a go.
  const isIncomplete = unfinished.length > 0 || doubtful.length > 0 || light;
  const verdict = blockers.length > 0 ? 'not yet' : isIncomplete ? 'inconclusive' : 'go';
  return { verdict, blockers, doubtful, unfinished };
}
