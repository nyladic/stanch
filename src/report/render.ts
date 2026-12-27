import { maskSecrets } from '../secret.js';
import { verdictFor } from './merge.js';
import { asText, codeRef } from '../text.js';
import { buildProblems } from './problems.js';
import { PASS_VALUES } from '../types.js';
import type { CoverageRow, PassName, Finding, JudgedClaim, ReportInput, Verdict, VerdictName, FindingClass, ClaimOutcome } from '../types.js';
import { isAiFinding, labelFor } from './plain.js';
import { HELP, WHO } from '../config.js';

const FIX_FIRST_MAX = 5;
const STACK_CHECK = 'stack';
import { classOf } from '../finding.js';
import { checkState, labelState, type Truth } from './coverage-truth.js';
import { estimateSummary } from '../estimate.js';
import { stanchVersion } from '../version.js';

export const AI_AREA: Record<PassName, string> = { access: 'who can get in', 'money-data': 'payments and customer data', flows: 'customer journeys', claims: 'promises on your site', logic: 'business logic and data rules', general: 'everything else' };

// The nine questions the money-data pass answers.
const QUESTIONS: Record<`Q${1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9}`, string> = {
  Q1: 'Is the amount or price set server-side?', Q2: 'Is a payment marked paid only after a confirmed charge or a verified webhook?',
  Q3: 'Is the webhook verified with an HMAC over the raw body and protected against replay?', Q4: 'Is card data ever sent to or stored by the app?',
  Q5: 'Are cookie-authenticated writes protected against cross-site requests?', Q6: 'Are auth cookies HttpOnly, Secure and SameSite?',
  Q7: 'Can a cached response be served to another user?', Q8: 'Are there open redirects?', Q9: 'Is account deletion complete?',
};

// Plain glossary. An entry is shown on page one only when its word is used there.
const GLOSSARY: [RegExp, string, string][] = [
  [/service[- ]role/i, 'Service-role key', 'a master key for your database that skips every access rule, so it must never reach a browser'],
  [/\bRLS\b|row level security/i, 'RLS (row level security)', 'the lock on a database table that decides which rows each user may see'],
  [/webhook/i, 'Webhook', 'a message another service, such as your payment provider, sends to your app when something happens'],
  [/migration/i, 'Migration', 'a file that changes the structure of your database'],
  [/\bCORS\b/i, 'CORS', 'the rule for which other websites may call your app from a browser'],
  [/\brotate\b|rotation/i, 'Rotate a key', 'create a new key at the provider and switch the old one off'],
  [/\bbucket\b/i, 'Bucket', 'a folder in your file storage'],
  [/\bHMAC\b/i, 'HMAC', 'a signature that proves a message really came from the sender'],
];

const CLASS_NAMES: Record<FindingClass, string> = {
  secrets: 'Leaked keys and passwords', database: 'Your database', auth: 'Who can get in',
  flows: 'Customer journeys', claims: 'Promises your site makes', logic: 'Business logic and data rules', config: 'Settings and dependencies',
};

const VERDICT: Record<VerdictName, string> = {
  'not yet': 'Not ready to launch',
  inconclusive: 'Cannot say yet',
  go: 'Ready to launch',
};

const GEN_RE = /^Excluded (.+): generated or vendored/;

/**
 * The internal-notes line when no step failed to run. It never says everything ran when a pass was skipped on purpose, the check was a light one,
 * or items are left under "Check by hand".
 */
export function ALL_RAN({ byHand, skipped, light }: { byHand: boolean; skipped: readonly string[]; light: boolean }): string {
  const parts = [
    ...(skipped.length ? [`The AI review of ${skipped.map(aiAreaOf).join(', ')} was skipped by choice.`] : []),
    ...(light && !skipped.length ? ['This was a light check, so only the riskiest files were read.'] : []),
    ...(byHand ? ['The items under "Check by hand" were not checked.'] : []),
  ];
  return parts.length ? `Every check that could run did. ${parts.join(' ')}` : 'Everything ran.';
}

/** The "Not checked" line for a run where nothing else is listed: it cannot say nothing was skipped while items are left to do by hand. */
export const nothingSkipped = (hasByHand: boolean): string => (hasByHand ? 'Only the items listed under Check by hand below were not checked.' : 'Nothing was skipped.');

const LIGHT_BANNER = 'Light check. It looked at the riskiest files only. Run /stanch:check full for everything.';

// One line per claim or question, once, worst outcome first; kept ones are only counted.
const OUTCOME_RANK: Record<ClaimOutcome, number> = { broken: 0, cannot_tell: 1, kept: 2 };

const OUTCOME_WORD = { broken: 'broken', cannot_tell: 'cannot tell', kept: 'kept' } satisfies Record<ClaimOutcome, string>;

export const one = (s: unknown): string => maskSecrets(asText(s)).replace(/`/g, "'").replace(/\s+/g, ' ').trim().slice(0, 200);
export const sidOf = (g: Finding): string => g.sid ?? g.id;
const loc = (f: Finding) => `${f.file}:${f.line}`;
// Generated, vendored and build-output files are never checked; list them by name.
function genNote(notRun: string[]): string[] {
  const names = [...new Set(notRun.map((x) => GEN_RE.exec(x)?.[1]).filter((n): n is string => !!n))];
  if (!names.length) return [];
  return [`Generated or vendored files were not checked: ${names.slice(0, 12).join(', ')}${names.length > 12 ? ` and ${names.length - 12} more` : ''}.`];
}
// A development tool with a known update is a note, not a problem: it never reaches a deployed app.
const notedLine = (g: Finding): string => `\`${g.file}:${g.line}\` ${one(g.title)}. ${one(g.fix)}`;
const devLine = (g: Finding): string => `${g.resource}: ${one(g.title).replace(/ \((?:dev dependency|build-time only[^)]*)\)/, '')}. ${one(g.fix).replace(/[.\s]+$/, '')}.`;

interface WhyInput { light: boolean; headline: string; openNow: number; smaller: number; unfinished: string[]; doubtful: Finding[] }

function explainVerdict(verdict: VerdictName, { light, headline, openNow, smaller, unfinished, doubtful }: WhyInput): string {
  const more = smaller ? ` ${smaller} smaller item${smaller > 1 ? 's' : ''} to fix.` : '';
  switch (verdict) {
    case 'not yet':
      return `${headline} (${openNow} confirmed open right now). Any critical or high finding stops a launch.`;
    case 'inconclusive':
      if (light && !unfinished.length && !doubtful.length) return `The light check finished, but it covered only the riskiest files, so a go cannot be given.${more}`;
      if (unfinished.length) return `${unfinished.length} required step${unfinished.length > 1 ? 's' : ''} did not finish, so a go cannot be given.${more}`;
      return `${doubtful.length} likely critical finding${doubtful.length > 1 ? 's' : ''} could not be confirmed or cleared.${more}`;
    case 'go':
      return `Every step finished and nothing critical or high remains.${more}`;
    default:
      return verdict satisfies never;
  }
}

const isPassName = (name: string): name is PassName => PASS_VALUES.some((pass) => pass === name);
/** The plain name of an AI pass; a pass this version does not know is shown as written. */
export const aiAreaOf = (pass: string): string => (isPassName(pass) ? AI_AREA[pass] : pass);
const isQuestionId = (id: string): id is keyof typeof QUESTIONS => Object.hasOwn(QUESTIONS, id);
const questionFor = (id: string): string | undefined => (isQuestionId(id) ? QUESTIONS[id] : undefined);

function unfinishedLine(step: string): string {
  if (step === 'scan') return 'The automated code scan did not finish.';
  if (step === 'stack') return 'Your stack is only partly supported, so only general checks ran.';
  if (step.startsWith('AI pass ')) return `The AI review of ${aiAreaOf(step.slice(8))} did not finish.`;
  return `${step} did not finish.`;
}

interface NotCheckedInput { skipped: string[]; light: boolean; unfinished: string[]; notRun: string[]; unread: { files: string[] }[]; scanNotes: string[] }

const SCAN_NOTES_SHOWN = 12;

/** What the scan did not check, one line each. A scan that did not finish says what it could not do (a missing lockfile, a scanner that is not installed), not only that coverage is incomplete. */
function scanCoverageLines(scanNotes: string[]): string[] {
  if (!scanNotes.length) return ['The automated code scan did not finish all of its checks.'];
  return [...scanNotes.slice(0, SCAN_NOTES_SHOWN), ...(scanNotes.length > SCAN_NOTES_SHOWN ? [`and ${scanNotes.length - SCAN_NOTES_SHOWN} more scan checks did not run, listed under Technical details.`] : [])];
}

function listNotChecked({ skipped, light, unfinished, notRun, unread, scanNotes }: NotCheckedInput): string[] {
  const skippedOnPurpose = notRun.filter((x) => /^(AI pass .+ )?[Ee]xcluded /.test(x) && !GEN_RE.test(x)).length;
  return [
    ...skipped.map((p) => `The AI review of ${aiAreaOf(p)} was not run, by choice, in this light check.`),
    ...(light ? ['Files beyond the riskiest ones in each AI review were not read.'] : []),
    ...unfinished.flatMap((step) => (step === 'scan coverage' ? scanCoverageLines(scanNotes) : [unfinishedLine(step)])),
    ...genNote(notRun),
    ...(notRun.some((x) => x.startsWith('claims coverage not checked')) ? ['Promises on your site were not checked.'] : []),
    ...(skippedOnPurpose ? [`${skippedOnPurpose} files or folders were skipped on purpose.`] : []),
    ...(unread.length ? [`${unread.reduce((n, u) => n + u.files.length, 0)} planned files were not read.`] : []),
  ];
}

function judgeClaims(claims: JudgedClaim[], answers: JudgedClaim[]) {
  const byId = new Map<string, JudgedClaim>();
  for (const j of [...claims, ...answers]) {
    const cur = byId.get(j.claim_id);
    if (!cur || OUTCOME_RANK[j.outcome] < OUTCOME_RANK[cur.outcome]) byId.set(j.claim_id, j);
  }
  const all = [...byId.values()].map((j) => ({ ...j, text: questionFor(j.claim_id) ?? j.claim ?? null, isQuestion: questionFor(j.claim_id) !== undefined }));
  return { judged: all.filter((j) => j.outcome !== 'kept' && j.text), keptN: all.filter((j) => j.outcome === 'kept').length };
}

// Everything both renderers show, computed once. Pure data, no markup.
const longDate = (iso: string): string => new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });
const files = (n: number): string => `${n} file${n === 1 ? '' : 's'}`;

/** The re-check paragraph: what changed since the full check, what was reviewed again and what kept its review. */
function recheckLines(r: ReportInput['recheck']): string[] {
  if (!r) return [];
  const heuristic = r.reviewed.some((x) => x.why.startsWith('imports'));
  return [
    `Re-check. ${files(r.changedCount)} ${r.changedCount === 1 ? 'has' : 'have'} changed`.replace(/ (has|have) changed$/, ' changed') + ` since the full check on ${longDate(r.date)}, and ${r.changedCount === 1 ? 'this was' : 'these were'} reviewed again. ${r.unchangedCount} unchanged file${r.unchangedCount === 1 ? '' : 's'} kept that check's review.`,
    ...(r.deletedCount > 0 ? [`${files(r.deletedCount)} deleted since then, so nothing was reviewed there.`] : []),
    `Reviewed now: ${r.reviewed.map((x) => `${x.file} (${x.why})`).join('; ') || 'none'}.`,
    ...(heuristic ? ['Files that import a changed file are found by its name in import lines. That is a heuristic: it can miss an import written another way.'] : []),
    ...(r.carriedFindings > 0 ? [`${r.carriedFindings} earlier finding${r.carriedFindings === 1 ? '' : 's'} in unchanged files kept ${r.carriedFindings === 1 ? 'its' : 'their'} original id and ${r.carriedFindings === 1 ? 'is' : 'are'} marked as carried.`] : []),
    ...r.fixed.map((id) => `${id} was not found again in the files reviewed now, so it is marked gone (fixed).`),
  ];
}

/** The estimate made before the run next to what the run used. Stanch cannot see the cost it caused. */
function runLines(r: ReportInput['run']): string[] {
  if (!r) return [];
  const u = r.used;
  const c = r.checklist;
  return [
    ...(r.estimate && u ? [
      `Estimated before the run: ${estimateSummary(r.estimate)} at ${r.estimate.model} API list prices (${r.estimate.basis}).`,
      `Used: ${u.files} files, ${u.subagents} AI subagents, ${u.minutes} minutes since the scan. Stanch cannot see the cost; your Claude usage page shows it.`,
    ] : []),
    ...(r.repeats ? [`Repeats: ${r.repeats.withSameAs} raised with same_as, ${r.repeats.slipped} slipped through and ${r.repeats.slipped === 1 ? 'was' : 'were'} merged.`] : []),
    ...(c ? [`Checklist: ${c.items} earlier finding${c.items === 1 ? ' was' : 's were'} given to the passes, re-raised with same_as: ${c.withSameAs}, re-raised without same_as: ${c.withoutSameAs}.`] : []),
  ];
}

export function buildView({ light = false, skipped = [], stuck = [], devTools = [], noted = [], findings, checked = [], notRun = [], scanNotRun = [], byHand = [], claims = [], answers = [], unread = [], coverage, verdictInfo, footer = '', scanDone = false, recheck, run }: ReportInput) {
  const v: Verdict = verdictInfo ?? verdictFor(findings, { unfinished: notRun });
  const { verdict, blockers, doubtful, unfinished } = v;
  const { problems, counts, total, openNow, headline } = buildProblems(findings, verdict, unfinished);
  const urgent = problems.filter((p) => p.severity === 'critical' || p.severity === 'high');
  const firstPool = urgent.length ? urgent : problems;
  const top = firstPool.slice(0, 5);
  // A short list for the top of the report: at most five critical or high problems, most urgent first (Do today, then Before launch).
  const fixFirst = { items: urgent.slice(0, FIX_FIRST_MAX).map((p) => ({ title: one(p.head), file: one(p.head).includes(p.top.file) ? '' : p.top.file, first: one(p.first) })), more: Math.max(0, urgent.length - FIX_FIRST_MAX), none: urgent.length === 0 };
  const rest = problems.filter((p) => !top.includes(p));
  const smaller = findings.filter((g) => !blockers.includes(g)).length;
  const exposure = openNow
    ? `Is your customers' data exposed right now? Yes. ${openNow} problem${openNow > 1 ? 's' : ''} confirmed in your code leave data, keys or accounts open to any stranger today.`
    : problems.length ? 'Is your customers\' data exposed right now? Stanch found nothing confirmed that is open to any stranger today, but see the problems below.' : null;
  const why = explainVerdict(verdict, { light, headline, openNow, smaller, unfinished, doubtful });
  // One truth for "did this check run": every label below is decided by coverageTruth, never by whether an id happens to be in a list.
  const truth: Truth = { checked, notRunChecks: scanNotRun.map((n) => n.check), skippedPasses: skipped };
  const ran = checked.filter((c) => labelFor(c) && checkState(c, truth) === 'ran');
  // Every finding counts, merged copies too. A finding of a check's class contradicts that check's "passed" line even when
  // an AI pass wrote it under its own check id (an AI-found permissive CORS setting while the CORS check passed).
  const every = findings.flatMap((g) => [g, ...(g.merged_from ?? [])]);
  const fired = new Set(every.map((g) => labelFor(g.check)).filter(Boolean));
  const aiClasses = new Set(every.filter(isAiFinding).map((g) => g.class));
  const idsOfLabel = (label: string | null): string[] => [...new Set([...checked, ...truth.notRunChecks])].filter((id) => labelFor(id) === label);
  const labels = [...new Set(ran.map(labelFor))].filter((label) => labelState(idsOfLabel(label), truth) === 'ran');
  const classesOfLabel = (label: string | null): FindingClass[] => ran.filter((c) => labelFor(c) === label).map(classOf);
  const passed = scanDone ? labels.filter((l) => !fired.has(l) && !classesOfLabel(l).some((c) => aiClasses.has(c))) : [];
  const checkedPlain = [...new Set([...labels, ...checked.filter((c) => !labelFor(c) && c.startsWith('AI pass ')).map((c) => `AI review of ${aiAreaOf(c.slice(8))}`)])];
  const scanNotes = scanNotRun.filter((n) => n.check !== STACK_CHECK).map((n) => (n.check === 'config.dependency_advisory' ? n.why : `${n.check}: ${n.why}`));
  const notChecked = listNotChecked({ skipped, light, unfinished, notRun, unread, scanNotes });
  const ranLine = ALL_RAN({ byHand: byHand.length > 0, skipped, light });
  const nothingSkippedLine = nothingSkipped(byHand.length > 0);
  const caveat = `A clean result is not a promise that the app is safe. Stanch only reads the code it can see. Live settings in your dashboards, your running servers and anything outside this folder were not looked at.`;
  const pageOne = [why, exposure ?? '', ...top.flatMap((p) => [p.head, p.why, p.first, p.leak ?? '', p.unknown, p.action.text])].join(' \n ');
  const glossary = GLOSSARY.filter(([re]) => re.test(pageOne)).map(([, term, def]) => ({ term, def }));
  const gaps = verdict === 'inconclusive' ? [...new Set(notChecked)] : [];
  const classes = [...new Set(rest.map((p) => p.class))].sort().map((c) => ({ name: CLASS_NAMES[c], problems: rest.filter((p) => p.class === c) }));
  const { judged, keptN } = judgeClaims(claims, answers);
  // The help screen. Items that need a person: secrets and anything done outside the code, plus fixes that failed or could not be verified.
  const needYou = problems.filter((p) => p.secret || p.who !== WHO.code).map((p) => ({ id: sidOf(p.top), title: one(p.head) }));
  const needHuman = stuck.filter((x) => x.status === 'failed' || x.status === 'unverified').map((x) => ({ id: x.id, title: one(x.title), status: x.status }));
  const help = { show: problems.length > 0 || needHuman.length > 0 || verdict !== 'go', needYou, needHuman };
  return { fixFirst, light, banner: light ? LIGHT_BANNER : '', help, devTools: devTools.map(devLine), noted: noted.map(notedLine), verdict, label: VERDICT[verdict], glossary, why, exposure, passed, checkedPlain, notChecked, ranLine, nothingSkippedLine, judged, keptN, caveat, doubtful, gaps, top, rest, classes, problems, counts, total, openNow, headline, checked, notRun, byHand, claims, answers, unread, coverage, footer, nOther: rest.length, recheckLines: recheckLines(recheck), runLines: [`Stanch version ${stanchVersion()} ran this check.`, ...runLines(run)] };
}

export type View = ReturnType<typeof buildView>;
export type ProblemView = View['problems'][number];

const detailsOf = (p: ProblemView): string => {
  const g = p.top;
  const parts = [`Finding: ${one(g.title)}`];
  if (p.items.length === 1 && g.evidences?.length) parts.push(`Evidence: ${g.evidences.map((e) => `\`${one(e)}\``).join(', ')}`);
  parts.push(`Fix: ${one(g.fix).replace(/[.\s]+$/, '')}`);
  parts.push(`Found by ${[...new Set(p.items.flatMap((x) => x.sources))].join(', ')}`);
  return parts.join('. ') + '.';
};
/** An entry shows its stored id. A copy folded into an entry shows none: its own id comes from a pass or the scan, numbered from 1 like the stored ids, so it could name another problem (`/stanch:fix` takes the entry's id). */
export const itemLine = (g: Finding, folded = false): string => `\`${loc(g)}\` ${one(g.title)} (${g.severity}, ${g.confidence})${folded ? '' : ` [${sidOf(g)}]`}`;

function problemMd(p: ProblemView, n: number): string[] {
  const out = [`${n ? `### ${n}. ` : '### '}${one(p.head)} (${p.severity})`, ''];
  out.push(`- Urgency: ${p.urgency}`);
  out.push(`- Why it matters: ${one(p.why)}`);
  out.push(`- Who acts: ${p.who}`);
  out.push(`- First action: ${one(p.first)}`);
  out.push(`- Certainty: ${p.state}`);
  if (n) out.push(`- Rough effort: ${p.effort}`);
  if (p.leak) out.push(`- ${p.leak}`);
  out.push(p.action.type === 'fix' ? `- Fix: \`${p.action.text}\`` : `- ${p.action.text}. Stanch never edits secrets.`);
  if (n) out.push(`- Still unknown: ${p.unknown}`);
  if (p.keys.length) out.push(`- Keys to rotate, each one separately: ${p.keys.map((k) => `\`${k}\``).join(', ')}`);
  const folded = new Set(p.items.flatMap((g) => g.merged_from ?? []));
  if (p.items.length > 1) out.push(`- Found in ${p.items.length} places:`, ...p.items.map((g) => `  - ${itemLine(g, folded.has(g))}`));
  else out.push(`- Where: \`${loc(p.top)}\` [${sidOf(p.top)}]`);
  out.push(`  - Details: ${detailsOf(p)}`);
  out.push('');
  return out;
}

function incompleteMd(w: View): string[] {
  const out = ['## This check is not complete', '', 'Stanch could not look at everything, so it cannot say your app is safe. What was missed:', ''];
  out.push(...(w.gaps.length ? w.gaps.slice(0, 12).map((x) => `- ${one(x)}`) : ['- A likely critical finding could not be confirmed. See "Needs a human look".']));
  if (w.gaps.length > 12) out.push(`- and ${w.gaps.length - 12} more under "What could not run" below.`);
  out.push('');
  return out;
}

function claimsMd(w: View): string[] {
  if (!w.judged.length && !w.keptN) return [];
  const out = ['## Claims and questions judged', ''];
  for (const j of w.judged) {
    const ev = (j.evidence ?? []).map((e) => `\`${codeRef(e)}\``).join(', ');
    out.push(`- ${OUTCOME_WORD[j.outcome]}: ${one(j.text)}${ev ? ` (${ev})` : ''}`);
  }
  if (w.keptN) out.push(`- ${w.keptN} other promise${w.keptN > 1 ? 's' : ''} or question${w.keptN > 1 ? 's' : ''} checked and kept.`);
  out.push('');
  return out;
}

function unreadMd(w: View): string[] {
  if (!w.unread.length) return [];
  const out = ['## Planned files not read', '', 'The scope plan listed these files, but no shard read them, so their pass is partial. A file a shard only excluded counts as not read.', ''];
  for (const u of w.unread) out.push(`- ${u.pass}: ${u.files.slice(0, 40).map((x) => `\`${x}\``).join(', ')}${u.files.length > 40 ? ` and ${u.files.length - 40} more` : ''}`);
  out.push('');
  return out;
}

const NOT_READ_SHOWN = 40;

/** One row of the coverage table, as cells. `|` inside a cell would break a markdown row, so it is replaced. */
export function coverageCells(row: CoverageRow): string[] {
  const cell = (items: string[]): string => items.join('; ').replace(/\|/g, '/');
  const deep = row.deep.length ? row.deep.join(', ') : row.deepRules.length ? `none seen (rules exist for ${row.deepRules.join(', ')})` : 'no framework rules';
  return [row.language, String(row.files), cell(row.ruleChecked), row.aiReviewed, deep.replace(/\|/g, '/')];
}

export const COVERAGE_HEAD = ['Language', 'Files', 'Rule-checked', 'AI-reviewed', 'Deep framework rules'];

/** What was read, by language, and which files were not read. Never a blanket "all languages". */
function coverageMd(w: View): string[] {
  const cov = w.coverage;
  if (!cov) return [];
  const out = ['## What was read, by language', '', 'Three levels. Rule-checked means plain code rules ran (keys, dependencies, settings). AI-reviewed means an AI pass may read the file, with no parser behind it, so quality varies with the language. Deep means route and sign-in rules for a named framework matched here.', ''];
  if (cov.languages.length) out.push(`| ${COVERAGE_HEAD.join(' | ')} |`, `| ${COVERAGE_HEAD.map(() => '---').join(' | ')} |`, ...cov.languages.map((row) => `| ${coverageCells(row).join(' | ')} |`), '');
  else out.push('No source files were found.', '');
  if (cov.notRead.length) {
    out.push('## Files not read', '', 'No AI pass read these source files, and the reason for each.', '');
    for (const entry of cov.notRead.slice(0, NOT_READ_SHOWN)) out.push(`- \`${entry.file}\`: ${entry.why}`);
    if (cov.notRead.length > NOT_READ_SHOWN) out.push(`- and ${cov.notRead.length - NOT_READ_SHOWN} more`);
    out.push('');
  }
  return out;
}

const FIX_FIRST_NONE = 'No critical or high problems were found.';

function fixFirstMd(w: View): string[] {
  const { items, more, none } = w.fixFirst;
  if (none) return w.verdict === 'inconclusive' ? [] : [FIX_FIRST_NONE, ''];
  return ['## Fix these first', '', ...items.map((x, i) => `${i + 1}. ${x.title}${x.file ? ` in \`${x.file}\`` : ''}. First: ${x.first}`), '', more ? `${more} more critical or high problem${more > 1 ? 's are' : ' is'} listed below.` : 'All critical or high problems are in this list. Every other problem is listed below.', ''];
}

export function renderReport(input: ReportInput): string {
  const w = buildView(input);
  const out = [`# Stanch: ${w.verdict.toUpperCase()}`, '', ...(w.light ? [`**${w.banner}**`, ''] : []), `**${w.label}.** ${w.why}`, '', ...w.recheckLines.flatMap((l) => [l, ''])];
  if (w.exposure && w.verdict !== 'inconclusive') out.push(`**${w.exposure}**`, '');
  if (w.verdict === 'inconclusive') out.push(...incompleteMd(w));
  if (w.verdict === 'inconclusive' && w.exposure) out.push(`**${w.exposure}**`, '');
  out.push(...fixFirstMd(w));
  if (w.top.length) {
    out.push('## The most urgent problems in detail', '');
    w.top.forEach((p, i) => out.push(...problemMd(p, i + 1)));
  }
  out.push(w.nOther ? `${w.nOther} other problem${w.nOther > 1 ? 's' : ''} below.` : 'No other problems below.', '');
  if (w.glossary.length) out.push('### Words used above', '', ...w.glossary.map((x) => `- ${x.term}: ${x.def}.`), '');

  out.push('## All other problems, by class', '');
  if (!w.classes.length) out.push('None.', '');
  for (const c of w.classes) {
    out.push(`### ${c.name}`, '');
    for (const p of c.problems) out.push(...problemMd(p, 0).map((l) => (l.startsWith('### ') ? `#### ${l.slice(4)}` : l)));
  }
  if (w.doubtful.length) out.push('## Needs a human look', '', 'Likely critical, but Stanch could not confirm them.', '', ...w.doubtful.map((g) => `- ${itemLine(g)}`), '');

  out.push(...claimsMd(w), ...unreadMd(w));
  out.push('## What passed', '', ...(w.passed.length ? [`No problems found in: ${w.passed.join(', ')}.`] : ['Nothing was cleared with certainty.']), '', w.caveat, '');
  out.push('## Not checked', '', ...(w.notChecked.length ? w.notChecked.map((c) => `- ${c}`) : [`- ${w.nothingSkippedLine}`]), '');
  if (w.byHand.length) out.push('## Check by hand', '', 'Stanch could not check these itself. Each is a short job for you, and none of them changes the verdict.', '', ...w.byHand.map((c) => `- ${c}`), '');
  out.push(...coverageMd(w));
  if (w.devTools.length) out.push('## Development tools with updates', '', 'These tools only run while you build or test. They never reach your live app, so they are not counted as problems.', '', ...w.devTools.map((x) => `- ${x}`), '');
  if (w.noted.length) out.push('## Noted, not counted', '', 'Stanch saw these and explains each one. They are not counted as problems and do not change the verdict.', '', ...w.noted.map((x) => `- ${x}`), '');
  out.push('## What was checked', '', ...(w.checkedPlain.length ? w.checkedPlain.map((c) => `- ${c}`) : ['- Nothing recorded.']));
  out.push('', '## Technical details', '', 'Check ids that ran:', '', ...(w.checked.length ? w.checked.map((c) => `- ${c}`) : ['- None.']), '', 'Internal notes:', '', ...(w.notRun.length ? w.notRun.map((c) => `- ${c}`) : [`- ${w.ranLine}`]));
  out.push('', ...helpMd(w.help));
  if (w.runLines.length) out.push('', '## About this run', '', ...w.runLines.flatMap((l) => [l, '']));
  if (w.footer) out.push('', '---', w.footer);
  return maskSecrets(out.join('\n') + '\n'); // final sweep, spec R6.3
}
export { isAiFinding };

function helpMd(h: View['help']): string[] {
  if (!h.show) return [HELP.one];
  const list = (title: string, xs: { id: string; title: string }[]) => (xs.length ? ['', title, '', ...xs.map((x) => `- ${x.id} ${x.title}`)] : []);
  return [`## ${HELP.head}`, '', HELP.free, '', HELP.person, '', HELP.runfor, ...list(HELP.you, h.needYou), ...list(HELP.human, h.needHuman), ''];
}
