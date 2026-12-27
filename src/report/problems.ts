import { groupFindings } from './group.js';
import { plainFor, effortFor, isInvalidKey } from './plain.js';
import type { Confidence, Finding, Problem, Severity, VerdictName } from '../types.js';

// Urgency by severity, one fixed vocabulary.
const URGENCY: Record<Severity, string> = { critical: 'Do today', high: 'Before launch', medium: 'Soon', low: 'When you can' };

const UNCONFIRMED_NOTE = 'Stanch read this in the code and has not confirmed it. Check it before you act.';

const UNFINISHED_NOTE = 'Seen directly in your code. Steps that did not finish could hide related problems.';

const CLEAN_NOTE = 'Nothing open. Seen directly in your code.';

const LEAK_NOTE = 'If this leaked: rotate it first, then check the provider\'s logs for use you do not recognise. If customer data could have been reached, tell the people affected.';

const unknownNote = (confidence: Confidence, hasUnfinishedSteps: boolean): string => {
  if (confidence === 'likely') return UNCONFIRMED_NOTE;
  return hasUnfinishedSteps ? UNFINISHED_NOTE : CLEAN_NOTE;
};

function actionFor(problem: Problem): { type: 'confirm' | 'fix' | 'rotate'; text: string } {
  if (problem.testOnly) return { type: 'confirm', text: 'Confirm it is a dummy value' };
  if (problem.items.every(isInvalidKey)) return { type: 'confirm', text: 'Check whether this is a real key, and replace it with a placeholder if it is not' };
  if (problem.top.check === 'config.firebase_public_key') return { type: 'confirm', text: 'Restrict the key in the Google Cloud console and rely on Firebase rules' };
  if (!problem.secret) return { type: 'fix', text: `/stanch:fix ${problem.id}` };
  return { type: 'rotate', text: problem.keys.length > 1 ? 'Rotate each key listed below' : 'Rotate this key' };
}

function headlineFor(total: number, verdict: VerdictName): string {
  if (total === 0) return verdict === 'go' ? 'No problems found' : 'No problems found, but the check is not complete';
  const noun = `${total} problem${total > 1 ? 's' : ''}`;
  return verdict === 'not yet' ? `${noun} to fix before launch` : `${noun} found`;
}

/** The one place the grouped problem list and every number about it come from, so report.md and report.html cannot disagree. */
export function buildProblems(findings: Finding[], verdict: VerdictName, unfinished: string[]) {
  const problems = groupFindings(findings).map((problem) => {
    const plain = plainFor(problem.top);
    return {
      ...problem,
      urgency: URGENCY[problem.severity],
      head: plain.head,
      why: plain.why,
      who: plain.whoLabel,
      first: plain.first,
      unknown: unknownNote(problem.confidence, unfinished.length > 0),
      effort: effortFor(plain.who),
      state: problem.confidence === 'certain' ? 'Confirmed in your code' : 'Likely, not confirmed',
      leak: problem.secret && !problem.testOnly && !problem.items.every(isInvalidKey) ? LEAK_NOTE : null,
      action: actionFor(problem),
    };
  });
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const problem of problems) counts[problem.severity]++;
  return {
    problems,
    counts,
    total: problems.length,
    openNow: problems.filter((problem) => problem.exposed).length,
    headline: headlineFor(problems.length, verdict),
  };
}
