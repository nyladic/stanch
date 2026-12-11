// The areas a release is checked for, and how the outcomes of checks become the outcome of an area and of the whole gate.
export const REQUIRED_AREAS = ['wiring', 'contracts', 'errors', 'business-logic', 'database', 'concurrency', 'runtime', 'test-quality', 'regressions', 'security', 'build', 'configuration', 'done-check', 'evidence', 'release-gate'] as const;
export const OTHER_AREAS = ['simplicity', 'performance', 'rechecks', 'after-release', 'self-check'] as const;
export const AREAS = [...REQUIRED_AREAS, ...OTHER_AREAS] as const;
export type Area = (typeof AREAS)[number];

/** The gate decides these two itself, so no policy may claim them. */
export const RESERVED_AREAS: readonly Area[] = ['evidence', 'release-gate'];

export const OUTCOMES = ['passed', 'failed', 'not checked'] as const;
export type Outcome = (typeof OUTCOMES)[number];
export type AreaStatus = Outcome | 'not applicable';

export const RESULTS = ['passed', 'failed', 'incomplete'] as const;
export type Result = (typeof RESULTS)[number];

export const GATE_EXITS = { passed: 0, failed: 1, incomplete: 2, refused: 3 } as const satisfies Record<Result | 'refused', number>;

export interface AreaState { area: Area; required: boolean; status: AreaStatus; checks: string[]; why: string }
export interface Accepted { area: Area; reason: string; until: string }
export interface NotApplicable { area: Area; reason: string }
export interface Judged { id: string; areas: readonly Area[]; outcome: Outcome; reason: string }

const isRequired = (area: Area): boolean => REQUIRED_AREAS.some((name) => name === area);

function statusOf(area: Area, checks: readonly Judged[], notApplicable: readonly NotApplicable[], published: boolean): { status: AreaStatus; why: string } {
  if (area === 'evidence') return published ? { status: 'passed', why: '' } : { status: 'failed', why: 'The record could not be written' };
  if (area === 'release-gate') return { status: 'not checked', why: 'The independent review and GitHub checks are not read yet' };
  const skipped = notApplicable.find((entry) => entry.area === area);
  // A check that covers an area always counts, so nothing can hide a failure by calling its area not applicable.
  if (skipped !== undefined && checks.length === 0) return { status: 'not applicable', why: skipped.reason };
  if (checks.length === 0) return { status: 'not checked', why: 'No check covers it' };
  const worst = checks.find((check) => check.outcome === 'failed') ?? checks.find((check) => check.outcome === 'not checked');
  return worst === undefined ? { status: 'passed', why: '' } : { status: worst.outcome, why: `${worst.id} ${worst.reason}` };
}

/** Every area exactly once, in a fixed order. A failure wins over anything not checked. */
export function areaStates(checks: readonly Judged[], notApplicable: readonly NotApplicable[], published: boolean): AreaState[] {
  return AREAS.map((area) => {
    const covering = checks.filter((check) => check.areas.includes(area));
    return { area, required: isRequired(area), checks: covering.map((check) => check.id), ...statusOf(area, covering, notApplicable, published) };
  });
}

/** Acceptances in date, where `until` counts through the end of that day in UTC. */
export const inDate = (accepted: readonly Accepted[], today: string): Accepted[] => accepted.filter((entry) => entry.until >= today);

/** An acceptance excuses a required area that was not checked. It never excuses a failure. */
export function resultOf(areas: readonly AreaState[], accepted: readonly Accepted[], today: string): Result {
  const required = areas.filter((state) => state.required);
  if (required.some((state) => state.status === 'failed')) return 'failed';
  const excused = new Set(inDate(accepted, today).map((entry) => entry.area));
  return required.some((state) => state.status === 'not checked' && !excused.has(state.area)) ? 'incomplete' : 'passed';
}
