// The areas a release is checked for, and how the outcomes of checks become the outcome of an area and of the whole gate.
export const REQUIRED_AREAS = ['wiring', 'contracts', 'errors', 'business-logic', 'database', 'concurrency', 'runtime', 'test-quality', 'regressions', 'security', 'build', 'configuration', 'done-check', 'evidence', 'release-gate'];
export const OTHER_AREAS = ['simplicity', 'performance', 'rechecks', 'after-release', 'self-check'];
export const AREAS = [...REQUIRED_AREAS, ...OTHER_AREAS];
/** The gate decides these two itself, so no policy may claim them. */
export const RESERVED_AREAS = ['evidence', 'release-gate'];
export const OUTCOMES = ['passed', 'failed', 'not checked'];
export const RESULTS = ['passed', 'failed', 'incomplete'];
export const GATE_EXITS = { passed: 0, failed: 1, incomplete: 2, refused: 3 };
const isRequired = (area) => REQUIRED_AREAS.some((name) => name === area);
function statusOf(area, checks, notApplicable, published) {
    if (area === 'evidence')
        return published ? { status: 'passed', why: '' } : { status: 'failed', why: 'The record could not be written' };
    if (area === 'release-gate')
        return { status: 'not checked', why: 'The independent review and GitHub checks are not read yet' };
    const skipped = notApplicable.find((entry) => entry.area === area);
    // A check that covers an area always counts, so nothing can hide a failure by calling its area not applicable.
    if (skipped !== undefined && checks.length === 0)
        return { status: 'not applicable', why: skipped.reason };
    if (checks.length === 0)
        return { status: 'not checked', why: 'No check covers it' };
    const worst = checks.find((check) => check.outcome === 'failed') ?? checks.find((check) => check.outcome === 'not checked');
    return worst === undefined ? { status: 'passed', why: '' } : { status: worst.outcome, why: `${worst.id} ${worst.reason}` };
}
/** Every area exactly once, in a fixed order. A failure wins over anything not checked. */
export function areaStates(checks, notApplicable, published) {
    return AREAS.map((area) => {
        const covering = checks.filter((check) => check.areas.includes(area));
        return { area, required: isRequired(area), checks: covering.map((check) => check.id), ...statusOf(area, covering, notApplicable, published) };
    });
}
/** Acceptances in date, where `until` counts through the end of that day in UTC. */
export const inDate = (accepted, today) => accepted.filter((entry) => entry.until >= today);
/** An acceptance excuses a required area that was not checked. It never excuses a failure. */
export function resultOf(areas, accepted, today) {
    const required = areas.filter((state) => state.required);
    if (required.some((state) => state.status === 'failed'))
        return 'failed';
    const excused = new Set(inDate(accepted, today).map((entry) => entry.area));
    return required.some((state) => state.status === 'not checked' && !excused.has(state.area)) ? 'incomplete' : 'passed';
}
