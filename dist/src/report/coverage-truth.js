// The one place that decides whether a check ran, did not run, or was skipped on purpose. The verdict inputs, "What passed",
// "Not checked", the incomplete-run summary and the "Everything ran" line all read this and nothing else, so two renderers
// (markdown and html) and two display labels can never disagree. A check that is not positively known to have run did not run.
const PASS_PREFIX = 'AI pass ';
/** Ran only when the id is listed as checked and no note says otherwise. An AI pass named in `skippedPasses` is skipped. Anything else, an unknown or empty id included, did not run. */
export function checkState(id, truth) {
    if (id.startsWith(PASS_PREFIX) && truth.skippedPasses.includes(id.slice(PASS_PREFIX.length)))
        return 'skipped';
    if (truth.notRunChecks.includes(id))
        return 'not run';
    return id !== '' && truth.checked.includes(id) ? 'ran' : 'not run';
}
/**
 * A display label (one line of "What passed") over several check ids. It ran only when at least one of its ids ran and none of the ids
 * the report knows about (checked or noted as not run) failed to: a label whose check did not run is never a pass.
 */
export function labelState(ids, truth) {
    const known = ids.filter((id) => truth.checked.includes(id) || truth.notRunChecks.includes(id));
    const states = known.map((id) => checkState(id, truth));
    if (states.includes('skipped'))
        return 'skipped';
    if (states.length === 0 || states.includes('not run'))
        return 'not run';
    return 'ran';
}
