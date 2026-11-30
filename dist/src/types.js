// Each closed set is written once, as a value list. The type is derived from it, so the list that guards JSON input
// (parse.ts) and the type the compiler checks can never disagree.
export const SEVERITY_VALUES = ['critical', 'high', 'medium', 'low'];
export const CONFIDENCE_VALUES = ['certain', 'likely'];
export const CLASS_VALUES = ['secrets', 'database', 'auth', 'flows', 'claims', 'config', 'logic'];
export const ENVELOPE_STATUS_VALUES = ['done', 'partial', 'failed'];
export const OUTCOME_VALUES = ['kept', 'broken', 'cannot_tell'];
export const PASS_VALUES = ['access', 'money-data', 'flows', 'claims', 'logic', 'general'];
/** The lifecycle of a stored finding. The allowed moves between these are in store/index.ts. */
export const STATUS_VALUES = ['open', 'in_progress', 'fixed', 'verified', 'unverified', 'failed', 'wont_fix', 'gone', 'rotated_by_user'];
export const VERDICT_VALUES = ['go', 'not yet', 'inconclusive'];
export const isStoredFindingId = (value) => /^S-\d+$/.test(value);
