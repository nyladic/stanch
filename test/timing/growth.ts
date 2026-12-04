import vm from 'node:vm';

// Timing that does not depend on machine speed or load. Time an input at size n and at 10n and compare: linear work grows about 10
// times, quadratic about 100, exponential never ends (so there is a hang cap too). A ratio over the limit is only a suspicion:
// the case is measured again at a size where the small run takes about 20 ms, then three more times, and fails only if every one of
// those runs is over the limit. Real super-linear work shows up every time; load noise does not.
export const SMALL = 5000;
export const GROWTH_LIMIT = 30;
export const HANG_CAP_MS = 5000;
/** A big run under this is fast enough that growth does not matter. */
export const NOISE_FLOOR_MS = 20;
/** The small run should take at least this long, so a ratio never rests on a 1 to 6 ms denominator. */
export const MEASURABLE_MS = 20;
const CONFIRMATIONS = 3;
const MAX_ESCALATIONS = 2;

// One context for every call: making a context per call made the fuzz test minutes slower.
const slot: { fn: () => unknown } = { fn: () => undefined };
const CONTEXT = vm.createContext(slot);
const RUN = new vm.Script('fn()');

/**
 * Runs `fn` and gives up after `capMs`: V8 is told to stop the running code (it also stops a regex that is backtracking), so a real
 * hang is cut off and reported, not waited for. Returns the time taken, or Infinity when the cap was hit. `null` means the caller
 * has its own hard stop (a worker that is terminated).
 */
export function timeOnce(fn: () => unknown, capMs: number | null = HANG_CAP_MS): number {
  if (capMs === null) { const t0 = process.hrtime.bigint(); fn(); return Number(process.hrtime.bigint() - t0) / 1e6; }
  slot.fn = fn;
  const t = process.hrtime.bigint();
  try { RUN.runInContext(CONTEXT, { timeout: capMs }); } catch (error) {
    if (typeof error === 'object' && error !== null && 'code' in error && error.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') return Infinity;
    throw error;
  }
  return Number(process.hrtime.bigint() - t) / 1e6;
}

/** Best of three runs after a warm-up run, so one noisy run never decides a ratio. */
export function best(fn: () => unknown, capMs: number | null = HANG_CAP_MS): number {
  if (timeOnce(fn, capMs) === Infinity) return Infinity; // warm-up
  let low = Infinity;
  for (let run = 0; run < 3; run++) low = Math.min(low, timeOnce(fn, capMs));
  return low;
}

export interface Pair { small: number; big: number }
export interface Growth extends Pair { ratio: number; slow: boolean }

/** One verdict from two timings. */
export const verdict = (small: number, big: number): { ratio: number; slow: boolean; suspicious: boolean; hung: boolean } => {
  const ratio = big / Math.max(small, 0.05);
  const hung = big > HANG_CAP_MS || small > HANG_CAP_MS;
  const suspicious = hung || (big > NOISE_FLOOR_MS && ratio > GROWTH_LIMIT);
  return { ratio, suspicious, hung, slow: suspicious };
};

/**
 * Judges growth. `measure(size)` times the work at `size` and at `10 * size`. A first pair over the limit is not a failure yet:
 *  1. if the small run was too short to trust, measure again ten times larger (twice at most);
 *  2. then measure that one case alone three more times, and fail only if every re-measurement is over the limit too.
 * A run past the hang cap fails at once: nothing that slow is noise.
 */
export function judge(measure: (size: number) => Pair, start: number = SMALL, escalations: number = MAX_ESCALATIONS): Growth {
  let size = start;
  let pair = measure(size);
  let v = verdict(pair.small, pair.big);
  for (let level = 0; v.suspicious && !v.hung && pair.small < MEASURABLE_MS && level < escalations; level++) {
    size *= 10;
    pair = measure(size);
    v = verdict(pair.small, pair.big);
  }
  if (!v.suspicious || v.hung) return { ...pair, ratio: v.ratio, slow: v.hung };
  for (let again = 0; again < CONFIRMATIONS; again++) {
    const retry = measure(size);
    const rv = verdict(retry.small, retry.big);
    if (!rv.suspicious) return { ...retry, ratio: rv.ratio, slow: false };
    if (rv.hung) return { ...retry, ratio: rv.ratio, slow: true };
    pair = retry;
    v = rv;
  }
  return { ...pair, ratio: v.ratio, slow: true };
};

/** `judge` for work on a string input that `make(n)` builds. */
export function growth(make: (n: number) => string, work: (input: string) => unknown, n: number = SMALL): Growth {
  return judge((size) => {
    const smallInput = make(size);
    const bigInput = make(size * 10);
    return { small: best(() => work(smallInput)), big: best(() => work(bigInput)) };
  }, n);
}
