// Timing that does not depend on machine speed or load: time an input at size n and at 10n and compare. Linear work grows about
// 10 times, quadratic about 100 times, exponential never ends (so there is also a hang cap).
export const SMALL = 5000;
export const GROWTH_LIMIT = 30;
export const HANG_CAP_MS = 5000;
/** Below this the run is too short for a ratio to mean anything. */
const NOISE_FLOOR_MS = 20;

export const timeOnce = (fn: () => unknown): number => { const t = process.hrtime.bigint(); fn(); return Number(process.hrtime.bigint() - t) / 1e6; };

/** Best of three runs after a warm-up run. A run that is already slow is not repeated. */
export function best(fn: () => unknown): number {
  fn();
  let low = Infinity;
  for (let run = 0; run < 3; run++) {
    low = Math.min(low, timeOnce(fn));
    if (low > 500) break;
  }
  return low;
}

export interface Growth { small: number; big: number; ratio: number; slow: boolean }

/** One verdict from two timings. A big run under the noise floor is "fast enough that growth does not matter" only after a retry at a larger size. */
export const verdict = (small: number, big: number): { ratio: number; slow: boolean; suspicious: boolean } => {
  const ratio = big / Math.max(small, 0.05);
  const suspicious = ratio > GROWTH_LIMIT;
  return { ratio, suspicious, slow: big > HANG_CAP_MS || (big > NOISE_FLOOR_MS && suspicious) };
};

/**
 * Times `work(make(n))` at n and 10n. A pair that looks like fast growth but is too short to trust (the big run under 20 ms) is
 * measured again ten times larger, twice at most, so noise on a fast machine cannot hide quadratic work and cannot fake it.
 */
export function growth(make: (n: number) => string, work: (input: string) => unknown, n = SMALL): Growth {
  let size = n;
  let last: Growth = { small: 0, big: 0, ratio: 0, slow: false };
  for (let level = 0; level < 3; level++) {
    const smallInput = make(size);
    const bigInput = make(size * 10);
    const a = best(() => work(smallInput));
    const b = best(() => work(bigInput));
    const v = verdict(a, b);
    last = { small: a, big: b, ratio: v.ratio, slow: v.slow };
    if (v.slow || !v.suspicious || b >= NOISE_FLOOR_MS) return last;
    size *= 10;
  }
  return last;
}
