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
    if (low > 500 || low < 1) break;
  }
  return low;
}

export interface Growth { small: number; big: number; ratio: number; slow: boolean }

/** Times `work(make(n))` at n and 10n. `slow` when the big run passes the hang cap, or is long and grew more than 30 times. */
export function growth(make: (n: number) => string, work: (input: string) => unknown, n = SMALL): Growth {
  const small = make(n);
  const big = make(n * 10);
  const a = best(() => work(small));
  const b = best(() => work(big));
  const ratio = b / Math.max(a, 1);
  return { small: a, big: b, ratio, slow: b > HANG_CAP_MS || (b > NOISE_FLOOR_MS && ratio > GROWTH_LIMIT) };
}
