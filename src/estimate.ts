// The cost estimate printed before a full run or a re-check starts its AI passes.
// It is a range from measured runs, never one number and never a share of a plan (plan limits are not published).
import type { EstimateRecord, ScopePlan } from './types.js';
import { AI_PASSES, BIG_APP_FILES } from './config.js';

export interface MeasuredRun { name: string; files: number; subagents: number; minutes: number | null; costUsd: number }

/**
 * SOURCE RUNS, all measured on Opus 5.5 at list prices.
 * 1 December 2026: research/stanch-run-cost-2026-12-01.md, the 10 complete full runs (source files, subagents and Claude Code's cost;
 *   minutes were measured for one only, billr r7, about 55 minutes).
 * 3 December 2026: stanch-bench run7 (Stanch 0.3 bf9e76b) and run8 (b45492c), `/stanch:check full yes` on 8 apps each, 16 runs
 *   (planned files, minutes and cost from the two summary files). The summaries do not count subagents: one shard per pass fits
 *   every one of these apps (at most 34 planned files), so 6 is used. That count is an assumption, stated here.
 */
export const MEASURED_RUNS: readonly MeasuredRun[] = [
  { name: 'research-0xaje_LastBatch', files: 46, subagents: 7, minutes: null, costUsd: 5.58 },
  { name: 'research-TickTrack', files: 69, subagents: 5, minutes: null, costUsd: 3.71 },
  { name: 'research-AUDHD', files: 239, subagents: 13, minutes: null, costUsd: 10.24 },
  { name: 'research-listify', files: 80, subagents: 5, minutes: null, costUsd: 2.89 },
  { name: 'research-r10review', files: 36, subagents: 5, minutes: null, costUsd: 2.38 },
  { name: 'research-GuestIT', files: 97, subagents: 5, minutes: null, costUsd: 2.89 },
  { name: 'research-financial-compass', files: 123, subagents: 7, minutes: null, costUsd: 5.55 },
  { name: 'research-eatlah', files: 97, subagents: 5, minutes: null, costUsd: 3.90 },
  { name: 'research-billr-r7', files: 339, subagents: 24, minutes: 55, costUsd: 25.41 },
  { name: 'research-sellbase-r7', files: 283, subagents: 18, minutes: null, costUsd: 22.34 },
  ...([['py', 29, 4.8, 3.06, 5.1, 3.12], ['go', 26, 3.7, 2.52, 3.5, 2.46], ['php', 31, 4.9, 2.94, 4.6, 2.82], ['rust', 23, 3.2, 2.10, 3.4, 2.49],
    ['rn', 32, 5.0, 3.05, 5.2, 3.25], ['flutter', 32, 6.6, 3.67, 5.6, 3.45], ['java', 28, 6.9, 4.09, 8.7, 4.21], ['ruby', 34, 5.6, 3.54, 5.5, 3.62]] as const).flatMap(([app, files, m7, c7, m8, c8]): MeasuredRun[] => [
    { name: `bench-run7-${app}`, files, subagents: 6, minutes: m7, costUsd: c7 },
    { name: `bench-run8-${app}`, files, subagents: 6, minutes: m8, costUsd: c8 },
  ]),
];

/** The dates the source runs were measured, as printed. */
const BASIS_DATES = '1 and 3 December 2026';

/**
 * Per-subagent ranges fitted to MEASURED_RUNS. The band is files per subagent: a subagent that reads more files costs and takes more.
 * Under 10 files per subagent the measured runs cost $0.35 to $0.80 and 0.5 to 1.5 minutes per subagent; from 10 up, $0.58 to $1.24 and about 2.3 minutes.
 * The ranges below add a margin to those, so every measured run sits inside its range.
 */
const BANDS = [
  { upTo: 10, cost: [0.30, 0.85], minutes: [0.4, 1.6] },
  { upTo: Infinity, cost: [0.50, 1.35], minutes: [1.0, 3.0] },
] as const;

/** Anthropic list prices are the same ratio on every token type, so another model scales the Opus 5.5 range. */
const MODELS = { opus: { label: 'Opus 5.5', factor: 1 }, sonnet: { label: 'Sonnet 5.5', factor: 0.5 }, haiku: { label: 'Haiku 5.5', factor: 0.14 } } as const;

/** What the plan asks the AI passes to read: unique files and subagents (one per shard), skipped passes left out. */
export function planTotals(plan: ScopePlan): { files: number; subagents: number } {
  const live = AI_PASSES.map((pass) => plan.passes[pass]).filter((p) => !p.skipped);
  return { files: new Set(live.flatMap((p) => p.files)).size, subagents: live.reduce((sum, p) => sum + Math.max(1, p.shards.length), 0) };
}

export function estimateFor(totals: { files: number; subagents: number }, model = 'opus'): EstimateRecord {
  const key = /sonnet/i.test(model) ? 'sonnet' : /haiku/i.test(model) ? 'haiku' : 'opus';
  const { label, factor } = MODELS[key];
  const { files, subagents } = totals;
  const band = BANDS.find((b) => files / Math.max(1, subagents) < b.upTo) ?? BANDS[1];
  const cost = (rate: number): number => Math.round(subagents * rate * factor * 100) / 100;
  return {
    files, subagents, model: label, runs: MEASURED_RUNS.length, startedAt: new Date().toISOString(),
    minutes: [Math.floor(subagents * band.minutes[0]), Math.ceil(subagents * band.minutes[1])],
    costUsd: [cost(band.cost[0]), cost(band.cost[1])],
    basis: `based on ${MEASURED_RUNS.length} measured runs, ${BASIS_DATES}`,
  };
}

const money = (n: number): string => `$${n.toFixed(2)}`;
const fileCount = (n: number): string => `${n} file${n === 1 ? '' : 's'}`;
export const estimateSummary = (e: EstimateRecord): string => `${fileCount(e.files)}, ${e.subagents} AI subagents, about ${e.minutes[0]} to ${e.minutes[1]} minutes, ${money(e.costUsd[0])} to ${money(e.costUsd[1])}`;

/** What is shown before the AI passes, as label and text. Plan users get the plan wording; no plan percentage is ever given. */
export function estimateFacts(e: EstimateRecord, mode: 'full' | 'recheck' = 'full'): [label: string, value: string][] {
  const facts: [string, string][] = [['estimate', `${fileCount(e.files)} to review, ${e.subagents} AI subagents, about ${e.minutes[0]} to ${e.minutes[1]} minutes, ${money(e.costUsd[0])} to ${money(e.costUsd[1])} at ${e.model} API list prices (${e.basis})`]];
  if (mode === 'recheck') {
    facts.push(['plan', `A re-check will review ${fileCount(e.files)} and is much cheaper than a full run.`]);
    return facts;
  }
  facts.push(['plan', 'A full run uses much more of your plan than the light check.' + (e.files >= BIG_APP_FILES ? " A large app can take a big share of a Pro plan's limit." : '')]);
  return facts;
}
