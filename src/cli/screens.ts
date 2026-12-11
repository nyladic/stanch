// What each command shows. Every function takes facts that are already worked out and returns a screen.
import { estimateFacts } from '../estimate.js';
import { maskSecrets } from '../secret.js';
import { STATUSES } from '../config.js';
import { SEVERITY_VALUES } from '../types.js';
import type { Finding, Map as StanchMap, ScanEnvelope, Severity, StoredFinding } from '../types.js';
import { exactRow, heading, item, needsYou, plural, row, text, type Line, type Screen } from './ui.js';

const MAX_LISTED = 5;

/** Tool names as a person knows them. */
const TOOL_NAMES = new Map([['npmAudit', 'npm audit'], ['npmAuditLockfile', 'lockfile'], ['osvScanner', 'osv-scanner'], ['fileList', 'file list'], ['envFiles', 'env files']]);

/** A tool's result is stored as `skipped: why`, which reads as a sentence with a comma. */
const toolResult = (stored: string): string => stored.replace(/^(skipped|failed|not applicable): /, '$1, ');

function severityCounts(findings: readonly Finding[]): string {
  const counts = new Map<Severity, number>();
  for (const f of findings) if (f.noted !== true) counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1);
  return SEVERITY_VALUES.flatMap((severity) => { const n = counts.get(severity); return n ? [`${n} ${severity}`] : []; }).join(', ');
}

function planLines(map: StanchMap): Line[] {
  const rc = map.scopePlan.recheck;
  const lines: Line[] = [];
  if (rc?.state === 'fallback') lines.push(row('re-check', `${rc.reason} It runs after the same plan warning and estimate as a full check.`));
  if (rc?.state === 'needs-full') lines.push(row('re-check', `A full check is needed. ${rc.reason} No AI pass was planned. Run /stanch:check full.`));
  if (rc?.state === 'active') lines.push(row('re-check', `${plural(rc.changed.length + rc.deleted.length, 'file')} changed since the full check on ${rc.baselineDate.slice(0, 10)}. ${plural(rc.reviewed.length, 'file')} will be reviewed again and ${rc.carriedFiles.length} keep that check's review.`));
  if (map.estimate && rc?.state !== 'needs-full') lines.push(...estimateFacts(map.estimate, rc?.state === 'active' ? 'recheck' : 'full').map(([label, value]) => row(label, value)));
  return lines;
}

export function scanScreen(scan: ScanEnvelope, map: StanchMap, { light, seconds }: { light: boolean; seconds: string }): Screen {
  const dev = scan.findings.filter((f) => f.devOnly === true).length;
  const own = scan.findings.filter((f) => f.devOnly !== true);
  const counts = severityCounts(own);
  return {
    view: ['scan', ...(light ? ['light check'] : []), scan.status, `${seconds}s`],
    groups: [
      [
        row('findings', `${own.length}${counts === '' ? '' : ` (${counts})`}`),
        ...(dev > 0 ? [row('dev tools', `${dev} more in tools that never ship, listed separately`)] : []),
        row('stack', `${scan.stack.name}${scan.stack.supported ? '' : ', generic checks only'}`),
        row('files read', String(scan.scope.length)),
        ...(light ? [row('AI review', 'at most 3 subagents, over the riskiest files')] : []),
      ],
      [heading('Tools'), ...Object.entries(scan.tools).map(([name, result]) => row(TOOL_NAMES.get(name) ?? name, toolResult(result)))],
      scan.errors.length > 0 ? [needsYou('What went wrong'), ...scan.errors.map((e) => item(e))] : [],
      planLines(map),
      [text('The results are in .stanch/scan.json and .stanch/map.json.')],
    ],
  };
}

export interface StatusFacts { records: readonly StoredFinding[]; next: StoredFinding | null; inconclusive: boolean }

export function statusScreen({ records, next, inconclusive }: StatusFacts): Screen {
  if (records.length === 0) return { view: ['status'], groups: [[text('No findings recorded. Run /stanch:check first.')]] };
  const counts = STATUSES.map((status) => ({ status, n: records.filter((r) => r.status === status).length })).filter(({ n }) => n > 0);
  const secret = next?.check?.startsWith('secrets.') === true;
  return {
    view: ['status', plural(records.length, 'finding')],
    groups: [
      counts.map(({ status, n }) => row(status.replaceAll('_', ' '), String(n))),
      inconclusive ? [text('The last run was inconclusive, so nothing was marked gone.')] : [],
      next ? [heading('Next'), item(`${next.id} · ${next.severity} · ${next.title}`, `${next.file}:${next.line}`)] : [],
      [text(next === null ? 'Nothing is open. Check again with /stanch:check.' : secret ? 'Change this key yourself, because Stanch never edits secrets.' : `Fix it with /stanch:fix ${next.id}.`)],
    ],
  };
}

export interface ReportFacts { verdict: string; blockers: readonly Finding[]; unfinished: readonly string[] }

const more = (total: number): Line[] => (total > MAX_LISTED ? [text(`And ${total - MAX_LISTED} more.`)] : []);

export function reportScreen({ verdict, blockers, unfinished }: ReportFacts): Screen {
  return {
    view: ['report'],
    groups: [
      [row('verdict', verdict)],
      blockers.length > 0 ? [needsYou('Fix these first'), ...blockers.slice(0, MAX_LISTED).map((b) => item(`${b.severity} · ${b.title}`, `${b.file}:${b.line}`)), ...more(blockers.length)] : [],
      unfinished.length > 0 ? [needsYou('Did not finish'), ...unfinished.slice(0, MAX_LISTED).map((step) => item(step)), ...more(unfinished.length)] : [],
      [text('Read the full report in .stanch/report.md or .stanch/report.html.')],
    ],
  };
}

export function shardsScreen(missing: readonly string[]): Screen {
  if (missing.length === 0) return { view: ['shards'], groups: [[text('All shard files are present.')]] };
  return { view: ['shards', `${missing.length} missing`], groups: [[needsYou('Missing shard files'), ...missing.map((file) => item(file))]] };
}

export interface PreparedFacts { id: string; worktree: string; branch: string; base: string; allowedFiles: readonly string[]; allowedDirs: readonly string[] }

export const preparedScreen = (p: PreparedFacts): Screen => ({
  view: ['fix', p.id, 'prepared'],
  groups: [[exactRow('worktree', p.worktree), exactRow('branch', p.branch), exactRow('base', p.base), exactRow('allowed', `${p.allowedFiles.join(', ')} and new files in ${p.allowedDirs.join(', ')}`)]],
});

export interface AwaitingFacts { commit: string; check: string; run: string }

/** What fix-finish or fix-verify says. `awaiting` is set only when a fresh check must still look at the commit. */
export const outcomeScreen = (id: string, message: string, awaiting?: AwaitingFacts): Screen => ({
  view: ['fix', id],
  groups: [
    maskSecrets(message).split('\n').map((line) => text(line)), // masked whole: a private key runs over several lines
    awaiting ? [exactRow('status', 'awaiting re-check'), exactRow('commit', awaiting.commit), exactRow('check', awaiting.check), exactRow('run', awaiting.run)] : [],
  ],
});
