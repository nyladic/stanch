#!/usr/bin/env node
// Exit 0 for any verdict written, 2 when the report itself could not be written.
import { pathToFileURL } from 'node:url';
import { buildReport, type ReportOptions } from '../src/report/index.js';
import { maskSecrets } from '../src/secret.js';
import { describeError, ERROR_CODES, StanchError } from '../src/errors.js';

const OPTION_FLAGS = { '--client=': 'client', '--objective=': 'objective', '--code-deleted-on=': 'codeDeletedOn' } as const satisfies Record<string, keyof ReportOptions>;

/** A real calendar date written YYYY-MM-DD, so an impossible day never becomes report text. */
function isCalendarDate(text: string): boolean {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text);
  if (!m) return false;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const date = new Date(Date.UTC(y, mo - 1, d));
  return date.getUTCFullYear() === y && date.getUTCMonth() === mo - 1 && date.getUTCDate() === d;
}

/** A flag is `--name=value`. A flag this command does not know is an error, so a typo never drops a row silently. */
function parseReportArgs(args: string[]): { dir: string; options: ReportOptions } {
  const options: ReportOptions = {};
  const positional: string[] = [];
  for (const arg of args) {
    if (!arg.startsWith('--')) { positional.push(arg); continue; }
    const known = Object.entries(OPTION_FLAGS).find(([flag]) => arg.startsWith(flag));
    if (!known) throw new StanchError(ERROR_CODES.invalidInput, `Unknown option ${arg.split('=')[0]}.`, 'Use --client=NAME, --objective=TEXT or --code-deleted-on=DATE.');
    const value = arg.slice(known[0].length).trim();
    if (known[1] === 'codeDeletedOn' && value && !isCalendarDate(value)) throw new StanchError(ERROR_CODES.invalidInput, `--code-deleted-on must be a real date written YYYY-MM-DD, not "${value.slice(0, 40)}".`, 'Example: --code-deleted-on=2026-12-08.');
    if (value) options[known[1]] = value;
  }
  return { dir: positional[0] ?? '.', options };
}

export function runReport(args: string[] = [], out: Pick<NodeJS.WriteStream, 'write'> = process.stdout, err: Pick<NodeJS.WriteStream, 'write'> = process.stderr): number {
  try {
    const { dir, options } = parseReportArgs(args);
    const r = buildReport(dir, options);
    const lines = [`Verdict: ${r.verdict.toUpperCase()}`];
    for (const b of r.blockers.slice(0, 5)) lines.push(`- ${b.severity} ${b.title} (${b.file}:${b.line})`);
    for (const u of r.unfinished.slice(0, 5)) lines.push(`- did not finish: ${u}`);
    lines.push('Report: .stanch/report.md and .stanch/report.html');
    out.write(maskSecrets(lines.join('\n')) + '\n');
    return 0;
  } catch (e) {
    err.write(maskSecrets(`stanch report: ${describeError(e)}`) + '\n');
    return 2;
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) process.exit(runReport(process.argv.slice(2)));
