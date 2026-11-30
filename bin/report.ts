#!/usr/bin/env node
// Exit 0 for any verdict written, 2 when the report itself could not be written.
import { pathToFileURL } from 'node:url';
import { buildReport } from '../src/report/index.js';
import { maskSecrets } from '../src/secret.js';
import { describeError } from '../src/errors.js';

export function runReport(args: string[] = [], out: Pick<NodeJS.WriteStream, 'write'> = process.stdout, err: Pick<NodeJS.WriteStream, 'write'> = process.stderr): number {
  try {
    const r = buildReport(args[0] ?? '.');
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
