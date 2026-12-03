#!/usr/bin/env node
// The command router, and the one place where a thrown error becomes an exit code and printed text.
import fs from 'node:fs';
import { describeError, ERROR_CODES, StanchError } from '../src/errors.js';
import { scan, writeOutputs } from '../src/scan.js';
import { SEVERITY_VALUES } from '../src/types.js';
import { runReport } from './report.js';
import { runStatus } from './status.js';
import { estimateLines } from '../src/estimate.js';
import { EXIT_OK, EXIT_SHARDS_MISSING, EXIT_FAILED, ERROR_TEXT_MAX_LENGTH } from '../src/config.js';
const AUDIT_SNAPSHOT_FLAG = '--audit-snapshot=';
const MODEL_FLAG = '--model=';
const USAGE = [
    'usage: stanch scan [dir] [--no-audit] [--no-history] [--light | --recheck] [--model=NAME] [--audit-snapshot=FILE]',
    '       stanch report [dir] [--client=NAME] [--objective=TEXT] [--code-deleted-on=DATE]',
    '       stanch status [dir]',
    '       stanch shards [dir]',
    '       stanch reported [dir] --pass=NAME --shard=N',
    '       stanch fix-prepare <dir> <id> | fix-finish <dir> <id> | fix-verify <dir> <id>',
].join('\n');
function parseScanArgs(args) {
    const flags = args.filter((a) => a.startsWith('--'));
    const opts = { audit: !flags.includes('--no-audit'), history: !flags.includes('--no-history'), light: flags.includes('--light'), recheck: flags.includes('--recheck') };
    const model = flags.find((f) => f.startsWith(MODEL_FLAG));
    if (model !== undefined)
        opts.model = model.slice(MODEL_FLAG.length);
    const snapshot = flags.find((f) => f.startsWith(AUDIT_SNAPSHOT_FLAG));
    if (snapshot !== undefined)
        opts.auditSnapshot = snapshot.slice(AUDIT_SNAPSHOT_FLAG.length).split('=')[0] ?? '';
    return { dir: args.find((a) => !a.startsWith('--')) ?? '.', opts };
}
function severityCounts(scanned) {
    const counts = new Map();
    for (const f of scanned.findings)
        if (f.devOnly !== true && f.noted !== true)
            counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1);
    const parts = SEVERITY_VALUES.flatMap((severity) => { const n = counts.get(severity); return n ? [`${n} ${severity}`] : []; });
    return parts.join(', ') || 'none';
}
function printScanSummary(scanned, dir, light, seconds) {
    const dev = scanned.findings.filter((f) => f.devOnly === true).length;
    const devNote = dev > 0 ? `, plus ${dev} development-tool advisories listed separately` : '';
    console.log(`stanch scan: ${scanned.findings.length - dev} findings (${severityCounts(scanned)})${devNote} in ${seconds}s, status ${scanned.status}`);
    if (light)
        console.log('mode: light (at most 3 AI shards over the riskiest files)');
    console.log(`stack: ${scanned.stack.name}${scanned.stack.supported ? '' : ' (generic checks only)'}; files read: ${scanned.scope.length}`);
    console.log('tools: ' + Object.entries(scanned.tools).map(([name, version]) => `${name} ${version}`).join('; '));
    for (const e of scanned.errors)
        console.log(`error: ${e}`);
    console.log(`wrote ${dir.replace(/\/$/, '')}/.stanch/scan.json and map.json`);
}
/** What a re-check decided and the estimate, printed after the scan summary. Facts from map.json only. */
function printPlanNotes(map) {
    const rc = map.scopePlan.recheck;
    if (rc?.state === 'fallback')
        console.log(`recheck: ${rc.reason} It runs after the same plan warning and estimate as a full check.`);
    if (rc?.state === 'needs-full')
        console.log(`recheck: a full check is needed. ${rc.reason} No AI pass was planned. Run /stanch:check full.`);
    if (rc?.state === 'active')
        console.log(`recheck: ${rc.changed.length + rc.deleted.length} files changed since the full check on ${rc.baselineDate.slice(0, 10)}; ${rc.reviewed.length} files will be reviewed again, ${rc.carriedFiles.length} keep that check's review.`);
    if (map.estimate && rc?.state !== 'needs-full')
        for (const line of estimateLines(map.estimate, rc?.state === 'active' ? 'recheck' : 'full'))
            console.log(line);
}
function runScan(args) {
    const { dir, opts } = parseScanArgs(args);
    if (!fs.statSync(dir).isDirectory())
        throw new StanchError(ERROR_CODES.invalidInput, `${dir} is not a directory.`, 'Pass the folder of the project to scan.');
    const startedAt = Date.now();
    const result = scan(dir, opts);
    writeOutputs(dir, result);
    printScanSummary(result.scan, dir, opts.light === true, ((Date.now() - startedAt) / 1000).toFixed(1));
    printPlanNotes(result.map);
    return EXIT_OK;
}
async function runShards(args) {
    const { missingShards } = await import('../src/plan.js');
    const missing = missingShards(args[0] ?? '.');
    console.log(missing.length > 0 ? `missing shard files: ${missing.map((m) => m.file).join(' ')}` : 'all shard files present');
    return missing.length > 0 ? EXIT_SHARDS_MISSING : EXIT_OK;
}
async function route(args) {
    const [cmd, ...rest] = args;
    switch (cmd) {
        case 'scan': return runScan(rest);
        case 'report': return runReport(rest);
        case 'status': return runStatus(rest);
        case 'shards': return runShards(rest);
        case 'progress': {
            const { progressLine } = await import('../src/progress.js');
            const [dir, kind, batch] = rest.length >= 3 ? rest : ['.', ...rest];
            if (kind !== 'started' && kind !== 'done')
                throw new StanchError(ERROR_CODES.invalidInput, 'progress takes started or done and a batch number.', 'Example: stanch progress . done 2.');
            console.log(progressLine(dir ?? '.', kind, Number(batch)));
            return EXIT_OK;
        }
        case 'checklist': {
            const { checklistText } = await import('../src/progress.js');
            const flag = (name) => rest.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3) ?? '';
            const text = checklistText(rest.find((a) => !a.startsWith('--')) ?? '.', flag('pass'), Number(flag('shard') || 1));
            if (text)
                console.log(text);
            return EXIT_OK;
        }
        case 'reported': {
            const { reportedText } = await import('../src/progress.js');
            const flag = (name) => rest.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3) ?? '';
            const text = reportedText(rest.find((a) => !a.startsWith('--')) ?? '.', flag('pass'), Number(flag('shard') || 1));
            if (text)
                console.log(text);
            return EXIT_OK;
        }
        case 'fix-prepare':
        case 'fix-finish':
        case 'fix-verify': {
            const { runFix } = await import('./fix.js');
            return runFix(cmd, rest);
        }
        case undefined:
        case '--help':
            console.error(USAGE);
            return EXIT_OK;
        default:
            console.error(`stanch: "${cmd}" is not a command. Run one of these.\n${USAGE}`);
            return EXIT_FAILED;
    }
}
try {
    process.exit(await route(process.argv.slice(2)));
}
catch (cause) {
    console.error(`stanch ${process.argv[2] ?? ''} failed: ${describeError(cause).slice(0, ERROR_TEXT_MAX_LENGTH)}`);
    process.exit(EXIT_FAILED);
}
