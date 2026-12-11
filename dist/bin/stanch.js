#!/usr/bin/env node
// The command router, and the one place where a thrown error becomes an exit code and printed text.
import fs from 'node:fs';
import { describeError, ERROR_CODES, StanchError } from '../src/errors.js';
import { scan, writeOutputs } from '../src/scan.js';
import { commandScreen, guideScreen, isCommand, usageOf } from '../src/cli/help.js';
import { scanScreen, shardsScreen } from '../src/cli/screens.js';
import { show, showError } from '../src/cli/ui.js';
import { stanchVersion } from '../src/version.js';
import { runReport } from './report.js';
import { runStatus } from './status.js';
import { EXIT_OK, EXIT_SHARDS_MISSING, EXIT_FAILED, ERROR_TEXT_MAX_LENGTH } from '../src/config.js';
const AUDIT_SNAPSHOT_FLAG = '--audit-snapshot=';
const MODEL_FLAG = '--model=';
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
function runScan(args) {
    const { dir, opts } = parseScanArgs(args);
    if (fs.statSync(dir, { throwIfNoEntry: false })?.isDirectory() !== true)
        throw new StanchError(ERROR_CODES.invalidInput, `${dir} is not a folder.`, 'Pass the folder of the project to scan.');
    const startedAt = Date.now();
    const result = scan(dir, opts);
    writeOutputs(dir, result);
    show(scanScreen(result.scan, result.map, { light: opts.light === true, seconds: ((Date.now() - startedAt) / 1000).toFixed(1) }), process.stdout);
    return EXIT_OK;
}
async function runShards(args) {
    const { missingShards } = await import('../src/plan.js');
    const missing = missingShards(args[0] ?? '.');
    show(shardsScreen(missing.map((m) => m.file)), process.stdout);
    return missing.length > 0 ? EXIT_SHARDS_MISSING : EXIT_OK;
}
const HELP_FLAGS = ['-h', '--help'];
async function route(args) {
    const [cmd, ...rest] = args;
    if (cmd !== undefined && isCommand(cmd) && rest.some((arg) => HELP_FLAGS.includes(arg))) {
        show(commandScreen(cmd), process.stdout);
        return EXIT_OK;
    }
    switch (cmd) {
        case undefined: return runStatus([]);
        case 'scan': return runScan(rest);
        case 'report': return runReport(rest);
        case 'status': return runStatus(rest);
        case 'shards': return runShards(rest);
        case 'progress': {
            const { progressLine } = await import('../src/progress.js');
            const [dir, kind, batch] = rest.length >= 3 ? rest : ['.', ...rest];
            if (kind !== 'started' && kind !== 'done')
                throw new StanchError(ERROR_CODES.invalidInput, 'progress needs the word started or done, and a batch number.', 'For example, run stanch progress . done 2.');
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
        case 'gate': {
            const { gate } = await import('./gate.js');
            return gate(rest);
        }
        case 'help':
        case '-h':
        case '--help':
            show(rest[0] === undefined ? guideScreen() : commandScreen(rest[0]), process.stdout);
            return EXIT_OK;
        case '--version':
            process.stdout.write(`stanch ${stanchVersion()}\n`);
            return EXIT_OK;
        default:
            showError(`Stanch has no command ${cmd}. Run stanch help to see them all.`, process.stderr);
            process.stderr.write(`usage: ${usageOf('')}\n`);
            return EXIT_FAILED;
    }
}
try {
    process.exit(await route(process.argv.slice(2)));
}
catch (cause) {
    showError(describeError(cause).slice(0, ERROR_TEXT_MAX_LENGTH), process.stderr);
    process.exit(EXIT_FAILED);
}
