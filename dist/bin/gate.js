// `stanch gate`: does this exact commit pass the checks its owner asked for? The only command that runs a project's code.
import fs from 'node:fs';
import path from 'node:path';
import { usageOf } from '../src/cli/help.js';
import { show, showError } from '../src/cli/ui.js';
import { describeError, ERROR_CODES, StanchError } from '../src/errors.js';
import { untrustedRoots } from '../src/exec.js';
import { GATE_EXITS } from '../src/gate/areas.js';
import { runGate } from '../src/gate/gate.js';
import { loadPolicy } from '../src/gate/policy.js';
import { gateScreen } from '../src/gate/screen.js';
import { CleanupFailed, Interrupted, Session } from '../src/gate/session.js';
import { canonicalPath } from '../src/paths.js';
const EXIT_INTERRUPTED = 130;
const POLICY_FLAG = '--policy';
function parse(args) {
    let folder;
    let policy;
    for (let i = 0; i < args.length; i++) {
        const arg = args[i] ?? '';
        if (arg === POLICY_FLAG)
            policy = args[++i];
        else if (arg.startsWith(`${POLICY_FLAG}=`))
            policy = arg.slice(POLICY_FLAG.length + 1);
        else if (arg.startsWith('-'))
            throw new StanchError(ERROR_CODES.invalidInput, `gate has no option ${arg}.`, `usage: ${usageOf('gate')}`);
        else if (folder === undefined)
            folder = arg;
        else
            throw new StanchError(ERROR_CODES.invalidInput, 'gate takes one folder.', `usage: ${usageOf('gate')}`);
    }
    if (folder === undefined || policy === undefined || policy === '')
        throw new StanchError(ERROR_CODES.invalidInput, 'gate needs the project folder and your policy file.', `usage: ${usageOf('gate')}`);
    if (fs.statSync(folder, { throwIfNoEntry: false })?.isDirectory() !== true)
        throw new StanchError(ERROR_CODES.invalidInput, `${folder} is not a folder.`, 'Pass the top folder of the project.');
    return { folder: canonicalPath(folder), policy: path.resolve(policy) };
}
export async function gate(args, { platform = process.platform, out = process.stdout, err = process.stderr } = {}) {
    if (platform !== 'linux') {
        showError('stanch gate runs on Linux only for now, so nothing was checked.', err);
        return GATE_EXITS.incomplete;
    }
    let session = null;
    try {
        const { folder, policy: file } = parse(args);
        const roots = [...new Set(untrustedRoots(folder).map((root) => { try {
                return canonicalPath(root);
            }
            catch {
                return root;
            } }))];
        const policy = loadPolicy(file, roots);
        session = new Session(roots, policy.env);
        const run = await runGate(folder, policy, session, (id, outcome, seconds) => { err.write(`${outcome.padEnd(11)}  ${id}  ${seconds}s\n`); });
        show(gateScreen(run.record, run.folder), out);
        return GATE_EXITS[run.record.result];
    }
    catch (cause) {
        if (cause instanceof Interrupted) {
            showError('Stopped. Nothing was recorded.', err);
            return EXIT_INTERRUPTED;
        }
        if (cause instanceof CleanupFailed) {
            showError(`${cause.message} Nothing was recorded. Look for what it left running.`, err);
            return GATE_EXITS.incomplete;
        }
        showError(describeError(cause), err);
        return GATE_EXITS.refused;
    }
    finally {
        session?.close();
    }
}
