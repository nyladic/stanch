#!/usr/bin/env node
// Stop hook. When Claude says the work is done in a project with a PROMISES.md, ask once for a fresh check of it.
// Contract: docs/done-check.md. Hook input: https://code.claude.com/docs/en/hooks (section "Stop").
// Any trouble ends silently: a broken check must never stop someone's work.
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { gitEnv } from '../git.js';
import { runTool, untrustedRoots } from '../exec.js';
import { readInside, readJsonFile, writeJsonFile } from '../fsutil.js';
import { stateDir } from '../state-dir.js';
import { isRecord, parseJson } from '../parse.js';
const PROMISES = 'PROMISES.md';
const STATE_FILE = 'done.json';
const MAX_FILE_BYTES = 2_000_000;
const GIT_TIMEOUT_MS = 5000;
// A word match, so a heuristic. It can miss a claim, and /stanch:done is there for that.
const CLAIMS_DONE = /\b(done|finished|completed?|implemented|fixed|ready|works|working)\b/i;
const NOT_DONE = /\b(not|isn't|aren't|haven't|hasn't|never)\s+(yet\s+)?(been\s+)?(fully\s+)?(done|finished|completed?|implemented|fixed|ready|works|working)\b/i;
const REASON = `Before you finish, check that the app really does what ${PROMISES} says. Launch the stanch:done agent in the foreground and give it only the project path. `
    + 'It answers for each promise: connected, unwired or could not tell. Read each unwired one in the code yourself. Fix it if it belongs to what the user asked for in this session, '
    + 'otherwise leave it and say so. Then show the user a short table of the promises that are unwired or could not be told, and say how many are connected. Never say a feature works, because the app was not run.';
function git(cwd, ...args) {
    const r = runTool('git', ['-c', 'core.fsmonitor=false', '-c', 'core.quotepath=false', ...args], untrustedRoots(cwd), { cwd, env: gitEnv(), timeout: GIT_TIMEOUT_MS, maxBuffer: 64_000_000 });
    return r.status === 0 ? r.stdout : null;
}
/** A hash of every file git would track, by content, so a commit alone changes nothing. Null when git cannot say. */
function fingerprint(root) {
    const list = git(root, 'ls-files', '-co', '--exclude-standard', '-z');
    if (list === null)
        return null;
    const hash = createHash('sha256');
    for (const file of [...new Set(list.split('\0'))].sort()) {
        if (!file || file.startsWith('.stanch/'))
            continue;
        hash.update(`${file}\0`);
        const stat = fs.lstatSync(path.join(root, file), { throwIfNoEntry: false });
        if (!stat?.isFile())
            continue;
        if (stat.size > MAX_FILE_BYTES)
            hash.update(`${String(stat.size)} ${String(stat.mtimeMs)}`);
        else
            try {
                hash.update(readInside(root, file));
            }
            catch { /* a link or a file that just went away */ }
    }
    return hash.digest('hex');
}
/** The fingerprint it last asked about, from the user's own state folder. The project cannot supply it. */
function lastAsked(file) {
    try {
        const saved = readJsonFile(file);
        return isRecord(saved) ? saved['asked'] : undefined;
    }
    catch {
        return undefined;
    }
}
function main(raw) {
    const input = parseJson(raw);
    if (!isRecord(input))
        return;
    const message = typeof input['last_assistant_message'] === 'string' ? input['last_assistant_message'] : '';
    if (input['stop_hook_active'] === true || !CLAIMS_DONE.test(message) || NOT_DONE.test(message))
        return;
    const top = git(typeof input['cwd'] === 'string' ? input['cwd'] : process.cwd(), 'rev-parse', '--show-toplevel');
    if (top === null)
        return;
    const root = top.trim();
    if (!/^\s*[-*]\s+\S/m.test(readInside(root, PROMISES).toString('utf8')))
        return;
    const now = fingerprint(root);
    if (now === null)
        return;
    const file = path.join(stateDir(root), STATE_FILE);
    if (lastAsked(file) === now)
        return;
    writeJsonFile(file, { asked: now });
    process.stdout.write(JSON.stringify({ decision: 'block', reason: REASON }));
}
let raw = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => { raw += chunk.toString(); });
process.stdin.on('end', () => { try {
    main(raw);
}
catch { /* silent on purpose, see the top of the file */ } });
