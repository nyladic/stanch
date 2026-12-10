#!/usr/bin/env node
// Stop hook. When Claude says the work is done in a project with a PROMISES.md, ask once for a fresh check of it.
// Contract: docs/done-check.md. Hook input: https://code.claude.com/docs/en/hooks (section "Stop").
// Any trouble ends silently: a broken check must never stop someone's work.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { gitEnv } from '../git.js';
import { isRecord, parseJson } from '../parse.js';
const PROMISES = 'PROMISES.md';
const MAX_FILE_BYTES = 2_000_000;
const GIT_TIMEOUT_MS = 5000;
// A word match, so a heuristic. It can miss a claim, and /stanch:done is there for that.
const CLAIMS_DONE = /\b(done|finished|completed?|implemented|fixed|ready|works|working)\b/i;
const NOT_DONE = /\b(not|isn't|aren't|haven't|hasn't|never)\s+(yet\s+)?(been\s+)?(fully\s+)?(done|finished|completed?|implemented|fixed|ready|works|working)\b/i;
const REASON = `Before you finish, check that the app really does what ${PROMISES} says. Launch the stanch:done agent in the foreground and give it only the project path. `
    + 'It answers for each promise: connected, unwired or could not tell. Read each unwired one in the code yourself. Fix it if it belongs to what the user asked for in this session, '
    + 'otherwise leave it and say so. Then show the user a short table of the promises that are unwired or could not be told, and say how many are connected. Never say a feature works, because the app was not run.';
function git(cwd, ...args) {
    const r = spawnSync('git', ['-c', 'core.fsmonitor=false', '-c', 'core.quotepath=false', ...args], { cwd, env: gitEnv(), encoding: 'utf8', timeout: GIT_TIMEOUT_MS, maxBuffer: 64_000_000 });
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
        const full = path.join(root, file);
        const stat = fs.lstatSync(full, { throwIfNoEntry: false });
        hash.update(`${file}\0`);
        if (!stat?.isFile())
            continue;
        hash.update(stat.size > MAX_FILE_BYTES ? `${String(stat.size)} ${String(stat.mtimeMs)}` : fs.readFileSync(full));
    }
    return hash.digest('hex');
}
/** Where the last asked fingerprint is kept. Null when .stanch is a link or not a folder. */
function stateFile(root) {
    const dir = path.join(root, '.stanch');
    const stat = fs.lstatSync(dir, { throwIfNoEntry: false });
    if (!stat) {
        fs.mkdirSync(dir);
        fs.writeFileSync(path.join(dir, '.gitignore'), '*\n');
    }
    else if (!stat.isDirectory())
        return null;
    const file = path.join(dir, 'done.json');
    return fs.lstatSync(file, { throwIfNoEntry: false })?.isSymbolicLink() ? null : file;
}
function main() {
    const input = parseJson(fs.readFileSync(0, 'utf8'));
    if (!isRecord(input))
        return;
    const message = typeof input['last_assistant_message'] === 'string' ? input['last_assistant_message'] : '';
    if (input['stop_hook_active'] === true || !CLAIMS_DONE.test(message) || NOT_DONE.test(message))
        return;
    const top = git(typeof input['cwd'] === 'string' ? input['cwd'] : process.cwd(), 'rev-parse', '--show-toplevel');
    if (top === null)
        return;
    const root = top.trim();
    const list = path.join(root, PROMISES);
    if (!fs.lstatSync(list, { throwIfNoEntry: false })?.isFile() || !/^\s*[-*]\s+\S/m.test(fs.readFileSync(list, 'utf8')))
        return;
    const now = fingerprint(root);
    const file = stateFile(root);
    if (now === null || file === null)
        return;
    const before = fs.existsSync(file) ? parseJson(fs.readFileSync(file, 'utf8')) : null;
    if (isRecord(before) && before['asked'] === now)
        return;
    fs.writeFileSync(file, `${JSON.stringify({ asked: now })}\n`);
    process.stdout.write(JSON.stringify({ decision: 'block', reason: REASON }));
}
try {
    main();
}
catch { /* silent on purpose, see the top of the file */ }
