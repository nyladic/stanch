// One gate run's private workspace, and the only place the gate starts a program. Every program gets its own process group, a
// clean environment, a time limit and an output limit, and whatever it leaves running is stopped.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { distrust, findTool, trustedPath } from '../exec.js';
import { canonicalPath } from '../paths.js';
import { inside } from '../state-dir.js';
const MAX_OUTPUT_BYTES = 8_000_000;
const KILL_AFTER_MS = 3000;
/** How long a program's last children may take to end by themselves after it exits. */
const SETTLE_MS = 500;
const POLL_MS = 25;
export class Interrupted extends Error {
}
/** Something the gate started is still running, so nothing it found may be recorded. */
export class CleanupFailed extends Error {
}
const pause = (ms) => new Promise((done) => { setTimeout(done, ms); });
const sha256 = (file) => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
/** Signal a whole process group. False when no process of it is left. */
function signalGroup(pid, signal) {
    try {
        process.kill(-pid, signal);
        return true;
    }
    catch (cause) {
        return cause instanceof Error && 'code' in cause && cause.code === 'EPERM';
    }
}
/**
 * The processes of this group that have ended and that nobody has collected, or null when one still runs or none could be
 * seen. A process that has ended stays listed until its parent collects it, and in a container there may be nobody to do that.
 */
function endedOnly(pid) {
    let names;
    try {
        names = fs.readdirSync('/proc').filter((name) => /^\d+$/.test(name));
    }
    catch {
        return null;
    }
    const ended = [];
    for (const name of names) {
        let stat;
        // One that went away since the list was made may have been of this group and have started another, so this look proves nothing.
        try {
            stat = fs.readFileSync(`/proc/${name}/stat`, 'utf8');
        }
        catch {
            return null;
        }
        // The second field is the program's name in brackets and may hold anything, so the rest starts after the last bracket.
        const [state, , group] = stat.slice(stat.lastIndexOf(')') + 2).split(' ');
        if (Number(group) !== pid)
            continue;
        if (state !== 'Z' && state !== 'X')
            return null;
        ended.push(name);
    }
    return ended.length === 0 ? null : ended.join(' ');
}
/**
 * Wait for a group to end. The system's own answer that the group is gone is final. A look through the process list is not,
 * because a process can start a new one while the list is read. So the same ended processes must show twice in a row, with
 * nothing gone in between. Whatever ran when the second list was made is in it, and an ended process starts nothing.
 */
async function groupEnds(pid, within) {
    let before = null;
    for (let waited = 0; signalGroup(pid, 0); waited += POLL_MS) {
        const ended = endedOnly(pid);
        if (ended !== null && ended === before)
            return true;
        before = ended;
        if (waited >= within)
            return false;
        await pause(POLL_MS);
    }
    return true;
}
/** End a group: ask, then force. Returns whether nothing of it is left. */
async function stopGroup(pid) {
    signalGroup(pid, 'SIGTERM');
    if (await groupEnds(pid, KILL_AFTER_MS))
        return true;
    signalGroup(pid, 'SIGKILL');
    return groupEnds(pid, KILL_AFTER_MS);
}
/** Remove a tree, also when a tool made parts of it read-only. */
function removeTree(dir) {
    const unlock = (at) => {
        fs.chmodSync(at, 0o700);
        for (const entry of fs.readdirSync(at, { withFileTypes: true }))
            if (entry.isDirectory())
                unlock(path.join(at, entry.name));
    };
    try {
        fs.rmSync(dir, { recursive: true, force: true });
    }
    catch {
        unlock(dir);
        fs.rmSync(dir, { recursive: true, force: true });
    }
}
export class Session {
    scratch;
    roots;
    searchPath;
    extraEnv;
    /** Ends the program that runs now. */
    stopLive = null;
    stopped = false;
    runs = 0;
    onSignal = () => { this.stopped = true; this.stopLive?.('was interrupted'); };
    /** `roots` hold repository content, so no program is taken from them. The scratch folder is one of them too. */
    constructor(roots, extraEnv) {
        this.scratch = canonicalPath(fs.mkdtempSync(path.join(os.tmpdir(), 'sg-')));
        this.roots = distrust(...roots, this.scratch);
        this.searchPath = trustedPath(this.roots);
        this.extraEnv = extraEnv;
        for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP'])
            process.on(signal, this.onSignal);
    }
    /** A fresh folder in the scratch space. */
    folder(name) {
        const dir = path.join(this.scratch, name);
        fs.mkdirSync(dir, { mode: 0o700 });
        return dir;
    }
    environment() {
        this.runs += 1;
        const temp = this.folder(`t${this.runs}`);
        return { ...this.extraEnv, PATH: this.searchPath, HOME: this.folder(`h${this.runs}`), TMPDIR: temp, TEMP: temp, TMP: temp, LANG: 'C.UTF-8', LC_ALL: 'C.UTF-8', GIT_TERMINAL_PROMPT: '0', GIT_CONFIG_NOSYSTEM: '1', GIT_NO_LAZY_FETCH: '1' };
    }
    locate(name) {
        const found = findTool(name, this.roots, { pathEnv: this.searchPath });
        if (found === null)
            return null;
        let real;
        try {
            real = canonicalPath(found);
        }
        catch {
            return null;
        }
        return this.roots.some((root) => inside(real, root)) || !fs.statSync(real).isFile() ? null : { file: found, sha256: sha256(real) };
    }
    /** Run a program to its end. Throws `Interrupted` when the user stopped the gate. */
    async run(command, cwd, timeoutSeconds) {
        if (this.stopped)
            throw new Interrupted();
        const [name = '', ...args] = command;
        const started = Date.now();
        const program = this.locate(name);
        const ran = (ended, output = '', stdout = '') => ({ ended, output, stdout, seconds: Math.round((Date.now() - started) / 100) / 10, program });
        if (program === null)
            return ran({ kind: 'broken', why: `could not start, because ${name} was not found` });
        const child = spawn(program.file, args, { cwd, env: this.environment(), detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
        const chunks = [];
        let size = 0;
        const cut = { why: null };
        const { pid } = child;
        // A program that cannot be ended would keep the gate waiting for ever, so the wait ends when stopping it has failed.
        let giveUp = () => undefined;
        const end = (why) => {
            if (cut.why !== null || pid === undefined)
                return;
            cut.why = why;
            void stopGroup(pid).then((ended) => { if (!ended)
                giveUp(); });
        };
        this.stopLive = end;
        const take = (from) => (data) => {
            size += data.length;
            if (size > MAX_OUTPUT_BYTES) {
                chunks.length = 0;
                end(`printed more than ${MAX_OUTPUT_BYTES / 1_000_000} MB`);
            }
            else if (cut.why === null)
                chunks.push({ from, data });
        };
        child.stdout.on('data', take('stdout'));
        child.stderr.on('data', take('stderr'));
        const timer = setTimeout(() => { end(`did not finish in ${timeoutSeconds} seconds`); }, timeoutSeconds * 1000);
        const closed = new Promise((done) => { child.once('close', () => { done(); }); });
        const exit = await new Promise((done) => {
            giveUp = () => { done({ code: null, signal: null }); };
            child.once('error', (error) => { done({ code: null, signal: null, error: error.message }); });
            child.once('exit', (code, signal) => { done({ code, signal }); });
        });
        clearTimeout(timer);
        let leftBehind = false;
        if (pid !== undefined && !(await groupEnds(pid, SETTLE_MS))) {
            leftBehind = cut.why === null;
            if (!(await stopGroup(pid)))
                throw new CleanupFailed(`${name} could not be stopped.`);
        }
        // A process that left the group may still hold the pipes, so the end of output is not waited for without a limit.
        await Promise.race([closed, pause(SETTLE_MS)]);
        child.stdout.destroy();
        child.stderr.destroy();
        this.stopLive = null;
        if (this.isStopped())
            throw new Interrupted();
        const textOf = (from) => Buffer.concat(chunks.filter((chunk) => chunk.from === from).map((chunk) => chunk.data)).toString('utf8');
        // One stream after the other. Mixed as they came, a line of one could split a key printed on the other, and hide it from the masker.
        const output = [textOf('stdout'), textOf('stderr')].filter(Boolean).join('\n');
        if (exit.error !== undefined)
            return ran({ kind: 'broken', why: 'could not start' }, output);
        if (cut.why !== null)
            return ran({ kind: 'broken', why: cut.why }, output);
        if (leftBehind)
            return ran({ kind: 'broken', why: 'left processes running' }, output);
        if (exit.code === null)
            return ran({ kind: 'broken', why: `was stopped by ${exit.signal ?? 'a signal'}` }, output);
        return ran({ kind: 'exit', code: exit.code }, output, textOf('stdout'));
    }
    /** Whether a signal came while a program ran. A method, so the compiler does not assume the flag stays as it was. */
    isStopped() { return this.stopped; }
    /** Remove the scratch folder and stop listening for signals. */
    close() {
        for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP'])
            process.off(signal, this.onSignal);
        removeTree(this.scratch);
    }
}
