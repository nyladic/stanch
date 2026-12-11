// Findings store (spec 0.2 R1 items 2-4). A JSON state file plus an append-only event log, behind this
// interface so SQLite can replace it later (node:sqlite needs Node 22.5; Stanch supports 20).
// dir is the project directory; files live in <dir>/.stanch/ (0700): state.json, events.jsonl (0600), state.lock.
import fs from 'node:fs';
import { readEnv } from '../env.js';
import path from 'node:path';
import crypto from 'node:crypto';
import { maskSecrets } from '../secret.js';
import { FILES, MODES } from '../config.js';
import { stateDir } from '../state-dir.js';
import { ERROR_CODES, StanchError } from '../errors.js';
import { appendPrivate, assertStanchTree, NOFOLLOW, privateDir, readJsonFile, writeAtomic } from '../fsutil.js';
import { normalizePath } from '../paths.js';
import { parseStoreState } from '../parse.js';
import { asText, collapse, errorMessage, ownGet } from '../text.js';
import { SCHEMA, STATUSES, KEPT_RUNS, KEY_HASH_LENGTH, TITLE_MAX_LENGTH, DETAIL_MAX_LENGTH, MAX_LOCK_ATTEMPTS, CRASH_ENV } from '../config.js';
import { INDEX_ID_DIGITS, INDEX_EVIDENCE_MAX_LENGTH, REPORT_SEVERITY_RANK } from '../config.js';
/** The moves a finding may make between statuses. The type forces every status to be listed. */
const NEXT = {
    open: ['in_progress', 'fixed', 'wont_fix', 'rotated_by_user', 'gone'],
    in_progress: ['open', 'fixed', 'unverified', 'failed', 'wont_fix', 'gone'],
    fixed: ['verified', 'unverified', 'failed', 'open', 'gone'],
    verified: ['open', 'gone'],
    unverified: ['open', 'fixed', 'verified', 'in_progress', 'wont_fix', 'gone'],
    failed: ['open', 'in_progress', 'wont_fix', 'gone'],
    wont_fix: ['open', 'gone'],
    rotated_by_user: ['open', 'gone'],
    gone: ['open'],
};
const STALE_TEMP_FILE = /^state\.json\.\d+\.tmp$/;
const SECRET_CHECK_PREFIX = 'secrets.';
const KEY_VERSION = '1';
// Migration hook: INDEX_MIGRATIONS.get(n) upgrades a state of schema n to n+1.
const INDEX_MIGRATIONS = new Map();
export function migrate(state) {
    if (state.schema > SCHEMA)
        throw new StanchError(ERROR_CODES.stateTooNew, `state.json has schema ${state.schema}, which is newer than this Stanch reads (${SCHEMA}).`, 'Update Stanch, then run the command again.');
    let current = state;
    while (current.schema < SCHEMA) {
        const upgrade = INDEX_MIGRATIONS.get(current.schema);
        if (upgrade === undefined)
            throw new StanchError(ERROR_CODES.stateUnreadable, `state.json is schema ${current.schema}, which this Stanch cannot upgrade. Delete the state.json in the Stanch state folder (see docs/reference.md) and run /stanch:check again.`);
        current = upgrade(current);
    }
    return current;
}
const crash = (point) => { if (readEnv(CRASH_ENV) === point)
    process.kill(process.pid, 'SIGKILL'); };
const sha = (text) => crypto.createHash('sha256').update(text).digest('hex').slice(0, KEY_HASH_LENGTH);
const formatId = (n) => `S-${String(n).padStart(INDEX_ID_DIGITS, '0')}`;
const isErrno = (error) => error instanceof Error && 'code' in error;
const errnoCode = (error) => (isErrno(error) ? error.code : undefined);
const isAlive = (pid) => {
    try {
        process.kill(pid, 0);
        return true;
    }
    catch (error) {
        return errnoCode(error) === 'EPERM';
    }
};
/** One normal form: an empty anchor is an absent one. A raw finding falls back to its own evidence; a merged entry (it carries evidences) never does, because its evidence is the lead's and its anchor is the identity member's. */
const ownAnchorOf = (input) => (input.anchor === '' ? undefined : input.anchor) ?? (input.evidences === undefined ? input.evidence ?? '' : '');
export function canonicalBase(input, version = KEY_VERSION) {
    const anchor = collapse(maskSecrets(ownAnchorOf(input)));
    return `v1|${input.check}|${version}|${maskSecrets(asText(input.resource))}|${sha(anchor)}`;
}
function createJournal(eventsFile) {
    const event = (body) => {
        appendPrivate(eventsFile, JSON.stringify({ t: new Date().toISOString(), ...body }) + '\n');
    };
    const move = (record, to, why, by = 'system') => {
        event({ id: record.id, type: 'status', from: record.status, to, why, by });
        record.status = to;
    };
    return { event, move };
}
const busyLock = (dir, pid) => new StanchError(ERROR_CODES.storeLocked, `Another Stanch process (pid ${pid}) is writing ${dir}.`, 'Wait for it to finish, then run the command again.');
function createLockFile(lockFile) {
    try {
        const fd = fs.openSync(lockFile, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | NOFOLLOW, MODES.file);
        fs.writeSync(fd, String(process.pid));
        fs.closeSync(fd);
        return true;
    }
    catch (error) {
        if (errnoCode(error) === 'EEXIST')
            return false;
        throw error;
    }
}
/** Take the lock, or remove one left by a process that is gone. */
function acquireLock(dir, lockFile) {
    for (let attempt = 0;; attempt++) {
        if (createLockFile(lockFile))
            return;
        const holder = Number(fs.readFileSync(lockFile, 'utf8'));
        const holderAlive = holder > 0 && isAlive(holder);
        if (holderAlive && attempt === 0)
            throw busyLock(dir, holder);
        if (attempt > MAX_LOCK_ATTEMPTS)
            throw new StanchError(ERROR_CODES.storeLocked, `Stanch could not take the lock ${lockFile}.`);
        if (holderAlive)
            throw busyLock(dir, holder);
        try {
            fs.unlinkSync(lockFile);
        }
        catch { /* another process removed it first */ }
    }
}
function loadState(stateFile) {
    try {
        return migrate(parseStoreState(readJsonFile(stateFile)));
    }
    catch (error) {
        if (errnoCode(error) !== 'ENOENT') {
            const code = error instanceof StanchError ? error.code : ERROR_CODES.stateUnreadable;
            throw new StanchError(code, `Stanch could not read ${stateFile}. ${errorMessage(error)}`);
        }
        return { schema: SCHEMA, nextId: 1, findings: {}, runs: [] };
    }
}
/** A crash between writing and renaming leaves a temp file behind. */
function removeStaleTemps(dir) {
    for (const name of fs.readdirSync(dir)) {
        if (!STALE_TEMP_FILE.test(name))
            continue;
        try {
            fs.unlinkSync(path.join(dir, name));
        }
        catch { /* already gone */ }
    }
}
/** Check that `id` may move to `status`, record it in the journal and apply it. The caller saves. */
function changeStatus({ state, journal }, id, status, detail) {
    const record = ownGet(state.findings, id);
    if (!record)
        throw new StanchError(ERROR_CODES.unknownFinding, `There is no finding ${id}.`);
    if (!STATUSES.includes(status))
        throw new StanchError(ERROR_CODES.invalidInput, `unknown status ${status}`);
    if (!NEXT[record.status].some((allowed) => allowed === status))
        throw new StanchError(ERROR_CODES.illegalTransition, `illegal transition ${record.status} -> ${status} for ${id}`);
    if (status === 'rotated_by_user' && !(record.check ?? '').startsWith(SECRET_CHECK_PREFIX))
        throw new StanchError(ERROR_CODES.illegalTransition, `rotated_by_user is only for secrets, ${id} is ${record.check}`);
    journal.event({ id, type: 'status', from: record.status, to: status, why: maskSecrets(detail).slice(0, DETAIL_MAX_LENGTH), by: 'user' });
    record.status = status;
    return record;
}
const coveredPaths = (coverage) => new Set((Array.isArray(coverage) ? coverage : coverage.files ?? []).map(normalizePath));
const view = (record) => ({ ...record });
const listFindings = (state, status) => Object.values(state.findings).filter((record) => !status || record.status === status).map(view).sort((a, b) => a.n - b.n);
const rankOf = (record) => (record.severity === undefined ? 0 : REPORT_SEVERITY_RANK[record.severity]);
/** Take the store's write lock and give back the function that releases it. Releasing twice is harmless. */
function takeLock(stanchDir, lockFile) {
    privateDir(stanchDir);
    acquireLock(stanchDir, lockFile);
    let held = true;
    const release = () => {
        if (!held)
            return;
        held = false;
        try {
            fs.unlinkSync(lockFile);
        }
        catch { /* already gone */ }
    };
    return { release, isHeld: () => held };
}
/** Load state.json; a failed load must not leave the lock held. */
function loadOrRelease(stateFile, release) {
    try {
        return loadState(stateFile);
    }
    catch (error) {
        release();
        throw error;
    }
}
/**
 * Open the store. `syncRun(runInfo, findings, coverage)` takes runInfo {complete, fingerprint?, head?, renames?: {old: new},
 * exists?: (path) => boolean, checkVersions?} and coverage {files: [...]} (the files the run read) or an array of them.
 */
export function open(dir, { readonly = false } = {}) {
    assertStanchTree(dir);
    const stanchDir = stateDir(dir);
    const stateFile = path.join(stanchDir, FILES.state);
    const lockFile = path.join(stanchDir, FILES.lock);
    const journal = createJournal(path.join(stanchDir, FILES.events));
    const { release, isHeld } = readonly ? { release: () => undefined, isHeld: () => false } : takeLock(stanchDir, lockFile);
    const state = loadOrRelease(stateFile, release);
    if (!readonly)
        removeStaleTemps(stanchDir);
    const requireWritable = () => {
        if (readonly || !isHeld())
            throw new StanchError(ERROR_CODES.storeClosed, 'store is read-only or closed');
    };
    const save = () => { writeAtomic(stateFile, JSON.stringify(state, null, 1), () => { crash('before-rename'); }); };
    const list = (filter = {}) => listFindings(state, filter.status);
    return {
        get: (id) => { const record = ownGet(state.findings, id); return record === undefined ? null : view(record); },
        list,
        lastRun: () => state.runs[state.runs.length - 1] ?? null,
        next: () => list({ status: 'open' }).sort((a, b) => rankOf(b) - rankOf(a) || a.n - b.n)[0] ?? null,
        syncRun(runInfo = {}, findings = [], coverage = {}) {
            requireWritable();
            const result = syncFindings({ state, journal, dir, runInfo, findings, covered: coveredPaths(coverage) });
            save();
            return result;
        },
        setStatus(id, status, detail = '') {
            requireWritable();
            const record = changeStatus({ state, journal }, id, status, detail);
            save();
            return view(record);
        },
        claim() { throw new StanchError(ERROR_CODES.notImplemented, 'claim is not implemented until phase B (the fix loop)'); },
        close: release,
    };
}
function syncFindings(input) {
    const { runInfo, findings } = input;
    const conclusive = runInfo.complete === true;
    const result = { added: [], kept: [], gone: [], reappeared: [], moved: [], inconclusive: !conclusive, ids: findings.map(() => null) };
    const context = { ...input, records: Object.values(input.state.findings), matched: new Set(), result, at: () => runInfo.at ?? new Date().toISOString() };
    const unmatched = matchAtSamePath(context, numberOccurrences(findings, runInfo));
    const fresh = matchMovedFiles(context, unmatched);
    addRecords(context, fresh);
    retireUnseen(context, conclusive);
    recordRun(context, conclusive);
    return result;
}
/** One normal form: an absent and an empty check version are the same (spec section 11, rule 3), shared with mergeFindings. */
function presentVersion(version) {
    return version === '' ? undefined : version;
}
/** Keys with occurrence numbers: identical repeats in one file are told apart by file and line order. */
function numberOccurrences(findings, runInfo) {
    const items = findings.map((finding, index) => ({
        finding, index, file: normalizePath(finding.file), line: finding.line,
        base: canonicalBase(finding, presentVersion(finding.check_version) ?? runInfo.checkVersions?.[finding.check] ?? KEY_VERSION), occurrence: 0, key: '',
    }));
    const seen = new Map();
    const inOrder = [...items].sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line || a.index - b.index));
    for (const item of inOrder) {
        const countKey = `${item.base}|${item.file}`;
        item.occurrence = (seen.get(countKey) ?? 0) + 1;
        seen.set(countKey, item.occurrence);
        item.key = `${item.base}|${item.occurrence}`;
    }
    return items;
}
function applyItem(context, item, record) {
    const { finding } = item;
    record.file = item.file;
    record.line = finding.line;
    record.severity = finding.severity;
    record.confidence = finding.confidence;
    record.class = finding.class;
    record.check = finding.check;
    record.resource = maskSecrets(asText(finding.resource));
    record.title = maskSecrets(collapse(finding.title)).slice(0, TITLE_MAX_LENGTH);
    record.evidence = maskSecrets(collapse(finding.evidences?.[0] ?? finding.evidence)).slice(0, INDEX_EVIDENCE_MAX_LENGTH);
    record.lastSeen = context.at();
    delete record.flags;
    context.matched.add(record.id);
    context.result.ids[item.index] = record.id;
}
function keepRecord(context, record, item) {
    if (record.status === 'gone') {
        context.journal.move(record, 'open', 'seen again');
        context.result.reappeared.push(record.id);
    }
    else
        context.result.kept.push(record.id);
    applyItem(context, item, record);
}
/** A: the same key at the same path keeps its id. Returns the items that matched no record. */
function matchAtSamePath(context, items) {
    const unmatched = [];
    for (const item of items) {
        const record = context.records.find((candidate) => !context.matched.has(candidate.id) && candidate.file === item.file && (candidate.key === item.key || candidate.key === `${item.key}|@${item.file}`));
        if (record)
            keepRecord(context, record, item);
        else
            unmatched.push(item);
    }
    return unmatched;
}
/**
 * B: a key seen at a new path. The id moves only if exactly one finding and one record share the key
 * and the old path is a git rename or no longer exists. Otherwise: new ids, old record flagged "moved?".
 * Returns the items that need new records.
 */
function matchMovedFiles(context, items) {
    const renames = context.runInfo.renames ?? {};
    const exists = context.runInfo.exists ?? ((relative) => fs.existsSync(path.join(context.dir, relative)));
    const groups = new Map();
    for (const item of items)
        groups.set(item.key, [...(groups.get(item.key) ?? []), item]);
    const fresh = [];
    for (const [key, group] of groups) {
        const olds = context.records.filter((candidate) => !context.matched.has(candidate.id) && candidate.key === key);
        const [old] = olds;
        const [first] = group;
        const oldFile = old?.file ?? '';
        if (old && first && group.length === 1 && olds.length === 1 && (ownGet(renames, oldFile) === first.file || !exists(oldFile))) {
            context.journal.event({ id: old.id, type: 'moved', from: old.file, to: first.file, why: ownGet(renames, oldFile) === first.file ? 'git rename' : 'old file gone' });
            keepRecord(context, old, first);
            context.result.moved.push(old.id);
        }
        else {
            for (const record of olds)
                record.flags = ['moved?'];
            fresh.push(...group);
        }
    }
    return fresh;
}
/** C: new records. A key already taken by another record gets the path appended so keys stay unique. */
function addRecords(context, items) {
    const { state, journal, result } = context;
    for (const item of items) {
        const taken = Object.values(state.findings).some((record) => record.key === item.key);
        const n = state.nextId++;
        const record = { id: formatId(n), n, key: taken ? `${item.key}|@${item.file}` : item.key, status: 'open', firstSeen: context.at() };
        state.findings[record.id] = record;
        applyItem(context, item, record);
        journal.event({ id: record.id, type: 'added', status: 'open' });
        result.added.push(record.id);
    }
}
/** D: not seen. Gone only on a complete run whose coverage includes the file. */
function retireUnseen(context, conclusive) {
    for (const record of context.records) {
        if (context.matched.has(record.id) || record.status === 'gone')
            continue;
        if (conclusive && context.covered.has(record.file ?? '') && !context.runInfo.keepOpen?.has(record.id)) {
            context.journal.move(record, 'gone', 'absent from a complete run');
            context.result.gone.push(record.id);
        }
        else
            context.result.kept.push(record.id);
    }
}
function recordRun(context, conclusive) {
    const { runInfo, result, state } = context;
    const run = { at: context.at(), complete: conclusive, fingerprint: runInfo.fingerprint ?? null, head: runInfo.head ?? null, added: result.added.length, kept: result.kept.length, gone: result.gone.length };
    state.runs.push(run);
    state.runs = state.runs.slice(-KEPT_RUNS);
    context.journal.event({ type: 'run', ...run, inconclusive: !conclusive });
}
