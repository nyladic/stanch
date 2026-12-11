// Single-finding fix flow: prepare (isolated worktree), finish (scope diff, commit, rescan), verify (fresh-context check).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { git, hasCommitIdentity, isTopLevel } from '../git.js';
import { ERROR_CODES, StanchError } from '../errors.js';
import { scan } from '../scan.js';
import { Masker } from '../mask.js';
import { secretLabels } from '../secret.js';
import { closestIds, isSafeId } from '../ids.js';
import { asText, collapse } from '../text.js';
import { canonicalPath, isSamePath } from '../paths.js';
import { readMaskedValue, sweepStanch } from '../envelope.js';
import { privateDir, harden, readJsonFile, writeJsonFile } from '../fsutil.js';
import { open as openStore } from '../store/index.js';
import { buildScope, checkPath, existsAtBase, normRel, readScope, symlinkOnPath } from './scope.js';
import { stateDir } from '../state-dir.js';
import { parseBaseline, parseFixResult, parseFixScope, parseVerifyEnvelope } from '../parse.js';
import { FIX_DIR, FIX_FILES, WORKTREES_DIR, GIT_TIMEOUT_MS, LIMITS, CHECK_IDS } from '../config.js';
const BRANCH_PREFIX = 'stanch/fix-';
const VERIFY_ENVELOPE_VERSION = '0.1';
const SERIOUS_SEVERITIES = ['critical', 'high'];
const PRIVATE_KEY_LINE = /-----BEGIN [A-Z ]*PRIVATE KEY-----/;
const SUGGESTION_SEPARATOR = ', ';
const KEY = (finding) => [finding.check, finding.resource, finding.file].join('\0');
const mask = (value) => new Masker().text(asText(value));
const run = (cwd, args) => git(cwd, args, { timeout: GIT_TIMEOUT_MS });
const fail = (message, extra = {}) => ({ ok: false, message, ...extra });
const fixFile = (worktree, name) => path.join(worktree, FIX_DIR, name);
/** Open the real findings store. Tests inject a fake through the `store` option instead. */
export const loadStore = (dir) => openStore(dir);
export const worktreePath = (dir, id) => {
    const root = canonicalPath(dir);
    return path.join(path.dirname(root), WORKTREES_DIR, `${path.basename(root)}-${id}`);
};
async function unknownId(store, id) {
    let open = [];
    try {
        open = (await store.list({ status: 'open' })).map((record) => record.id);
    }
    catch { /* a store without list shows no suggestions */ }
    const near = closestIds(id, open);
    return `There is no finding ${mask(id)}.${near.length ? ` Open ids are ${near.join(SUGGESTION_SEPARATOR)}.` : ''}`;
}
const closeStore = async (store, own) => { if (own)
    await store.close?.(); };
const recordFile = (projectDir, id) => path.join(stateDir(projectDir), `fix-${crypto.createHash('sha256').update(id).digest('hex').slice(0, 16)}.json`);
function readRecord(projectDir, id) {
    try {
        const raw = readJsonFile(recordFile(projectDir, id));
        if (typeof raw !== 'object' || raw === null)
            return null;
        const rec = new Map(Object.entries(raw));
        const worktree = rec.get('worktree');
        const run = rec.get('run');
        const result = rec.get('result');
        const baseline = rec.get('baseline');
        if (rec.get('id') !== id || typeof worktree !== 'string')
            return null;
        return { id, worktree, scope: parseFixScope(rec.get('scope')), ...(baseline !== undefined ? { baseline: parseBaseline(baseline) } : {}), ...(result !== undefined ? { result: parseFixResult(result) } : {}), ...(typeof run === 'string' ? { run } : {}) };
    }
    catch {
        return null;
    }
}
function writeRecord(projectDir, record) { writeJsonFile(recordFile(projectDir, record.id), record); }
/** dir may be the project or its fix worktree. The fix is found only through the trusted record of the project it names, never from files in the worktree. */
function findFix(dir, id) {
    const resolved = path.resolve(dir);
    let project = resolved;
    let worktree = worktreePath(resolved, id);
    if (fs.existsSync(fixFile(resolved, FIX_FILES.scope))) {
        try {
            project = readScope(resolved).projectDir;
            worktree = resolved;
        }
        catch {
            return null;
        }
    }
    const record = readRecord(project, id);
    if (!record || canonicalPath(record.worktree) !== canonicalPath(worktree))
        return null;
    return { worktree, scope: record.scope, record };
}
/**
 * `.stanch-fix/scope.json` is written by the repository's own worktree, so its `projectDir` is untrusted. It is accepted only
 * when it names the folder this command was started for (or, for a command started inside the worktree, the folder whose
 * prepared worktree this is). Null when it does, else the reason. Every use of `scope.projectDir` goes through this first.
 */
export function scopeProjectProblem(dir, worktree, scope, id) {
    try {
        const project = canonicalPath(scope.projectDir);
        if (scope.id !== id)
            return `its scope is for ${mask(scope.id)}`;
        if (!isSamePath(canonicalPath(worktreePath(project, id)), canonicalPath(worktree)))
            return 'its scope names a project folder that does not own it';
        if (path.resolve(dir) !== path.resolve(worktree) && !isSamePath(project, canonicalPath(dir)))
            return 'its scope names another project folder than the one you are in';
        return null;
    }
    catch {
        return 'its scope names a project folder that does not exist';
    }
}
export function rotationSteps(finding) {
    return [
        `${finding.id} is a secret (${mask(finding.title)}). Stanch never edits secrets, so it will not change code for this one.`,
        `It is at ${finding.file}:${finding.line}, where Stanch saw ${mask(finding.evidence)}`,
        'Do these steps yourself.',
        '1. Create a new key in the provider dashboard and revoke the old one first if you think it was used.',
        '2. Put the new key in your host environment variables (never in the repo) and redeploy.',
        '3. Remove the old value from the code, and from git history if it was committed.',
        '4. Mark it done in Stanch, with the status rotated_by_user. Until you do, it stays open.',
    ].join('\n');
}
/** The repository must be a clean git root with a commit, and the finding's file must have no unsaved work. */
function inspectRepository(root, finding) {
    if (!isTopLevel(root))
        return fail('A fix needs the root folder of a git repository.');
    const head = run(root, ['rev-parse', '--verify', 'HEAD']);
    if (head.status !== 0)
        return fail('The repository has no commits yet, so there is no clean base to fix on.');
    const file = normRel(finding.file);
    const dirty = run(root, ['status', '--porcelain', '-uall', '--', file]).stdout.trim();
    if (dirty)
        return fail(`${file} has uncommitted changes in your working tree. Commit or stash them first. Stanch will not fix on top of unsaved work.`, { refused: 'dirty' });
    return { ok: true, base: head.stdout.trim(), file };
}
/** Refuse when the fix's worktree folder or branch is already taken. */
function findLeftovers(root, worktree, branch) {
    if (fs.existsSync(worktree))
        return fail(`${worktree} already exists. Review it, or delete it with git worktree remove, then try again.`);
    if (run(root, ['rev-parse', '--verify', '--quiet', `refs/heads/${branch}`]).status === 0)
        return fail(`The branch ${branch} already exists. Review it or delete it, then try again.`);
    return null;
}
/** Scan the clean base and keep the result with the scope, so finish can tell what the fix changed. */
function writeFixState(worktree, scope, scanFn) {
    const baseScan = scanFn(worktree, { audit: false, history: false }).scan;
    privateDir(path.join(worktree, FIX_DIR));
    writeJsonFile(fixFile(worktree, FIX_FILES.scope), scope);
    // Keep the scan's status and coverage with its findings: the finding's check must have completed here too.
    const baseline = {
        status: baseScan.status, checked: baseScan.checked, notRun: baseScan.notRun.map((entry) => entry.check),
        findings: baseScan.findings.map((found) => ({ key: KEY(found), check: found.check, severity: found.severity })),
    };
    writeJsonFile(fixFile(worktree, FIX_FILES.baseline), baseline); // a copy for people: it is never read back
    harden(path.join(worktree, FIX_DIR));
    return baseline;
}
async function prepareFinding(store, dir, id, scanFn) {
    const finding = await store.get(id);
    if (!finding)
        return fail(await unknownId(store, id));
    if (finding.class === 'secrets' || asText(finding.check).startsWith('secrets.'))
        return fail(rotationSteps(finding), { refused: 'secret' });
    const root = path.resolve(dir);
    const ready = inspectRepository(root, finding);
    if (!ready.ok)
        return ready;
    const branch = `${BRANCH_PREFIX}${id}`;
    const scope = buildScope({ id, finding, base: ready.base, branch, projectDir: root });
    const protectedPath = checkPath(scope, ready.file, true);
    if (!protectedPath.ok)
        return fail(`${id} names ${ready.file}, which a fix may never edit (${protectedPath.reason}). It needs a human.`, { refused: 'protected' });
    const worktree = worktreePath(root, id);
    const leftover = findLeftovers(root, worktree, branch);
    if (leftover)
        return leftover;
    fs.mkdirSync(path.dirname(worktree), { recursive: true });
    const added = run(root, ['worktree', 'add', '-b', branch, worktree, ready.base]);
    if (added.status !== 0)
        return fail(`Git could not add the worktree. ${added.stderr.slice(0, LIMITS.gitError)}`);
    const baseline = writeFixState(worktree, scope, scanFn);
    writeRecord(root, { id, worktree: canonicalPath(worktree), scope, baseline });
    await store.setStatus(id, 'in_progress', JSON.stringify({ branch, base: ready.base }));
    return { ok: true, worktree, branch, base: ready.base, scope, finding };
}
export async function prepare(dir, id, { store, scan: scanFn = scan } = {}) {
    sweepStanch(dir);
    if (!isSafeId(id))
        return fail(`${mask(id)} is not a valid finding id.`);
    const own = !store;
    const active = store ?? loadStore(dir);
    try {
        return await prepareFinding(active, dir, id, scanFn);
    }
    finally {
        await closeStore(active, own);
    }
}
function changedPaths(worktree, base) {
    const tracked = run(worktree, ['diff', '--name-only', '--no-renames', '-z', base]).stdout.split('\0').filter(Boolean);
    const untracked = run(worktree, ['ls-files', '-z', '--others', '--exclude-standard']).stdout.split('\0').filter(Boolean);
    const changed = [...tracked, ...untracked].filter((file) => !file.startsWith(`${FIX_DIR}/`));
    return [...new Set(changed)].sort();
}
/** Added lines of the staged diff that look like a credential: [{file, what}]. Values are never returned. */
export function stagedCredentials(worktree) {
    const diff = run(worktree, ['diff', '--cached', '-U0', '--no-color', '--no-ext-diff', '--no-textconv', '--no-renames']);
    const found = [];
    let file = '';
    for (const line of diff.stdout.split('\n')) {
        if (line.startsWith('+++ ')) {
            file = line.startsWith('+++ b/') ? line.slice(6) : '';
            continue;
        }
        if (!line.startsWith('+') || line.startsWith('+++'))
            continue;
        const text = line.slice(1);
        const labels = secretLabels(text);
        if (PRIVATE_KEY_LINE.test(text))
            labels.push('private key');
        const [what] = new Set(labels);
        if (what !== undefined)
            found.push({ file, what });
    }
    return found;
}
// A scan covers a check only when it says it ran it: in `checked`, not in `notRun`, and the scan finished.
const ran = (scanned, check) => scanned?.checked?.includes(check) === true;
const covers = (scanned, check) => scanned !== null && ran(scanned, check) && scanned.status === 'done' && !(scanned.notRun ?? []).some((entry) => (typeof entry === 'string' ? entry : entry.check) === check);
/** The changed paths that a fix may not touch, each with the reason in brackets when it is a symlink. */
function pathsOutsideScope(worktree, scope, changed) {
    const bad = [];
    for (const changedPath of changed) {
        const linked = symlinkOnPath(worktree, changedPath);
        const verdict = checkPath(scope, changedPath, existsAtBase(worktree, scope.base, changedPath));
        if (linked)
            bad.push(`${changedPath} (symlink)`);
        else if (!verdict.ok)
            bad.push(changedPath);
    }
    return bad;
}
/** Decide what the rescan proves. Fixed is claimed only when the check ran in both scans and the finding is gone. */
function assess(result, branch, postStatus, postNotRunChecks) {
    const { commit, requiredCheck, newHigh } = result;
    const short = commit.slice(0, 9);
    const { check } = requiredCheck;
    if (newHigh.length) {
        return {
            status: 'failed', awaiting: false,
            detail: `commit ${commit}: introduced ${newHigh.length} new critical or high finding(s): ${newHigh.join('; ')}`,
            message: `The fix brought in new serious findings (${newHigh.join(', ')}), so this attempt failed. Commit ${short} is on ${branch} for inspection only.`,
        };
    }
    if (result.aiOnly) {
        return {
            status: 'unverified', awaiting: true,
            detail: `commit ${commit}: ${check} is an AI-only check; awaiting a valid fresh AI verify file`,
            message: `Committed ${short}. ${check} is an AI-only check, so the scan cannot say it is gone. It stays unverified until the fresh AI check writes a valid verify file (.stanch/verify-${result.id}.json).`,
        };
    }
    if (!result.checkComplete) {
        const when = !result.coverage.postFixComplete ? `after the fix (scan ${postStatus}${postNotRunChecks.includes(check) ? ', the check did not run' : ''})` : 'before the fix';
        return { status: 'unverified', awaiting: false, detail: `commit ${commit}: the check ${check} did not complete ${when}`, message: `Committed ${short}, but the check ${check} did not complete ${when}, so Stanch cannot say the problem is gone. It stays unverified.` };
    }
    if (result.checkStillPresent) {
        return { status: 'unverified', awaiting: false, detail: `commit ${commit}: the finding's check still reports it`, message: `Committed ${short}, but the check ${check} still reports this finding, so it stays unverified.` };
    }
    return { status: 'fixed', awaiting: true, detail: `commit ${commit}: awaiting re-check`, message: `Committed ${short}. The check is gone and no new serious finding appeared. Awaiting re-check by a fresh-context reviewer.` };
}
/** Rescan the committed fix and compare it with the baseline taken before the fix. */
function rescan(worktree, scope, finding, commit, scanFn, recorded) {
    const required = { check: finding.check ?? '', resource: finding.resource ?? '', file: finding.file ?? '' };
    const baseline = parseBaseline(recorded); // from the trusted record: the copy in the worktree can be replaced by the repository
    const baseEntries = Array.isArray(baseline) ? baseline : baseline.findings ?? [];
    const baseKeys = new Set(baseEntries.map((entry) => entry.key));
    const baseScanned = Array.isArray(baseline) ? null : { status: baseline.status, checked: baseline.checked, notRun: baseline.notRun };
    const baseComplete = covers(baseScanned, required.check);
    const post = scanFn(worktree, { audit: false, history: false }).scan;
    const postComplete = covers(post, required.check);
    const postNotRun = post.notRun.map((entry) => entry.check);
    // An AI-only check never appears in the deterministic scan, so the scan cannot say it is gone: only a fresh AI verify envelope can.
    const aiOnly = !CHECK_IDS.includes(required.check) && !ran(baseScanned, required.check) && !ran(post, required.check);
    const still = post.findings.some((found) => found.check === finding.check && found.resource === finding.resource && found.file === finding.file);
    const newHigh = post.findings.filter((found) => SERIOUS_SEVERITIES.includes(found.severity) && !baseKeys.has(KEY(found)));
    const result = {
        id: scope.id, commit, base: scope.base, requiredCheck: required, awaiting: false, checkComplete: baseComplete && postComplete, aiOnly,
        coverage: { baselineComplete: baseComplete, postFixComplete: postComplete, postFixStatus: post.status, postFixNotRun: postNotRun },
        checkStillPresent: still, newHigh: newHigh.map((found) => `${found.check} ${found.file}`),
    };
    return { result, postStatus: post.status, postNotRun };
}
async function finishFinding(store, worktree, scope, id, scanFn, record) {
    const finding = await store.get(id);
    if (!finding)
        return fail(await unknownId(store, id));
    if (!hasCommitIdentity(worktree))
        throw new StanchError(ERROR_CODES.fixRefused, 'Stanch cannot commit the fix because git does not know who you are.', 'Set git user.name and user.email, then run fix-finish again.');
    const changed = changedPaths(worktree, scope.base);
    if (!changed.length) {
        await store.setStatus(id, 'failed', 'the fixer changed nothing');
        return fail('No change was made, so there is nothing to commit.', { status: 'failed' });
    }
    const bad = pathsOutsideScope(worktree, scope, changed);
    if (bad.length) {
        await store.setStatus(id, 'failed', `diff outside scope: ${bad.join(', ')}`);
        return fail(`The fix touches files outside its scope (${bad.join(', ')}). Nothing was committed.`, { status: 'failed', outOfScope: bad });
    }
    run(worktree, ['add', '-A', '--', '.', `:(exclude)${FIX_DIR}`]);
    // Never commit a credential: look at what is staged first, and refuse before the commit exists.
    const leaks = stagedCredentials(worktree);
    if (leaks.length) {
        run(worktree, ['reset', '-q']);
        const where = [...new Set(leaks.map((leak) => `${leak.file} (${leak.what})`))].slice(0, LIMITS.credentialFiles).join(', ');
        await store.setStatus(id, 'failed', `the fix adds a credential: ${where}`);
        return fail(`The fix adds what looks like a credential (${where}). Nothing was committed. Remove it and keep secrets in environment variables.`, { status: 'failed', credentials: leaks.map((leak) => leak.file) });
    }
    const title = collapse(mask(finding.title)).slice(0, LIMITS.commitTitle);
    const committed = run(worktree, ['-c', 'core.hooksPath=/dev/null', 'commit', '--no-verify', '--no-gpg-sign', '-q', '-m', `fix(stanch): ${id} ${title}`]);
    if (committed.status !== 0) {
        await store.setStatus(id, 'failed', 'commit failed');
        return fail(`Git could not commit the fix. ${(committed.stderr || committed.stdout).slice(0, LIMITS.gitError)}`, { status: 'failed' });
    }
    const commit = run(worktree, ['rev-parse', 'HEAD']).stdout.trim();
    const { result, postStatus, postNotRun } = rescan(worktree, scope, finding, commit, scanFn, record.baseline);
    const verdict = assess(result, scope.branch, postStatus, postNotRun);
    result.awaiting = verdict.awaiting;
    const token = crypto.randomBytes(16).toString('hex');
    writeRecord(scope.projectDir, { ...record, result, run: token });
    writeJsonFile(fixFile(worktree, FIX_FILES.result), result); // a copy for people: it is never read back
    harden(path.join(worktree, FIX_DIR));
    await store.setStatus(id, verdict.status, verdict.detail);
    return { run: token, ok: verdict.status === 'fixed', awaiting: result.awaiting, status: verdict.status, commit, check: result.requiredCheck.check, branch: scope.branch, message: verdict.message, changed };
}
export async function finish(dir, id, { store, scan: scanFn = scan } = {}) {
    sweepStanch(dir);
    const found = findFix(dir, id);
    if (!found)
        return fail(`There is no fix worktree for ${id}. Run fix-prepare first.`);
    const { worktree, scope, record } = found;
    const refused = scopeProjectProblem(dir, worktree, scope, id);
    if (refused !== null)
        return fail(`${worktree} was not used, because ${refused}. Stanch stopped without reading or writing there.`);
    if (record.baseline === undefined)
        return fail(`No baseline was recorded for ${id}. Run fix-prepare again.`);
    // A verify file already there was not written by this fix's fresh check (a repo can ship one), so it is never read.
    fs.rmSync(verifyFile(scope.projectDir, id), { force: true });
    const own = !store;
    const active = store ?? loadStore(scope.projectDir);
    try {
        return await finishFinding(active, worktree, scope, id, scanFn, record);
    }
    finally {
        await closeStore(active, own);
    }
}
/** Path of the fresh-check subagent's output for a finding: <project>/.stanch/verify-<id>.json (outside the fix worktree, so the write guard does not apply to it). */
export const verifyFile = (projectDir, id) => path.join(projectDir, '.stanch', `verify-${id}.json`);
/** What the fresh check's answer proves about the fix that fix-finish recorded. Only an `absent` answer with evidence verifies. */
function judgeEnvelope(data, id, recorded, run) {
    const envelope = parseVerifyEnvelope(data);
    const unverified = (why, settle = false) => ({ kind: 'unverified', why, settle });
    if (envelope?.stanch !== VERIFY_ENVELOPE_VERSION || envelope.kind !== 'verify' || envelope.id !== id)
        return unverified('the fresh check result file is not a Stanch verify envelope for this finding');
    // A repository can ship a verify file that names the right commit and check. Only the fresh check was given the run token fix-finish made.
    if (run === undefined || envelope.run !== run)
        return unverified('the fresh check result does not carry the run token fix-finish printed, so it is not known to come from the fresh check');
    if (envelope.commit !== recorded.commit)
        return unverified(`the fresh check is stale, naming commit ${envelope.commit.slice(0, 9)} when the fix is ${recorded.commit.slice(0, 9)}`);
    if (envelope.check !== recorded.requiredCheck.check)
        return unverified(`the fresh check answered for ${mask(envelope.check)}, not for ${recorded.requiredCheck.check}`);
    if (envelope.result === 'present')
        return unverified(`the fresh check says the problem is still present at commit ${recorded.commit}`, true);
    if (envelope.result !== 'absent')
        return unverified('the fresh check gave no clear absent or present');
    const evidence = collapse(mask(envelope.evidence)).slice(0, LIMITS.evidence);
    if (!evidence)
        return unverified('the fresh check said absent with no evidence line, which is treated as partial');
    return { kind: 'absent', evidence };
}
async function verifyFinding(store, worktree, scope, id, record) {
    const recorded = record.result ?? null;
    const unverified = async (why) => { await store.setStatus(id, 'unverified', why); return fail(`The fix is unverified, because ${why}.`, { status: 'unverified' }); };
    const settle = (result) => { result.awaiting = false; writeRecord(scope.projectDir, { ...record, result }); writeJsonFile(fixFile(worktree, FIX_FILES.result), result); };
    if (!recorded?.awaiting)
        return await unverified('no fix awaiting re-check (the earlier checks did not pass)');
    if (!recorded.checkComplete && !recorded.aiOnly)
        return await unverified('the check did not complete in both scans (before and after the fix), so a fresh answer alone cannot verify it');
    const head = run(worktree, ['rev-parse', 'HEAD']).stdout.trim();
    if (head !== recorded.commit || run(worktree, ['status', '--porcelain', '-uall', '--', '.', `:(exclude)${FIX_DIR}`]).stdout.trim())
        return await unverified('the branch changed after the checked commit');
    const read = readMaskedValue(verifyFile(scope.projectDir, id));
    if (read.error === 'file missing')
        return await unverified(`the fresh check wrote no result file (.stanch/verify-${id}.json), so nothing was re-checked`);
    if (read.error)
        return await unverified('the fresh check result file is not valid JSON');
    const data = read.data;
    const verdict = judgeEnvelope(data, id, recorded, record.run);
    if (verdict.kind === 'unverified') {
        if (verdict.settle)
            settle(recorded);
        return await unverified(verdict.why);
    }
    settle(recorded);
    harden(path.join(scope.projectDir, '.stanch'));
    await store.setStatus(id, 'verified', `commit ${head}: ${recorded.requiredCheck.check} absent: ${verdict.evidence}`);
    return { ok: true, status: 'verified', commit: head, branch: scope.branch, message: `Verified at ${head.slice(0, 9)} on ${scope.branch}.` };
}
/**
 * Marks a finding verified only on evidence: the fresh-check subagent's envelope must exist, name the commit that
 * fix-finish recorded and the check fix-finish said must pass, and say `absent`. Nothing the caller passes in counts.
 * Envelope: {"stanch":"0.1","kind":"verify","id":"S-003","commit":"<sha>","check":"<check id>","result":"absent|present","evidence":"..."}
 */
export async function verify(dir, id, { store } = {}) {
    sweepStanch(dir);
    const found = findFix(dir, id);
    if (!found)
        return fail(`There is no fix worktree for ${id}.`);
    const { worktree, scope, record } = found;
    const refused = scopeProjectProblem(dir, worktree, scope, id);
    if (refused !== null)
        return fail(`${worktree} was not used, because ${refused}. Stanch stopped without reading or writing there.`);
    const own = !store;
    const active = store ?? loadStore(scope.projectDir);
    try {
        return await verifyFinding(active, worktree, scope, id, record);
    }
    finally {
        await closeStore(active, own);
    }
}
