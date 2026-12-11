// The record of one gate run: what was checked, with what, and how it ended. Published whole or not at all.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { privateDir, privateFile, readJsonFile, writeJsonFile } from '../fsutil.js';
import { isRecord } from '../parse.js';
import { redactDeep } from '../redact.js';
import { maskSecrets } from '../secret.js';
import { stateDir } from '../state-dir.js';
import { stanchVersion } from '../version.js';
import { AREAS, OUTCOMES, RESULTS } from './areas.js';
const digest = (content) => crypto.createHash('sha256').update(content).digest('hex');
/** The version and a hash of the gate's own files, because a version alone does not tell two unreleased builds apart. */
export function gateIdentity() {
    const dir = path.dirname(fileURLToPath(import.meta.url));
    const files = fs.readdirSync(dir).filter((name) => name.endsWith('.js')).sort();
    return { version: stanchVersion(), sha256: digest(files.map((name) => `${name} ${digest(fs.readFileSync(path.join(dir, name)))}`).join('\n')) };
}
const FINAL = 'record.json';
/** Where one run keeps its logs and record. Nothing shows under its final name until `publish`. */
export class Evidence {
    home;
    staging;
    name;
    constructor(folder, commit) {
        this.home = path.join(stateDir(folder), 'gate');
        privateDir(this.home);
        this.name = `${new Date().toISOString().replace(/[:.]/g, '-')}-${commit.slice(0, 9)}-${crypto.randomBytes(3).toString('hex')}`;
        this.staging = path.join(this.home, `.${this.name}.partial`);
        privateDir(this.staging);
    }
    /** The folder the run has once it is published. */
    get folder() { return path.join(this.home, this.name); }
    /** Keep one log. It is masked as a whole before anything reaches the disk, so a secret split across two reads is seen too. */
    log(name, output) {
        const file = `${name}.log`;
        const masked = maskSecrets(output);
        privateFile(path.join(this.staging, file), masked);
        return { file, sha256: digest(masked) };
    }
    /** Write the record, check it, give the folder its final name, and check it again. Throws when any step fails. */
    publish(record) {
        writeJsonFile(path.join(this.staging, FINAL), redactDeep(record));
        verify(this.staging, record);
        fs.renameSync(this.staging, this.folder);
        try {
            verify(this.folder, record);
        }
        catch (cause) {
            this.drop();
            throw cause;
        }
    }
    /** Remove everything this run wrote. */
    drop() { for (const dir of [this.staging, this.folder])
        fs.rmSync(dir, { recursive: true, force: true }); }
}
const logsIn = (value) => {
    if (Array.isArray(value))
        return value.flatMap(logsIn);
    if (!isRecord(value))
        return [];
    const { file, sha256 } = value;
    const here = typeof file === 'string' && file.endsWith('.log') && typeof sha256 === 'string' ? [{ file, sha256 }] : [];
    return [...here, ...Object.values(value).flatMap(logsIn)];
};
const oneOf = (names, value) => names.some((name) => name === value);
/** Throws unless the record on disk is whole, says what this run found, and every log it names is there unchanged. */
function verify(dir, expected) {
    const bad = (what) => { throw new Error(`the record ${what}`); };
    const got = readJsonFile(path.join(dir, FINAL));
    if (!isRecord(got) || got['schema'] !== 1)
        return bad('has the wrong form');
    if (got['commit'] !== expected.commit || got['tree'] !== expected.tree)
        bad('names another commit');
    if (!oneOf(RESULTS, got['result']) || got['result'] !== expected.result)
        bad('has another result');
    const { areas, checks } = got;
    if (!Array.isArray(areas) || areas.length !== AREAS.length || !areas.every((state, i) => isRecord(state) && state['area'] === AREAS[i] && state['status'] === expected.areas[i]?.status))
        bad('does not list every area');
    if (!Array.isArray(checks) || checks.length !== expected.checks.length || !checks.every((check, i) => isRecord(check) && check['id'] === expected.checks[i]?.id && oneOf(OUTCOMES, check['outcome']) && check['outcome'] === expected.checks[i]?.outcome))
        bad('does not list every check');
    for (const log of logsIn(got))
        if (digest(fs.readFileSync(path.join(dir, log.file))) !== log.sha256)
            bad('has a log that changed');
}
