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
import { AREAS, areaStates, OUTCOMES, resultOf, RESULTS, type Accepted, type AreaState, type Judged, type NotApplicable, type Outcome, type Result } from './areas.js';
import type { PolicyFile } from './policy.js';
import type { Program } from './session.js';

export interface LogRef { file: string; sha256: string }
export interface StepRecord { command: string[]; program: Program | null; exitCode: number | null; seconds: number; log: LogRef }
export interface CheckRecord extends Partial<StepRecord> {
  id: string;
  areas: string[];
  method: string;
  limits: string;
  outcome: Outcome;
  reason: string;
  toolVersion?: { command: string[]; program: Program | null; text: string };
  canary?: { patch: string; noticed: boolean; step?: StepRecord };
}
export interface GateRecord {
  schema: 1;
  project: string;
  commit: string;
  tree: string;
  policy: PolicyFile[];
  gate: { version: string; sha256: string };
  platform: string;
  startedAt: string;
  endedAt: string;
  prepare: StepRecord[];
  checks: CheckRecord[];
  areas: AreaState[];
  accepted: Accepted[];
  result: Result;
}

const digest = (content: string | Buffer): string => crypto.createHash('sha256').update(content).digest('hex');

/**
 * The version and a hash of all the code the gate runs on, because a version alone does not tell two unreleased builds apart.
 * `root` is the folder that holds the compiled bin and src.
 */
export function gateIdentity(root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..')): { version: string; sha256: string } {
  const files = ['bin', 'src'].flatMap((dir) => fs.readdirSync(path.join(root, dir), { recursive: true, encoding: 'utf8' }).map((name) => `${dir}/${name}`)).filter((name) => name.endsWith('.js')).sort();
  return { version: stanchVersion(), sha256: digest(files.map((name) => `${name} ${digest(fs.readFileSync(path.join(root, name)))}`).join('\n')) };
}

const FINAL = 'record.json';

/** Where one run keeps its logs and record. Nothing shows under its final name until `publish`. */
export class Evidence {
  private readonly home: string;
  private readonly staging: string;
  private readonly name: string;

  constructor(folder: string, commit: string) {
    this.home = path.join(stateDir(folder), 'gate');
    privateDir(this.home);
    this.name = `${new Date().toISOString().replace(/[:.]/g, '-')}-${commit.slice(0, 9)}-${crypto.randomBytes(3).toString('hex')}`;
    this.staging = path.join(this.home, `.${this.name}.partial`);
    privateDir(this.staging);
  }

  /** The folder the run has once it is published. */
  get folder(): string { return path.join(this.home, this.name); }

  /** Keep one log. It is masked as a whole before anything reaches the disk, so a secret split across two reads is seen too. */
  log(name: string, output: string): LogRef {
    const file = `${name}.log`;
    const masked = maskSecrets(output);
    privateFile(path.join(this.staging, file), masked);
    return { file, sha256: digest(masked) };
  }

  /** Write the record, check it, give the folder its final name, and check it again. Throws when any step fails. */
  publish(record: GateRecord): void {
    const masked: unknown = JSON.parse(JSON.stringify(redactDeep(record)));
    writeJsonFile(path.join(this.staging, FINAL), masked);
    verifyRecord(this.staging, masked);
    fs.renameSync(this.staging, this.folder);
    try { verifyRecord(this.folder, masked); } catch (cause) { this.drop(); throw cause; }
  }

  /** Remove everything this run wrote. */
  drop(): void { for (const dir of [this.staging, this.folder]) fs.rmSync(dir, { recursive: true, force: true }); }
}

const bad = (what: string): never => { throw new Error(`The record is not sound. ${what}.`); };
const HASH = /^[0-9a-f]{64}$/;
const COMMIT = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;
const LOG_NAME = /^[a-z0-9][a-z0-9-]*\.log$/;

/** The object at `what`, when it holds every key of `keys`, and no key outside them and `maybe`. */
function object(value: unknown, what: string, keys: readonly string[], maybe: readonly string[] = []): Record<string, unknown> {
  if (!isRecord(value)) return bad(`${what} is missing`);
  const lost = keys.find((key) => !Object.hasOwn(value, key));
  if (lost !== undefined) return bad(`${what} has no ${lost}`);
  const extra = Object.keys(value).find((key) => !keys.includes(key) && !maybe.includes(key));
  return extra === undefined ? value : bad(`${what} has an unknown key ${extra}`);
}
const items = (value: unknown, what: string): unknown[] => (Array.isArray(value) ? value : bad(`${what} is missing`));
const text = (value: unknown, what: string, form = /\S/): string => (typeof value === 'string' && form.test(value) ? value : bad(`${what} is missing or has the wrong form`));
const named = <T extends string>(names: readonly T[], value: unknown, what: string): T => names.find((name) => name === value) ?? bad(`${what} is unknown`);

const words = (value: unknown, what: string): void => { if (!items(value, what).every((word) => typeof word === 'string')) bad(`${what} is not text`); };
const STEP = ['command', 'program', 'exitCode', 'seconds', 'log'] as const;

function soundProgram(value: unknown, what: string): boolean {
  if (value === null) return false;
  const program = object(value, `${what} program`, ['file', 'sha256']);
  text(program['file'], `${what} program`);
  text(program['sha256'], `${what} program hash`, HASH);
  return true;
}

/** One thing that ran: a program, how it ended, and a log that is there unchanged. */
function soundStep(dir: string, step: Record<string, unknown>, what: string): { exitCode: number | null; known: boolean } {
  words(step['command'], `${what} command`);
  const log = object(step['log'], `${what} log`, ['file', 'sha256']);
  const file = text(log['file'], `${what} log name`, LOG_NAME);
  if (digest(fs.readFileSync(path.join(dir, file))) !== text(log['sha256'], `${what} log hash`, HASH)) bad(`${what} log changed`);
  const { exitCode } = step;
  if (exitCode !== null && typeof exitCode !== 'number') return bad(`${what} exit code is missing`);
  if (typeof step['seconds'] !== 'number') bad(`${what} time is missing`);
  return { exitCode, known: soundProgram(step['program'], what) };
}

/** One check, with every log it names. A check that passed must hold everything that made it pass. */
function soundCheck(dir: string, value: unknown): Judged {
  const ran = isRecord(value) && Object.hasOwn(value, 'log');
  const check = object(value, 'a check', ['id', 'areas', 'method', 'limits', 'outcome', 'reason', ...(ran ? STEP : [])], ['toolVersion', 'canary']);
  const id = text(check['id'], 'a check id');
  const areas = items(check['areas'], `${id} areas`).map((name) => named(AREAS, name, `${id} area`));
  const outcome = named(OUTCOMES, check['outcome'], `${id} outcome`);
  named(['static', 'runtime'], check['method'], `${id} method`);
  text(check['limits'], `${id} limits`);
  text(check['reason'], `${id} reason`, outcome === 'passed' ? /^$/ : /\S/);
  const step = ran ? soundStep(dir, check, id) : null;
  let versionKnown = true;
  if (check['toolVersion'] !== undefined) {
    const version = object(check['toolVersion'], `${id} version`, ['command', 'program', 'text']);
    words(version['command'], `${id} version command`);
    versionKnown = soundProgram(version['program'], `${id} version`) && text(version['text'], `${id} version`, /^/) !== '';
  }
  let proved = false;
  if (check['canary'] !== undefined) {
    const canary = object(check['canary'], `${id} planted fault`, ['patch', 'noticed'], ['step']);
    text(canary['patch'], `${id} planted fault`);
    const proof = canary['step'] === undefined ? null : soundStep(dir, object(canary['step'], `${id} proof`, STEP), `${id} proof`);
    proved = canary['noticed'] === true && proof?.known === true && proof.exitCode !== null && proof.exitCode !== 0;
  }
  if (outcome === 'failed' && step === null) bad(`${id} failed without running`);
  if (outcome === 'passed' && !(step?.exitCode === 0 && step.known && versionKnown && proved)) bad(`${id} passed without all that a pass needs`);
  return { id, areas, outcome, reason: '' };
}

const RECORD = ['schema', 'project', 'commit', 'tree', 'policy', 'gate', 'platform', 'startedAt', 'endedAt', 'prepare', 'checks', 'areas', 'accepted', 'result'] as const;

/**
 * Throws unless the record in `dir` is whole, every log it names is there unchanged, and its result follows from its checks.
 * With `expected`, it must also be that very record.
 */
export function verifyRecord(dir: string, expected?: unknown): void {
  const read = readJsonFile(path.join(dir, FINAL));
  const record = object(read, 'the record', RECORD);
  if (record['schema'] !== 1) bad('its schema is unknown');
  text(record['project'], 'the project');
  text(record['commit'], 'the commit', COMMIT);
  text(record['tree'], 'the tree', COMMIT);
  text(record['platform'], 'the platform');
  const gate = object(record['gate'], 'the gate', ['version', 'sha256']);
  text(gate['version'], 'the gate version');
  text(gate['sha256'], 'the gate hash', HASH);
  const policy = items(record['policy'], 'the policy').map((value) => object(value, 'a policy file', ['name', 'sha256']));
  if (policy.length === 0) bad('the policy is missing');
  for (const file of policy) { text(file['name'], 'a policy file'); text(file['sha256'], 'a policy file hash', HASH); }
  const [started, ended] = [record['startedAt'], record['endedAt']].map((time) => Date.parse(text(time, 'a time')));
  if (started === undefined || ended === undefined || !(started <= ended)) return bad('its times do not add up');

  const prepared = items(record['prepare'], 'the preparation').map((value) => soundStep(dir, object(value, 'the preparation', STEP), 'the preparation')).every((step) => step.exitCode === 0 && step.known);
  const checks = items(record['checks'], 'the checks').map((check) => soundCheck(dir, check));
  if (new Set(checks.map((check) => check.id)).size !== checks.length) bad('a check is in it twice');
  if (!prepared && checks.some((check) => check.outcome !== 'not checked')) bad('a check ran although the preparation failed');

  const accepted = items(record['accepted'], 'the accepted risks').map((value): Accepted => {
    const entry = object(value, 'an accepted risk', ['area', 'reason', 'until']);
    return { area: named(AREAS, entry['area'], 'an accepted area'), reason: text(entry['reason'], 'an accepted reason'), until: text(entry['until'], 'an accepted date', /^\d{4}-\d{2}-\d{2}$/) };
  });
  const areas = items(record['areas'], 'the areas').map((state) => object(state, 'an area', ['area', 'required', 'status', 'checks', 'why']));
  const skipped = areas.filter((state) => state['status'] === 'not applicable').map((state): NotApplicable => ({ area: named(AREAS, state['area'], 'an area'), reason: text(state['why'], 'a reason') }));
  const should = areaStates(checks, skipped, true);
  const same = areas.length === should.length && should.every((state, i) => {
    const got = areas[i];
    return got?.['area'] === state.area && got['status'] === state.status && got['required'] === state.required && typeof got['why'] === 'string' && JSON.stringify(got['checks']) === JSON.stringify(state.checks);
  });
  if (!same) bad('its areas do not follow from its checks');
  if (named(RESULTS, record['result'], 'the result') !== resultOf(should, accepted, new Date(ended).toISOString().slice(0, 10))) bad('its result does not follow from its areas');
  if (expected !== undefined && JSON.stringify(read) !== JSON.stringify(expected)) bad('it is not what this run found');
}
