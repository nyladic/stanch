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
    writeJsonFile(path.join(this.staging, FINAL), redactDeep(record));
    verifyRecord(this.staging);
    fs.renameSync(this.staging, this.folder);
    try { verifyRecord(this.folder); } catch (cause) { this.drop(); throw cause; }
  }

  /** Remove everything this run wrote. */
  drop(): void { for (const dir of [this.staging, this.folder]) fs.rmSync(dir, { recursive: true, force: true }); }
}

const bad = (what: string): never => { throw new Error(`The record is not sound. ${what}.`); };
const HASH = /^[0-9a-f]{64}$/;
const COMMIT = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;
const LOG_NAME = /^[a-z0-9][a-z0-9-]*\.log$/;

const object = (value: unknown, what: string): Record<string, unknown> => (isRecord(value) ? value : bad(`${what} is missing`));
const items = (value: unknown, what: string): unknown[] => (Array.isArray(value) ? value : bad(`${what} is missing`));
const text = (value: unknown, what: string, form = /\S/): string => (typeof value === 'string' && form.test(value) ? value : bad(`${what} is missing or has the wrong form`));
const named = <T extends string>(names: readonly T[], value: unknown, what: string): T => names.find((name) => name === value) ?? bad(`${what} is unknown`);

/** One thing that ran: a program, how it ended, and a log that is there unchanged. */
function soundStep(dir: string, value: unknown, what: string): { exitCode: number | null; known: boolean } {
  const step = object(value, what);
  if (!items(step['command'], `${what} command`).every((word) => typeof word === 'string')) bad(`${what} command is not text`);
  const log = object(step['log'], `${what} log`);
  const file = text(log['file'], `${what} log name`, LOG_NAME);
  if (digest(fs.readFileSync(path.join(dir, file))) !== text(log['sha256'], `${what} log hash`, HASH)) bad(`${what} log changed`);
  const { exitCode } = step;
  if (exitCode !== null && typeof exitCode !== 'number') return bad(`${what} exit code is missing`);
  if (typeof step['seconds'] !== 'number') bad(`${what} time is missing`);
  return { exitCode, known: step['program'] !== null && soundProgram(step['program'], what) };
}
function soundProgram(value: unknown, what: string): boolean {
  const program = object(value, `${what} program`);
  text(program['file'], `${what} program`);
  text(program['sha256'], `${what} program hash`, HASH);
  return true;
}

/** One check. A check that passed must hold everything that made it pass. */
function soundCheck(dir: string, value: unknown): Judged {
  const check = object(value, 'a check');
  const id = text(check['id'], 'a check id');
  const areas = items(check['areas'], `${id} areas`).map((name) => named(AREAS, name, `${id} area`));
  const outcome = named(OUTCOMES, check['outcome'], `${id} outcome`);
  text(check['limits'], `${id} limits`);
  const step = check['log'] === undefined ? null : soundStep(dir, check, id);
  if (outcome === 'failed' && step === null) bad(`${id} failed without a log`);
  if (outcome === 'passed') {
    if (step?.exitCode !== 0 || !step.known) bad(`${id} passed without running`);
    const canary = object(check['canary'], `${id} planted fault`);
    const proof = soundStep(dir, canary['step'], `${id} planted fault`);
    if (canary['noticed'] !== true || proof.exitCode === null || proof.exitCode === 0 || !proof.known) bad(`${id} passed without proof that it can fail`);
    if (check['toolVersion'] !== undefined) soundProgram(object(check['toolVersion'], `${id} version`)['program'], `${id} version`);
  }
  return { id, areas, outcome, reason: '' };
}

/** Throws unless the record in `dir` is whole, every log it names is there unchanged, and its result follows from its checks. */
export function verifyRecord(dir: string): void {
  const record = object(readJsonFile(path.join(dir, FINAL)), 'the record');
  if (record['schema'] !== 1) bad('its schema is unknown');
  text(record['project'], 'the project');
  text(record['commit'], 'the commit', COMMIT);
  text(record['tree'], 'the tree', COMMIT);
  text(record['platform'], 'the platform');
  const gate = object(record['gate'], 'the gate');
  text(gate['version'], 'the gate version');
  text(gate['sha256'], 'the gate hash', HASH);
  const policy = items(record['policy'], 'the policy');
  if (policy.length === 0) bad('the policy is missing');
  for (const file of policy) { text(object(file, 'a policy file')['name'], 'a policy file'); text(object(file, 'a policy file')['sha256'], 'a policy file hash', HASH); }
  const [started, ended] = [record['startedAt'], record['endedAt']].map((time) => Date.parse(text(time, 'a time')));
  if (started === undefined || ended === undefined || !(started <= ended)) return bad('its times do not add up');

  const prepared = items(record['prepare'], 'the preparation').map((step) => soundStep(dir, step, 'the preparation')).every((step) => step.exitCode === 0 && step.known);
  const checks = items(record['checks'], 'the checks').map((check) => soundCheck(dir, check));
  if (!prepared && checks.some((check) => check.outcome !== 'not checked')) bad('a check ran although the preparation failed');

  const accepted = items(record['accepted'], 'the accepted risks').map((value): Accepted => {
    const entry = object(value, 'an accepted risk');
    return { area: named(AREAS, entry['area'], 'an accepted area'), reason: text(entry['reason'], 'an accepted reason'), until: text(entry['until'], 'an accepted date', /^\d{4}-\d{2}-\d{2}$/) };
  });
  const areas = items(record['areas'], 'the areas').map((state) => object(state, 'an area'));
  const skipped = areas.filter((state) => state['status'] === 'not applicable').map((state): NotApplicable => ({ area: named(AREAS, state['area'], 'an area'), reason: text(state['why'], 'a reason') }));
  const should = areaStates(checks, skipped, true);
  const same = areas.length === should.length && should.every((state, i) => {
    const got = areas[i];
    return got?.['area'] === state.area && got['status'] === state.status && got['required'] === state.required && JSON.stringify(got['checks']) === JSON.stringify(state.checks);
  });
  if (!same) bad('its areas do not follow from its checks');
  if (named(RESULTS, record['result'], 'the result') !== resultOf(should, accepted, new Date(ended).toISOString().slice(0, 10))) bad('its result does not follow from its areas');
}
