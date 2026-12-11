// The owner's policy file, which says what the gate runs. It is the only thing that may, so it must sit outside the repository.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { ERROR_CODES, StanchError } from '../errors.js';
import { isRecord } from '../parse.js';
import { canonicalPath } from '../paths.js';
import { inside } from '../state-dir.js';
import { AREAS, RESERVED_AREAS, type Accepted, type Area, type NotApplicable } from './areas.js';

export interface Command { run: string[]; timeoutSeconds: number }
export interface Canary { patch: string; patchText: string; expect: RegExp }
export interface Check extends Command {
  id: string;
  areas: Area[];
  method: 'static' | 'runtime';
  /** What this check does not cover, in the owner's words. */
  limits: string;
  toolVersion?: string[];
  /** Must appear in the output of a run that exits 0. */
  mustMatch?: RegExp;
  /** Counts the tests that ran: one for each match, or the sum of what it captures. */
  tests?: RegExp;
  canary?: Canary;
}
export interface PolicyFile { name: string; sha256: string }
export interface Policy { project: string; env: Record<string, string>; prepare: Command[]; checks: Check[]; notApplicable: NotApplicable[]; accepted: Accepted[]; files: PolicyFile[] }

const ID = /^[a-z0-9][a-z0-9-]{0,39}$/;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
/** Variables the gate sets itself. A policy that could change them could undo the clean start of every check. */
const OWNED_ENV = /^(?:PATH|HOME|TMPDIR|TEMP|TMP|LANG|LC_ALL|XDG_.*|GIT_.*)$/i;
const MAX_POLICY_BYTES = 1_000_000;
const MAX_TIMEOUT_SECONDS = 4 * 3600;
const EVERYONE_WRITES = 0o002;

const refuse = (why: string): never => { throw new StanchError(ERROR_CODES.invalidInput, `The policy was refused. ${why}`); };

type Fields = Record<string, unknown>;

/** The object at `where`, when it has no key outside `known`. */
function fields(value: unknown, where: string, known: readonly string[]): Fields {
  if (!isRecord(value)) return refuse(`${where} must be an object.`);
  const extra = Object.keys(value).find((key) => !known.includes(key));
  return extra === undefined ? value : refuse(`${where} has an unknown key ${extra}.`);
}
const string = (value: unknown, where: string): string => (typeof value === 'string' && value.trim() !== '' ? value : refuse(`${where} must be a text that is not empty.`));
const list = (value: unknown, where: string): unknown[] => (value === undefined ? [] : Array.isArray(value) ? value : refuse(`${where} must be a list.`));

function words(value: unknown, where: string): string[] {
  const got = list(value, where).map((word) => (typeof word === 'string' ? word : refuse(`${where} must hold only text.`)));
  return got.length > 0 && got[0] !== '' ? got : refuse(`${where} must name a program.`);
}
function pattern(value: unknown, where: string): RegExp {
  try { return new RegExp(string(value, where), 'm'); } catch (cause) { if (cause instanceof StanchError) throw cause; return refuse(`${where} is not a valid pattern.`); }
}
const area = (value: unknown, where: string): Area => AREAS.find((name) => name === value) ?? refuse(`${where} names an unknown area ${String(value)}.`);

function seconds(value: unknown, where: string): number {
  if (typeof value !== 'number' || !(value > 0 && value <= MAX_TIMEOUT_SECONDS)) return refuse(`${where} must be a number of seconds up to ${MAX_TIMEOUT_SECONDS}.`);
  return value;
}
/** A real calendar day, as 2027-01-15. */
function day(value: unknown, where: string): string {
  const text = string(value, where);
  const date = new Date(`${text}T00:00:00Z`);
  return /^\d{4}-\d{2}-\d{2}$/.test(text) && !Number.isNaN(date.getTime()) && date.toISOString().startsWith(text) ? text : refuse(`${where} must be a real date, as 2027-01-15.`);
}
function noRepeats(names: readonly string[], what: string): void {
  const twice = names.find((name, i) => names.indexOf(name) !== i);
  if (twice !== undefined) refuse(`${what} ${twice} is listed twice.`);
}

function readCheck(value: unknown, where: string, read: (name: string) => string): Check {
  const got = fields(value, where, ['id', 'areas', 'method', 'run', 'toolVersion', 'timeoutSeconds', 'mustMatch', 'tests', 'limits', 'canary']);
  const id = string(got['id'], `${where}.id`);
  if (!ID.test(id)) refuse(`${where}.id must be lower case letters, digits and dashes.`);
  const areas = list(got['areas'], `${id}.areas`).map((name) => area(name, `${id}.areas`));
  if (areas.length === 0) refuse(`${id}.areas must name at least one area.`);
  noRepeats(areas, `In ${id}, the area`);
  const reserved = areas.find((name) => RESERVED_AREAS.includes(name));
  if (reserved !== undefined) refuse(`${id} covers ${reserved}, which the gate decides itself.`);
  const method = got['method'];
  if (method !== 'static' && method !== 'runtime') return refuse(`${id}.method must be static or runtime.`);
  const check: Check = { id, areas, method, run: words(got['run'], `${id}.run`), timeoutSeconds: seconds(got['timeoutSeconds'], `${id}.timeoutSeconds`), limits: string(got['limits'], `${id}.limits`) };
  if (got['toolVersion'] !== undefined) check.toolVersion = words(got['toolVersion'], `${id}.toolVersion`);
  if (got['mustMatch'] !== undefined) check.mustMatch = pattern(got['mustMatch'], `${id}.mustMatch`);
  if (got['tests'] !== undefined) check.tests = pattern(got['tests'], `${id}.tests`);
  if (method === 'runtime' && (check.mustMatch === undefined || check.tests === undefined)) refuse(`${id} is a runtime check, so it needs mustMatch and tests.`);
  if (got['canary'] !== undefined) {
    const canary = fields(got['canary'], `${id}.canary`, ['patch', 'expect']);
    const patch = string(canary['patch'], `${id}.canary.patch`);
    check.canary = { patch, patchText: read(patch), expect: pattern(canary['expect'], `${id}.canary.expect`) };
  }
  return check;
}

function readEnv(value: unknown): Record<string, string> {
  if (value === undefined) return {};
  if (!isRecord(value)) return refuse('env must be an object.');
  return Object.fromEntries(Object.entries(value).map(([name, content]): [string, string] => {
    if (!ENV_NAME.test(name)) refuse(`env has a name that is not valid, ${name}.`);
    if (OWNED_ENV.test(name)) refuse(`env sets ${name}, which the gate sets itself.`);
    return [name, typeof content === 'string' ? content : refuse(`env.${name} must be text.`)];
  }));
}

/** A program named with a folder must be an absolute path outside the repository. A bare name is looked up on a clean PATH later. */
function refuseOwnPrograms(commands: readonly string[][], roots: readonly string[]): void {
  for (const [program = ''] of commands) {
    if (!program.includes('/')) continue;
    if (!path.isAbsolute(program)) refuse(`The program ${program} must be a bare name or an absolute path.`);
    if (roots.some((root) => inside(program, root) || inside(realOr(program), root))) refuse(`The program ${program} is inside the repository.`);
  }
}
const realOr = (file: string): string => { try { return canonicalPath(file); } catch { return file; } };

/** One owner file, read once. Refused when the file, or a link on the way to it, is inside a root or everyone may write to it. */
function readOwned(file: string, shown: string, roots: readonly string[]): string {
  const spelled = path.resolve(file);
  let real: string;
  try { real = canonicalPath(spelled); } catch { return refuse(`${shown} was not found.`); }
  if (roots.some((root) => inside(spelled, root) || inside(real, root))) refuse(`${shown} is inside the repository, and a repository must not choose what the gate runs.`);
  const st = fs.statSync(real);
  if (!st.isFile() || st.size > MAX_POLICY_BYTES) refuse(`${shown} is not a file of a sensible size.`);
  if ((st.mode & EVERYONE_WRITES) !== 0) refuse(`Every user may write to ${shown}.`);
  return fs.readFileSync(real, 'utf8');
}

/** Read and check the policy and every file it names. `roots` are the real folders that hold repository content. Nothing runs here. */
export function loadPolicy(file: string, roots: readonly string[]): Policy {
  const files: PolicyFile[] = [];
  const read = (full: string, name: string): string => {
    const content = readOwned(full, name, roots);
    files.push({ name, sha256: crypto.createHash('sha256').update(content).digest('hex') });
    return content;
  };
  const base = path.basename(file);
  let value: unknown;
  const text = read(file, base);
  try { value = JSON.parse(text); } catch { return refuse(`${base} is not valid JSON.`); }
  const got = fields(value, base, ['version', 'project', 'env', 'prepare', 'checks', 'notApplicable', 'accepted']);
  if (got['version'] !== 1) refuse('version must be 1.');
  const folder = path.dirname(canonicalPath(file));
  const prepare = list(got['prepare'], 'prepare').map((entry, i): Command => {
    const command = fields(entry, `prepare ${i + 1}`, ['run', 'timeoutSeconds']);
    return { run: words(command['run'], `prepare ${i + 1}.run`), timeoutSeconds: seconds(command['timeoutSeconds'], `prepare ${i + 1}.timeoutSeconds`) };
  });
  const checks = list(got['checks'], 'checks').map((entry, i) => readCheck(entry, `check ${i + 1}`, (name) => read(path.resolve(folder, name), name)));
  noRepeats(checks.map((check) => check.id), 'The check');
  const notApplicable = list(got['notApplicable'], 'notApplicable').map((entry): NotApplicable => {
    const item = fields(entry, 'notApplicable', ['area', 'reason']);
    return { area: area(item['area'], 'notApplicable'), reason: string(item['reason'], 'notApplicable.reason') };
  });
  const accepted = list(got['accepted'], 'accepted').map((entry): Accepted => {
    const item = fields(entry, 'accepted', ['area', 'reason', 'until']);
    return { area: area(item['area'], 'accepted'), reason: string(item['reason'], 'accepted.reason'), until: day(item['until'], 'accepted.until') };
  });
  noRepeats(notApplicable.map((entry) => entry.area), 'In notApplicable, the area');
  noRepeats(accepted.map((entry) => entry.area), 'In accepted, the area');
  for (const entry of notApplicable) {
    if (RESERVED_AREAS.includes(entry.area)) refuse(`notApplicable names ${entry.area}, which the gate decides itself.`);
    if (checks.some((check) => check.areas.includes(entry.area)) || accepted.some((other) => other.area === entry.area)) refuse(`${entry.area} is not applicable and is also checked or accepted.`);
  }
  refuseOwnPrograms([...prepare, ...checks].map((command) => command.run), roots);
  refuseOwnPrograms(checks.flatMap((check) => (check.toolVersion === undefined ? [] : [check.toolVersion])), roots);
  return { project: string(got['project'], 'project'), env: readEnv(got['env']), prepare, checks, notApplicable, accepted, files };
}
