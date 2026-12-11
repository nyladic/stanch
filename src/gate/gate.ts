// One gate run, start to end: a clean copy, the owner's checks, proof that each can fail, the record and the result.
import { areaStates, inDate, resultOf, type Judged, type Outcome, type Result } from './areas.js';
import { maskThenCut } from '../secret.js';
import type { Check, Command, Policy } from './policy.js';
import { Evidence, gateIdentity, type CheckRecord, type GateRecord, type StepRecord } from './record.js';
import type { Ran, Session } from './session.js';
import { copyOf, plant, takeSnapshot, type Snapshot } from './snapshot.js';

const VERSION_SECONDS = 60;
const MAX_VERSION_TEXT = 500;

export interface GateRun { record: GateRecord; folder: string }
/** Told about each check as it ends, so a long run is not silent. */
export type OnCheck = (id: string, outcome: Outcome, seconds: number) => void;

const today = (): string => new Date().toISOString().slice(0, 10);
const step = (evidence: Evidence, name: string, command: Command, ran: Ran): StepRecord => ({ command: command.run, program: ran.program, exitCode: ran.ended.kind === 'exit' ? ran.ended.code : null, seconds: ran.seconds, log: evidence.log(name, ran.ended.kind === 'broken' ? `${ran.output}\n[gate] ${ran.ended.why}\n` : ran.output) });

/** How many tests ran: one for each match, or the sum of what the pattern captures. */
function testsIn(output: string, pattern: RegExp): number {
  let total = 0;
  for (const found of output.matchAll(new RegExp(pattern.source, 'gm'))) total += found[1] === undefined ? 1 : Number(found[1]) || 0;
  return total;
}

/** What one run of a check says by itself, before the check has proved that it can fail. */
export function judge(check: Check, ran: Ran): { outcome: Outcome; reason: string } {
  if (ran.ended.kind === 'broken') return { outcome: 'not checked', reason: ran.ended.why };
  if (ran.ended.code !== 0) return { outcome: 'failed', reason: `failed with exit code ${ran.ended.code}` };
  if (check.mustMatch !== undefined && !check.mustMatch.test(ran.output)) return { outcome: 'failed', reason: 'ended without the line that shows it finished' };
  if (check.tests !== undefined && testsIn(ran.output, check.tests) < 1) return { outcome: 'failed', reason: 'ran no tests' };
  return { outcome: 'passed', reason: '' };
}

class GateRunner {
  private readonly session: Session;
  private readonly policy: Policy;
  private readonly snapshot: Snapshot;
  private readonly evidence: Evidence;

  constructor(session: Session, policy: Policy, snapshot: Snapshot, evidence: Evidence) {
    this.session = session;
    this.policy = policy;
    this.snapshot = snapshot;
    this.evidence = evidence;
  }

  /** Run the owner's preparation in the snapshot. Returns why the checks cannot run, or null. */
  async prepare(steps: StepRecord[]): Promise<string | null> {
    for (const [i, command] of this.policy.prepare.entries()) {
      const ran = await this.session.run(command.run, this.snapshot.dir, command.timeoutSeconds);
      steps.push(step(this.evidence, `prepare-${i + 1}`, command, ran));
      if (ran.ended.kind === 'broken') return `the preparation ${ran.ended.why}`;
      if (ran.ended.code !== 0) return `the preparation failed with exit code ${ran.ended.code}`;
    }
    return null;
  }

  async check(check: Check, blocked: string | null): Promise<CheckRecord> {
    const base = { id: check.id, areas: check.areas, method: check.method, limits: check.limits };
    if (blocked !== null) return { ...base, outcome: 'not checked', reason: `did not run, because ${blocked}` };
    const ran = await this.session.run(check.run, await copyOf(this.session, this.snapshot, `c-${check.id}`), check.timeoutSeconds);
    const record: CheckRecord = { ...base, ...step(this.evidence, check.id, check, ran), ...judge(check, ran) };
    if (check.toolVersion !== undefined) {
      const version = await this.session.run(check.toolVersion, this.snapshot.dir, VERSION_SECONDS);
      const known = version.ended.kind === 'exit' && version.ended.code === 0;
      record.toolVersion = { command: check.toolVersion, program: version.program, text: known ? maskThenCut(version.output.trim(), MAX_VERSION_TEXT) : '' };
      if (!known && record.outcome === 'passed') return { ...record, outcome: 'not checked', reason: 'has a tool whose version could not be read' };
    }
    return record.outcome === 'passed' ? this.prove(check, record, ran.output) : record;
  }

  /** A check that passed must also fail on its planted fault, for the reason the owner named. */
  private async prove(check: Check, record: CheckRecord, healthy: string): Promise<CheckRecord> {
    const { canary } = check;
    const unproved = (reason: string, step?: StepRecord): CheckRecord => ({ ...record, outcome: 'not checked', reason, ...(canary === undefined ? {} : { canary: { patch: canary.patch, noticed: false, ...(step === undefined ? {} : { step }) } }) });
    if (canary === undefined) return unproved('passed, but has no planted fault to prove it can fail');
    if (canary.expect.test(healthy)) return unproved('prints the planted fault even without it');
    const dir = await copyOf(this.session, this.snapshot, `p-${check.id}`);
    if (!(await plant(this.session, dir, canary.patchText, check.id))) return unproved('has a planted fault that no longer fits the code');
    const ran = await this.session.run(check.run, dir, check.timeoutSeconds);
    const proof = step(this.evidence, `${check.id}-canary`, check, ran);
    if (ran.ended.kind === 'broken') return unproved(`could not be proved, because the run with its planted fault ${ran.ended.why}`, proof);
    if (ran.ended.code === 0) return unproved('did not notice its planted fault', proof);
    if (!canary.expect.test(ran.output)) return unproved('failed on its planted fault for another reason', proof);
    // Tests that could not even load print the same names, so a runtime check must have run some.
    if (check.tests !== undefined && testsIn(ran.output, check.tests) < 1) return unproved('failed on its planted fault without running a test', proof);
    return { ...record, canary: { patch: canary.patch, noticed: true, step: proof } };
  }
}

const judgedOf = (checks: readonly CheckRecord[], policy: Policy): Judged[] => policy.checks.map((check, i) => ({ id: check.id, areas: check.areas, outcome: checks[i]?.outcome ?? 'not checked', reason: checks[i]?.reason ?? 'did not run' }));

/** Run the gate for the commit checked out in `folder`, its real path. The caller closes the session. */
export async function runGate(folder: string, policy: Policy, session: Session, onCheck: OnCheck): Promise<GateRun> {
  const startedAt = new Date().toISOString();
  const snapshot = await takeSnapshot(session, folder);
  const evidence = new Evidence(folder, snapshot.commit);
  try {
    const runner = new GateRunner(session, policy, snapshot, evidence);
    const prepare: StepRecord[] = [];
    const blocked = await runner.prepare(prepare);
    const checks: CheckRecord[] = [];
    for (const check of policy.checks) {
      const record = await runner.check(check, blocked);
      checks.push(record);
      onCheck(record.id, record.outcome, record.seconds ?? 0);
    }
    const build = (published: boolean): GateRecord => {
      const areas = areaStates(judgedOf(checks, policy), policy.notApplicable, published);
      const result: Result = resultOf(areas, policy.accepted, today());
      return { schema: 1, project: policy.project, commit: snapshot.commit, tree: snapshot.tree, policy: policy.files, gate: gateIdentity(), platform: `${process.platform}-${process.arch}`, startedAt, endedAt: new Date().toISOString(), prepare, checks, areas, accepted: inDate(policy.accepted, today()), result };
    };
    const record = build(true);
    // Scratch goes first, so a run whose cleanup fails publishes nothing.
    session.close();
    try { evidence.publish(record); } catch { evidence.drop(); return { record: build(false), folder: '' }; }
    return { record, folder: evidence.folder };
  } catch (cause) {
    evidence.drop();
    throw cause;
  }
}
