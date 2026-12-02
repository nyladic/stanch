import path from 'node:path';
import { FILES, STANCH_DIR } from './config.js';
import { buildContext } from './context.js';
import { computeFingerprint } from './fingerprint.js';
import { redactInPlace } from './redact.js';
import { sweepStanch } from './envelope.js';
import { privateDir, harden, writeJsonFile } from './fsutil.js';
import { buildMap } from './map.js';
import * as secrets from './checks/secrets.js';
import * as database from './checks/database.js';
import * as auth from './checks/auth.js';
import * as flows from './checks/flows.js';
import * as config from './checks/config.js';
import * as ci from './checks/ci.js';
import * as envfiles from './checks/envfiles.js';
import * as injection from './checks/injection.js';
import * as urls from './checks/urls.js';
import * as buildcfg from './checks/buildcfg.js';
import * as deploy from './checks/deploy.js';
import * as mobile from './checks/mobile.js';
import { errorMessage } from './text.js';
import type { CheckModule, Ctx, Finding, ScanEnvelope, ScanOptions, ScanResult, Map as StanchMap, FindingClass } from './types.js';
import { CHECK_IDS, CRASH_MESSAGE_MAX_LENGTH, FINDING_NUMBER_WIDTH } from './config.js';

/** Findings are listed in this class order, then by file and line. */
const CLASS_ORDER: readonly FindingClass[] = ['secrets', 'database', 'auth', 'flows', 'config', 'claims', 'logic'];

const UNSUPPORTED_STACK_REASON = (name: string): string => `stack "${name}" is outside Next.js or Vite with Supabase, so only generic checks apply`;

/** Check modules, in run order. To add a check class, add a module and list it here. */
export const CHECKS: CheckModule[] = [secrets, database, auth, flows, config, ci, envfiles, injection, urls, buildcfg, deploy, mobile];

const byCheck = (a: { check: string }, b: { check: string }): number => a.check.localeCompare(b.check);

/** Run every check. A check that throws is reported as not run, so one bad check never hides the others. */
function runChecks(ctx: Ctx): Finding[] {
  const findings: Finding[] = [];
  for (const check of CHECKS) {
    try { findings.push(...check.run(ctx)); } catch (cause) {
      ctx.errors.push(`check ${check.id} crashed: ${errorMessage(cause).slice(0, CRASH_MESSAGE_MAX_LENGTH)}`);
      ctx.notRun.push({ check: check.id, why: 'crashed' });
    }
  }
  return findings;
}

/** Drop repeats, put the rest in a stable order and number them S-001, S-002, ... */
function orderFindings(found: Finding[]): Finding[] {
  const seen = new Set<string>();
  const unique = found.filter((f) => {
    const key = [f.check, f.resource, f.file, f.line].join('\0');
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  unique.sort((a, b) => CLASS_ORDER.indexOf(a.class) - CLASS_ORDER.indexOf(b.class) || a.file.localeCompare(b.file) || a.line - b.line || byCheck(a, b) || a.resource.localeCompare(b.resource));
  unique.forEach((f, i) => { f.id = `S-${String(i + 1).padStart(FINDING_NUMBER_WIDTH, '0')}`; });
  return unique;
}

function buildEnvelope(ctx: Ctx, findings: Finding[], fingerprint: string): ScanEnvelope {
  const notRunIds = new Set([...ctx.notRun, ...(ctx.notApplicable ?? [])].map((n) => n.check));
  const checked = CHECK_IDS.filter((id) => !notRunIds.has(id));
  const notRun = ctx.notRun.sort(byCheck);
  if (!ctx.stack.supported) notRun.push({ check: 'stack', why: UNSUPPORTED_STACK_REASON(ctx.stack.name) });
  return {
    stanch: '0.1', kind: 'scan', pass: 'scan',
    status: ctx.errors.length > 0 ? 'partial' : 'done',
    fingerprint,
    stack: { name: ctx.stack.name, supported: ctx.stack.supported },
    tools: Object.fromEntries(Object.entries(ctx.tools).sort()),
    checked,
    notRun,
    notApplicable: (ctx.notApplicable ?? []).sort(byCheck),
    scope: ctx.files.map((f) => f.rel).sort(),
    excluded: ctx.excluded,
    errors: ctx.errors.map((e) => ctx.masker.text(e)),
    claims: [],
    findings,
  };
}

/** Run all deterministic checks. Same files, tool versions and advisory data give identical output. */
export function scan(rootArg: string, opts: ScanOptions = {}): ScanResult {
  const root = path.resolve(rootArg);
  sweepStanch(root);
  const fingerprint = computeFingerprint(root); // before any file is read: what the checks see must be what this names
  const ctx = buildContext(root, opts);
  const findings = orderFindings(runChecks(ctx));
  if (computeFingerprint(root) !== fingerprint) { ctx.errors.push('files changed during the scan'); ctx.notRun.push({ check: 'scan', why: 'files changed during the scan' }); }
  const map = buildMap(ctx, { light: opts.light === true, findings, fingerprint });
  const envelope = buildEnvelope(ctx, findings, fingerprint);
  // final sweep: every string passes the trusted masker, so no raw secret or URL password survives anywhere we write
  const mask = (text: string): string => ctx.masker.text(text);
  redactInPlace(envelope, mask);
  redactInPlace(map, mask);
  return { scan: envelope, map, ctx: { fileCount: ctx.files.length } };
}

export function writeOutputs(rootArg: string, res: { scan: ScanEnvelope; map: StanchMap }): string {
  const dir = path.join(path.resolve(rootArg), STANCH_DIR);
  privateDir(dir);
  writeJsonFile(path.join(dir, FILES.scan), res.scan);
  writeJsonFile(path.join(dir, FILES.map), res.map);
  harden(dir);
  return dir;
}
