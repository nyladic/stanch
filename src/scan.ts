import crypto from 'node:crypto';
import path from 'node:path';
import { FILES, STANCH_DIR } from './config.js';
import { buildContext } from './context.js';
import { computeFingerprint } from './fingerprint.js';
import { redactInPlace } from './redact.js';
import { sweepStanch } from './envelope.js';
import { privateDir, harden, writeJsonFile } from './fsutil.js';
import fs from 'node:fs';
import { open as openStore } from './store/index.js';
import { buildChecklist, readBaseline } from './recheck.js';
import { stateDir } from './state-dir.js';
import { estimateFor, planTotals } from './estimate.js';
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
import type { Carried, CheckModule, Ctx, Finding, ScanEnvelope, ScanOptions, ScanResult, Map as StanchMap, FindingClass, StoredFinding, ChecklistFile, FullRunBaseline } from './types.js';
import { CHECK_IDS, CRASH_MESSAGE_MAX_LENGTH, FINDING_NUMBER_WIDTH } from './config.js';
import { maskThenCut } from './secret.js';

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
      ctx.errors.push(`check ${check.id} crashed: ${maskThenCut(errorMessage(cause), CRASH_MESSAGE_MAX_LENGTH)}`);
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

/** A noted Firebase client key points at the finding for the project's access rules, when the scan has one: the rules are what protect the data. */
function linkFirebaseKeys(findings: Finding[]): void {
  const rules = findings.find((g) => g.check === 'db.firebase_rules_open');
  if (!rules) return;
  for (const g of findings) if (g.check === 'config.firebase_public_key' && g.noted === true) g.fix = `${g.fix} The access rules are reported as ${rules.id} (${rules.file}:${rules.line}); fix that finding first.`;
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
    run: crypto.randomBytes(16).toString('hex'),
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
  linkFirebaseKeys(findings);
  if (computeFingerprint(root) !== fingerprint) { ctx.errors.push('files changed during the scan'); ctx.notRun.push({ check: 'scan', why: 'files changed during the scan' }); }
  const light = opts.light === true;
  const baseline = light ? null : readBaseline(root);
  const records = light ? [] : storedRecords(root);
  const out: { carried?: Carried } = {};
  const map = buildMap(ctx, { light, findings, fingerprint, ...(opts.recheck === true && !light ? { recheck: { baseline } } : {}), out });
  const totals = planTotals(map.scopePlan);
  if (!light && totals.subagents > 0) map.estimate = estimateFor(totals, opts.model);
  const carried = out.carried ? { ...out.carried, fingerprint } : undefined;
  const rc = map.scopePlan.recheck;
  // The passes get the last run's open findings: the files a re-check reads, or every planned file of a full run. The first ever run has none.
  const reviewed = light || rc?.state === 'needs-full' ? null : new Set(rc?.state === 'active' ? rc.reviewed : Object.values(map.scopePlan.passes).flatMap((p) => (p.skipped ? [] : p.files)));
  const list = reviewed ? buildChecklist(root, baseline, reviewed, records, fingerprint) : undefined;
  const checklist = list && (list.items.length > 0 || list.doNotRaise.length > 0) ? list : undefined;
  const envelope = buildEnvelope(ctx, findings, fingerprint);
  // final sweep: every string passes the trusted masker, so no raw secret or URL password survives anywhere we write
  const mask = (text: string): string => ctx.masker.text(text);
  redactInPlace(envelope, mask);
  redactInPlace(map, mask);
  return { scan: envelope, map, ctx: { fileCount: ctx.files.length }, ...(carried ? { carried } : {}), ...(checklist ? { checklist } : {}), ...(baseline ? { earlier: baseline } : {}) };
}

/** The findings memory's records, for a re-check. An absent memory is no records. */
function storedRecords(root: string): StoredFinding[] {
  const store = openStore(root, { readonly: true });
  try { return store.list(); } finally { store.close(); }
}

export function writeOutputs(rootArg: string, res: { scan: ScanEnvelope; map: StanchMap; carried?: Carried; checklist?: ChecklistFile; earlier?: FullRunBaseline }): string {
  const dir = path.join(path.resolve(rootArg), STANCH_DIR);
  const trust = stateDir(rootArg);
  privateDir(dir);
  // The trusted copy (per-user folder) is what the report reads. The copy in .stanch is for the agents and for people.
  for (const to of [trust, dir]) {
    writeJsonFile(path.join(to, FILES.scan), res.scan);
    writeJsonFile(path.join(to, FILES.map), res.map);
    // Re-check material belongs to this scan only: a later scan must never read an older one's.
    for (const [name, value] of [[FILES.carried, res.carried], [FILES.checklist, res.checklist]] as const) {
      if (value) writeJsonFile(path.join(to, name), value); else fs.rmSync(path.join(to, name), { force: true });
    }
  }
  // Shard files of an earlier run belong to another plan: they are removed, so none can be read as this run's.
  for (const name of fs.readdirSync(dir)) if (/^ai-.*\.json$/.test(name)) fs.rmSync(path.join(dir, name), { force: true });
  const earlierFile = path.join(trust, FILES.earlier);
  if (res.earlier) writeJsonFile(earlierFile, { fingerprint: res.scan.fingerprint, baseline: res.earlier });
  else fs.rmSync(earlierFile, { force: true });
  harden(dir);
  return dir;
}
