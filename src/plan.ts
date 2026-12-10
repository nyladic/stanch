import fs from 'node:fs';
import path from 'node:path';
import { isJs, isCode } from './context.js';
import { isReviewable, isRulesFile } from './langs.js';
import { collectMobile } from './checks/mobile.js';
import { sweepStanch } from './envelope.js';
import { stateDir } from './state-dir.js';
import { isTestPath } from './finding.js';
import { readJsonFile } from './fsutil.js';
import { isRecord, readPlannedPasses } from './parse.js';
import type { Ctx, SrcFile, Claim, Finding, PassName, PassPlan, ScopePlan, ShardPlan, Severity } from './types.js';
import { SHARD_MAX, AI_PASSES } from './config.js';

/** Light mode runs these passes, one shard each. The rest are skipped by choice. */
const LIGHT_PASSES: readonly PassName[] = ['access', 'money-data', 'general'];

const SERVER_FN = /^(?:supabase\/functions\/|(?:src\/)?app\/actions?\b|(?:src\/)?(?:lib\/server|server)\/|(?:src\/)?middleware\.[a-z]+$)/;

const USE_SERVER = /^\s*['"]use server['"]/;

const DB_AUTH = /supabase|\.from\(|\.rpc\(|\.auth\.|getUser|getSession|signIn|signUp|signOut|fetch\(\s*['"`]\/api\//;

const MONEY = /stripe|webhook|payment|checkout|refund|billing|invoice|subscription|\bcard\b|cookie|deleteUser|delete[_-]?account|storage\.from|upload/i;

// Domain logic: where money, state, limits, imports and jobs live. UI-only files are left to the other passes.
const LOGIC_DIR = /(^|\/)(?:lib|libs|services?|actions?|api|jobs?|workers?|cron|queues?|tasks?|domain|models?|server|functions|handlers?|controllers?|usecases?|utils?)\//i;

const HOOK_DIR = /(^|\/)hooks?\//i;

const DATA_LOGIC = /supabase|\.from\(|\.rpc\(|fetch\(|axios|useQuery|useMutation|insert\(|\.update\(|\.delete\(|\.upsert\(|localStorage|prisma|drizzle/;

const FLOW = /signUp|signIn|signOut|resetPassword|updateUser|verifyOtp|checkout|deleteUser|delete[_-]?account|router\.(?:push|replace)|\bredirect\(/;

// Language-blind risk words, for files in languages the plan has no deeper rules for. A file's score is how many of these groups it hits.
const RISK_GROUPS: readonly RegExp[] = [
  /\b(?:password|passwd|login|logout|sign_?in|sign_?up|authenticat\w*|authoriz\w*|permission|admin|role|session|csrf|oauth|jwt|bearer)\b/i,
  /secret|api_?key|private_?key|token|credential/i,
  /\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]{0,80}\b(?:FROM|INTO|SET|WHERE)\b|(?:^|[^a-z])(?:query|execute|raw_sql|rawQuery)\(/i,
  /\b(?:exec|eval|system|popen|shell_exec|spawn)\s*\(|subprocess|Runtime\.getRuntime|ProcessBuilder|shell\s*=\s*True|\bCommand\(/,
  MONEY,
];

/** Words that mark a file as touching sign-in or permissions. Used to read such files in any language first. */
const AUTH_WORDS = RISK_GROUPS[0] ?? /(?!)/;

const FLOW_ANY = /sign_?up|sign_?in|sign_?out|log_?in|log_?out|reset_?password|verify|checkout|delete[_-]?account|redirect/i;

const riskScore = (text: string): number => RISK_GROUPS.filter((group) => group.test(text)).length;

/** Risk tiers for the access pass: a lower tier is read first. Tier 5 is everything else. */
const TIER = { api: 0, server: 1, sql: 2, browserData: 3, authCode: 4, other: 5 } as const;

const PLAN_CLAIMS_PASS: PassName = 'claims';

const PLAN_SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };
const isSql = (rel: string): boolean => rel.endsWith('.sql');

/** Split a list into the fewest even, order-preserving shards of at most SHARD_MAX files. An empty list is one empty shard. */
export function shard(files: string[], max = SHARD_MAX): ShardPlan[] {
  const count = Math.max(1, Math.ceil(files.length / max));
  const size = Math.max(1, Math.ceil(files.length / count));
  return Array.from({ length: count }, (_, i) => ({ n: i + 1, files: files.slice(i * size, (i + 1) * size) }));
}

const plannedPass = (files: string[]): PassPlan => ({ files, shards: shard(files) });
const skippedPass = (): PassPlan => ({ files: [], shards: [], skipped: true });

/** Scope plan for the AI passes: explicit risk-ordered file lists and their shards. */
export function buildScopePlan(ctx: Ctx, claims: Pick<Claim, 'claim_id' | 'file'>[], { light = false, findings = [] }: { light?: boolean; findings?: Finding[] } = {}): ScopePlan {
  const api = new Set(ctx.routes.filter((r) => r.kind === 'api').map((r) => r.file));
  const pages = new Set(ctx.routes.filter((r) => r.kind === 'page').map((r) => r.file));
  const mobile = collectMobile(ctx);
  const premiumFiles = new Set(mobile.premiumHints.map((h) => h.file));
  const mobileFiles = new Set([...premiumFiles, ...mobile.deepLinks.map((d) => d.file)]);
  const entryFiles = new Set(ctx.entries.map((e) => e.file));
  const plannable = (rel: string): boolean => isJs(rel) || isReviewable(rel) || isRulesFile(rel) || mobileFiles.has(rel);
  const code = ctx.files.filter((f) => !isTestPath(f.rel) && plannable(f.rel));
  // Pages written as markup (html, vue, svelte) hold the links and words a user sees. Only the flows pass reads them, and only when
  // they hold a link, a form or enough visible text; the other passes have nothing to look for in markup.
  const pageFiles = ctx.files.filter((f) => !isTestPath(f.rel) && !plannable(f.rel) && isMarkupPage(f));
  const scores = new Map(code.filter((f) => !isJs(f.rel)).map((f) => [f.rel, riskScore(f.text)]));
  const scored = (rel: string): boolean => (scores.get(rel) ?? 0) > 0;
  const tier = (f: SrcFile): number => {
    if (api.has(f.rel) || /^(?:src\/)?pages\/api\//.test(f.rel) || entryFiles.has(f.rel) || mobileFiles.has(f.rel)) return TIER.api;
    if (SERVER_FN.test(f.rel) || USE_SERVER.test(f.text)) return TIER.server;
    if (isSql(f.rel) || isRulesFile(f.rel)) return TIER.sql;
    if (ctx.browser.has(f.rel) && DB_AUTH.test(f.text)) return TIER.browserData;
    if (!isJs(f.rel) && AUTH_WORDS.test(f.text)) return TIER.authCode;
    return TIER.other;
  };
  const order = (list: SrcFile[]): string[] => [...list].sort((a, b) => tier(a) - tier(b) || a.rel.localeCompare(b.rel)).map((f) => f.rel);
  const notSql = code.filter((f) => !isSql(f.rel));
  const access = order(code.filter((f) => tier(f) <= TIER.authCode));
  const money = order(notSql.filter((f) => MONEY.test(f.text) || premiumFiles.has(f.rel)));
  if (light) {
    const general = lightGeneral(ctx, code, tier, findings, (f) => entryFiles.has(f.rel) || mobileFiles.has(f.rel) || isRulesFile(f.rel) || scored(f.rel));
    const plan = lightPlan({ access, money, general });
    const read = new Set(Object.values(plan.passes).flatMap((pass) => pass.files));
    return { ...plan, notRead: notRead(ctx, plannable, [...access, ...money, ...general], read) };
  }
  const flows = order([...pageFiles, ...notSql.filter((f) => pages.has(f.rel) || api.has(f.rel) || entryFiles.has(f.rel) || FLOW.test(f.text) || (!isJs(f.rel) && FLOW_ANY.test(f.text)))]);
  const logic = order(notSql.filter((f) => api.has(f.rel) || tier(f) <= TIER.server || LOGIC_DIR.test(f.rel) || (HOOK_DIR.test(f.rel) && DATA_LOGIC.test(f.text))));
  const inAnyPass = new Set([...access, ...money, ...flows, ...logic]);
  // Outside Next.js or Vite with Supabase no ranking rule is deep, so a full run reads every reviewable source file rather than leaving unranked ones out.
  const general = order(code.filter((f) => inAnyPass.has(f.rel) || scored(f.rel) || !ctx.stack.supported));
  const claimFiles = [...new Set(claims.map((c) => c.file))].sort();
  const claimShards = shard(claimFiles).map((s) => ({ ...s, claims: claims.filter((c) => s.files.includes(c.file)).map((c) => c.claim_id) }));
  return {
    mode: 'full',
    shardMax: SHARD_MAX,
    passes: { access: plannedPass(access), 'money-data': plannedPass(money), flows: plannedPass(flows), claims: { files: claimFiles, shards: claimShards }, logic: plannedPass(logic), general: plannedPass(general) },
    notRead: notRead(ctx, plannable, [...access, ...money, ...flows, ...logic, ...general, ...claimFiles]),
  };
}

const NOT_RANKED = 'no entry point or risk word matched';

const MARKUP_PAGE = /\.(?:html?|vue|svelte)$/i;
const MARKUP_LINK = /<a\b[^>]*\bhref\s*=|<(?:router-link|RouterLink|NuxtLink|Link|form|button)\b|\b(?:href|to|action)\s*=\s*["'{]/i;
const MIN_PAGE_WORDS = 12;

/** The words a user sees: the text between tags, without scripts and styles. */
const visibleWords = (text: string): number => text.replace(/<(script|style)\b[\s\S]*?<\/\1>/gi, ' ').replace(/<[^<>]*>/g, ' ').split(/\s+/).filter((w) => /[A-Za-z]{2,}/.test(w)).length;

/** An html, vue or svelte file with a link, a form or a button, or at least a dozen visible words. Not a mark-up icon or an empty wrapper. */
export const isMarkupPage = (f: SrcFile): boolean => MARKUP_PAGE.test(f.rel) && (MARKUP_LINK.test(f.text) || visibleWords(f.text) >= MIN_PAGE_WORDS);

/**
 * Every source file no AI pass will read, with the reason. `ranked` is every file the plan would list before any light-mode cut;
 * the final lists decide what is read. Nothing a pass skips is dropped silently.
 */
function notRead(ctx: Ctx, plannable: (rel: string) => boolean, ranked: string[], read: ReadonlySet<string> | null = null): { file: string; why: string }[] {
  const listed = read ?? new Set(ranked);
  const rankedSet = new Set(ranked);
  return ctx.files
    .filter((f) => (isCode(f.rel) || isRulesFile(f.rel)) && !listed.has(f.rel))
    .map((f) => ({ file: f.rel, why: isTestPath(f.rel) ? 'test file' : !plannable(f.rel) ? (MARKUP_PAGE.test(f.rel) ? (isMarkupPage(f) ? 'a page the flows pass reads, and a light check skips that pass' : 'html, vue and svelte file with no link, form or button and fewer than a dozen visible words') : 'not a source language the AI passes review') : rankedSet.has(f.rel) ? 'below the light-check cut' : NOT_RANKED }))
    .sort((a, b) => a.file.localeCompare(b.file));
}

/** Light general list: files the scan flagged (worst first), then routes, migrations and payment code, by risk tier then name. */
function lightGeneral(ctx: Ctx, code: SrcFile[], tier: (f: SrcFile) => number, findings: Finding[], ranked: (f: SrcFile) => boolean): string[] {
  const severityByFile = new Map<string, number>();
  for (const g of findings) if (g.devOnly !== true && g.noted !== true) severityByFile.set(g.file, Math.max(severityByFile.get(g.file) ?? 0, PLAN_SEVERITY_RANK[g.severity]));
  const routes = new Set(ctx.routes.map((r) => r.file));
  return code
    .filter((f) => severityByFile.has(f.rel) || routes.has(f.rel) || isSql(f.rel) || MONEY.test(f.text) || ranked(f))
    .sort((a, b) => (severityByFile.get(b.rel) ?? 0) - (severityByFile.get(a.rel) ?? 0) || tier(a) - tier(b) || a.rel.localeCompare(b.rel))
    .map((f) => f.rel);
}

/** Light plan: the top SHARD_MAX files of three passes, one shard each, and the rest declared skipped. */
function lightPlan(lists: { access: string[]; money: string[]; general: string[] }): ScopePlan {
  const onePass = (list: string[]): PassPlan => {
    const files = list.slice(0, SHARD_MAX);
    return { files, shards: [{ n: 1, files }] };
  };
  return {
    mode: 'light',
    shardMax: SHARD_MAX,
    passes: { access: onePass(lists.access), 'money-data': onePass(lists.money), general: onePass(lists.general), flows: skippedPass(), claims: skippedPass(), logic: skippedPass() },
  };
}

/** Planned shard files that do not exist yet: [{pass,n,file}]. A one-shard pass may use ai-<pass>.json or ai-<pass>-1.json. */
export interface MissingShard { pass: string; n: number; file: string }
export function missingShards(dir = '.'): MissingShard[] {
  sweepStanch(dir);
  const sd = path.join(dir, '.stanch');
  let plan: ReturnType<typeof readPlannedPasses>;
  try { plan = readPlannedPasses(readJsonFile(path.join(stateDir(dir), 'map.json'))); } catch { plan = {}; }
  const has = (f: string): boolean => fs.existsSync(path.join(sd, f));
  const out: MissingShard[] = [];
  for (const pass of AI_PASSES) {
    const passPlan = plan[pass];
    if (passPlan?.skipped) continue;
    const shards: { n: number }[] = passPlan?.shards.length ? passPlan.shards : [{ n: 1 }];
    if (shards.length === 1) { if (!has(`ai-${pass}.json`) && !has(`ai-${pass}-1.json`)) out.push({ pass, n: 1, file: `ai-${pass}.json` }); continue; }
    for (const s of shards) if (!has(`ai-${pass}-${s.n}.json`)) out.push({ pass, n: s.n, file: `ai-${pass}-${s.n}.json` });
  }
  return out;
}

/** Every shard's file list, or null when a shard is not an object with one. */
function shardFileLists(shards: unknown[]): unknown[][] | null {
  const lists: unknown[][] = [];
  for (const entry of shards) {
    if (!isRecord(entry) || !Array.isArray(entry['files'])) return null;
    lists.push(entry['files']);
  }
  return lists;
}

/** Why one pass of the plan cannot be trusted, as a list of reasons. */
function passProblems(name: PassName, pass: Record<string, unknown>): string[] {
  const { files, shards } = pass;
  if (!Array.isArray(files)) return [`pass ${name} has no file list`];
  if (!Array.isArray(shards) || shards.length === 0) return [`pass ${name} has no shards`];
  const lists = shardFileLists(shards);
  if (lists === null) return [`pass ${name} has a shard without a file list`];
  const problems: string[] = [];
  if (files.length > 0 && lists.some((list) => list.length === 0)) problems.push(`pass ${name} has an empty shard although it lists files`);
  const inShards = new Set(lists.flat());
  const lost = files.filter((file) => !inShards.has(file));
  if (lost.length > 0) problems.push(`pass ${name} has ${lost.length} listed file${lost.length > 1 ? 's' : ''} in no shard`);
  return problems;
}

/**
 * Why a scope plan cannot be trusted, as a list of reasons (empty when it is sound). Every required pass must be named;
 * a pass that lists files must split them into shards that each carry a file list and together cover them all;
 * the claims pass must hold the files of every claim the map lists.
 * `plan` is read from disk, so it is checked here field by field.
 */
export function planProblems(plan: unknown, claims: Pick<Claim, 'file'>[] | null): string[] {
  const passes = isRecord(plan) ? plan['passes'] : undefined;
  if (!isRecord(passes)) return ['it names no passes'];
  const light = isRecord(plan) && plan['mode'] === 'light';
  const isRecheck = isRecord(plan) && plan['mode'] === 'recheck';
  const problems: string[] = [];
  for (const name of AI_PASSES) {
    const pass = passes[name];
    const isRequired = !light || LIGHT_PASSES.includes(name);
    if (isRecheck && isRecord(pass) && pass['skipped'] === true) continue; // a re-check skips a pass that has no changed file
    if (!isRecord(pass)) {
      if (isRequired) problems.push(`pass ${name} is missing`);
      continue;
    }
    if (!isRequired) {
      if (pass['skipped'] !== true) problems.push(`pass ${name} is neither planned nor declared skipped`);
      continue;
    }
    problems.push(...passProblems(name, pass));
  }
  if (!light && !isRecheck && claims !== null && claims.length > 0) {
    const claimsPass = passes[PLAN_CLAIMS_PASS];
    const listed = new Set<unknown>(isRecord(claimsPass) && Array.isArray(claimsPass['files']) ? claimsPass['files'] : []);
    if (claims.some((claim) => !listed.has(claim.file))) problems.push('the claims pass does not list the files of every claim');
  }
  return problems;
}
