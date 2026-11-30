import { asText, codeRef } from '../text.js';
import { claimCategory } from '../checks/claims.js';
import type { Claim, ClaimAnswer, Finding } from '../types.js';
import { MIN_WHY_NOT_PUBLIC_LENGTH, MIN_SCENARIO_LENGTH, MAX_SCENARIO_LENGTH, MAX_QUOTE_LENGTH, MAX_LISTED_CLAIMS } from '../config.js';

/** Categories where an unprovable promise is a finding. */
export const UNVERIFIABLE = new Set(['compliance', 'uptime', 'scanning', 'encryption', 'backups', 'limit', 'security', 'privacy']);

/** Categories where a broken promise is high. */
const SERIOUS = new Set(['social_proof', 'compliance', 'scanning', 'encryption', 'security', 'privacy', 'payment']);

// Phase 3 moves these limits and patterns into config.ts.
const AUTH_NO_IDENTITY = /service_role|no_identity|missing_auth|unauth|no_auth|no_session/i;

const MILDER_UNVERIFIABLE_CATEGORIES: ReadonlySet<string> = new Set(['compliance', 'uptime', 'scanning']);

/** An AI finding may carry these extras beyond the shared Finding shape. */
export interface AiFinding extends Finding { why_not_public?: string; scenario?: string }
export interface Judged { pass: string; o: ClaimAnswer & { note?: string; claim?: string } }
/** One map claim as read from map.json. */
export type MapClaim = Claim & { signal?: string };

const isAiSourced = (g: Finding): boolean => g.sources.some((source) => source.startsWith('ai:'));

// An AI finding that says a route lacks auth and rates it high or critical must say why the route
// should not be public (`why_not_public`). Without that, it is capped at medium.
export function capUncitedPublic(g: AiFinding): AiFinding {
  if (!isAiSourced(g) || g.class !== 'auth' || !AUTH_NO_IDENTITY.test(g.check)) return g;
  if (g.severity !== 'high' && g.severity !== 'critical') return g;
  if (typeof g.why_not_public === 'string' && g.why_not_public.trim().length >= MIN_WHY_NOT_PUBLIC_LENGTH) return g;
  return { ...g, severity: 'medium', evidence: `${g.evidence} (capped at medium: no why_not_public given)`.trim() };
}

// A logic finding must carry a concrete failing scenario (`scenario`). The scenario is shown as evidence;
// without one, a high or critical rating is capped at medium and marked likely.
export function capUnscenarioedLogic(g: AiFinding): AiFinding {
  if (!isAiSourced(g) || (g.class !== 'logic' && !g.check.startsWith('ai.logic.'))) return g;
  const scenario = typeof g.scenario === 'string' ? g.scenario.replace(/\s+/g, ' ').trim() : '';
  if (scenario.length >= MIN_SCENARIO_LENGTH) return { ...g, evidence: `${g.evidence} Scenario: ${scenario.slice(0, MAX_SCENARIO_LENGTH)}`.trim() };
  const isHigh = g.severity === 'high' || g.severity === 'critical';
  return { ...g, ...(isHigh ? { severity: 'medium' } : {}), confidence: 'likely', evidence: `${g.evidence} (${isHigh ? 'capped at medium: ' : ''}no failing scenario given)`.trim() };
}

// Claims pass obligations: one outcome per map claim in the claims pass, a finding for each broken claim
// (judged by ANY pass) at the claim's own file and line, and a finding for each unprovable security,
// compliance or reliability promise judged cannot_tell by the claims pass.
export function claimsProblems(mapClaims: MapClaim[], outcomes: ClaimAnswer[]): string[] {
  const knownIds = new Set(mapClaims.map((claim) => claim.claim_id));
  const outcomeCount = new Map<string, number>();
  for (const outcome of outcomes) outcomeCount.set(outcome.claim_id, (outcomeCount.get(outcome.claim_id) ?? 0) + 1);
  const missing = mapClaims.filter((claim) => !outcomeCount.has(claim.claim_id)).map((claim) => claim.claim_id);
  const duplicated = [...outcomeCount].filter(([id, count]) => count > 1 && knownIds.has(id)).map(([id]) => id);
  const problems: string[] = [];
  if (missing.length) problems.push(`claims without an outcome: ${missing.slice(0, MAX_LISTED_CLAIMS).join(', ')}${missing.length > MAX_LISTED_CLAIMS ? ` and ${missing.length - MAX_LISTED_CLAIMS} more` : ''}`);
  for (const id of duplicated) problems.push(`${id} has more than one outcome`);
  return problems;
}

/** Judged claim wins in this order: broken from any pass, then the claims pass's own word, then any other pass. */
const judgmentPriority = ({ pass, o }: Judged): number => (o.outcome === 'broken' ? 0 : pass === 'claims' ? 1 : 2);

/** The one judgment kept for each map claim. */
function chooseJudgments(byId: ReadonlyMap<string, MapClaim>, judged: Judged[]): Map<string, Judged> {
  const chosen = new Map<string, Judged>();
  for (const judgment of judged) {
    const id = judgment.o.claim_id;
    if (!byId.has(id)) continue;
    const current = chosen.get(id);
    if (current === undefined || judgmentPriority(judgment) < judgmentPriority(current)) chosen.set(id, judgment);
  }
  return chosen;
}

function findingForJudgment(claim: MapClaim, { pass, o }: Judged): AiFinding | null {
  const category = claim.category ?? claimCategory(claim.text);
  const quote = asText(claim.text).replace(/\s+/g, ' ').slice(0, MAX_QUOTE_LENGTH);
  const base = { id: `CL-${claim.claim_id}`, resource: claim.claim_id, class: 'claims' as const, confidence: 'likely' as const, file: claim.file, line: claim.line, claim_id: claim.claim_id, sources: [`ai:${pass}`] };
  if (o.outcome === 'broken') {
    const code = (o.evidence ?? []).map(codeRef).join(', ');
    return {
      ...base, check: 'claims.broken_promise', severity: SERIOUS.has(category) ? 'high' : 'medium', confidence: code ? 'certain' : 'likely',
      title: `Broken promise: "${quote}"`, evidence: `${o.note ? `${o.note}; ` : ''}${code ? `contradicting code at ${code}` : 'no supporting code found'}`,
      fix: 'Either make it true (change the code so the promise holds) or change the wording so the page says only what the app does.',
    };
  }
  if (o.outcome === 'cannot_tell' && UNVERIFIABLE.has(category)) {
    return {
      ...base, check: 'claims.unverifiable_promise', severity: MILDER_UNVERIFIABLE_CATEGORIES.has(category) ? 'medium' : 'low',
      title: `Unverifiable promise (${category}): "${quote}"`, evidence: `${o.note ?? 'cannot be checked from the code'}${claim.signal ? `; scan signal ${claim.signal}` : ''}`,
      fix: 'Remove the promise, or prove it: show the certificate, the scan, the status page or the setting that backs it.',
    };
  }
  return null;
}

/** judged holds an entry per outcome from every finished pass. */
export function synthesizeClaims(mapClaims: MapClaim[], judged: Judged[], aiFindings: AiFinding[]): AiFinding[] {
  const byId = new Map(mapClaims.map((claim) => [claim.claim_id, claim]));
  const claimsWithFinding = new Set<string>();
  const moved = aiFindings.map((g) => {
    const claim = g.claim_id ? byId.get(g.claim_id) : undefined;
    if (!claim || g.class !== 'claims') return g;
    claimsWithFinding.add(claim.claim_id);
    if (g.file === claim.file && g.line === claim.line) return g;
    return { ...g, file: claim.file, line: claim.line, evidence: `${g.evidence} (code: ${g.file}:${g.line})`.trim() };
  });
  const extra: AiFinding[] = [];
  for (const [id, judgment] of chooseJudgments(byId, judged)) {
    const claim = byId.get(id);
    if (!claim || claimsWithFinding.has(id)) continue;
    const finding = findingForJudgment(claim, judgment);
    if (finding) extra.push(finding);
  }
  return [...moved, ...extra];
}
