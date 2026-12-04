// Root-cause grouping. Deterministic rules only: one env file, one table or function, one route,
// the same file plus the same resource, or an explicit same_as. Two different tables or two different
// routes are never joined, not even through a same_as chain.
import { toPosix } from '../paths.js';
import { isTableName } from './rank.js';
import { isSecret, exposedNow, isTestValue } from './plain.js';
import type { Confidence, Finding, Problem } from '../types.js';
import { CONFIDENCE_RANK as CONF } from '../config.js';
import { REPORT_SEVERITY_RANK as SEV } from '../config.js';

const APP_ROUTE_FILE = /(?:^|\/)app\/(.*?)\/?route\.[jt]sx?$/;

const PAGES_API_FILE = /(?:^|\/)pages\/(api\/.*?)(?:\/index)?\.[jt]sx?$/;

const ROUTE_GROUP_SEGMENT = /^\(.*\)$/;

const KEY_LIST_EVIDENCE = /^keys?:\s*(.+)$/i;

const KEY_ASSIGNMENT_EVIDENCE = /^([A-Z][A-Z0-9_]{2,})\s*=/;

const KEY_NAME = /^[A-Z][A-Z0-9_]{2,}$/;

const PUBLIC_SCHEMA_PREFIX = /^public\./;

const SINGLETON_PREFIX = 'one:';

const ENV_PREFIX = 'env:';

/** same_as never joins two problems of these kinds when their keys differ. */
const UNJOINABLE_KINDS: readonly string[] = ['table', 'route'];

// Phase 3 moves these patterns into config.ts.
const GROUP_ENV_FILE = /(^|\/)\.env[^/]*$/;

const lower = (text: string): string => text.trim().toLowerCase();

export function routeOf(g: Finding): string | null {
  const { resource } = g;
  if (resource.startsWith('/')) return (resource.split(/[?#]/).at(0) ?? '').replace(/\/+$/, '') || '/';
  const file = toPosix(g.file);
  const appRoute = APP_ROUTE_FILE.exec(file)?.[1];
  if (appRoute !== undefined) return '/' + appRoute.split('/').filter((segment) => segment && !ROUTE_GROUP_SEGMENT.test(segment)).join('/');
  const pagesApi = PAGES_API_FILE.exec(file)?.[1];
  return pagesApi === undefined ? null : '/' + pagesApi;
}

export const tableKey = (g: Finding): string | null => (g.class === 'database' || g.check.startsWith('db.')) && isTableName(g.resource) ? lower(g.resource).replace(PUBLIC_SCHEMA_PREFIX, '') : null;

// The one key a finding is grouped under, strongest rule first.
export function rootKey(g: Finding): string {
  if (isSecret(g) && GROUP_ENV_FILE.test(g.file)) return `env:${g.file}`;
  const table = tableKey(g);
  if (table) return `table:${table}`;
  const route = isSecret(g) ? null : routeOf(g);
  if (route) return `route:${route}`;
  return g.resource ? `res:${g.file}|${lower(g.resource)}` : `${SINGLETON_PREFIX}${g.id}`;
}

// Key names listed under a leaked env file: each must be rotated on its own.
export function keyNames(items: Finding[]): string[] {
  const names: string[] = [];
  for (const g of items) {
    for (const evidence of [g.evidence, ...(g.evidences ?? [])]) {
      const listed = KEY_LIST_EVIDENCE.exec(evidence.trim())?.[1] ?? '';
      for (const name of listed.split(/[,\s]+/)) if (KEY_NAME.test(name)) names.push(name);
    }
    const assigned = KEY_ASSIGNMENT_EVIDENCE.exec(g.evidence.trim())?.[1];
    if (assigned !== undefined) names.push(assigned);
    if (KEY_NAME.test(g.resource)) names.push(g.resource);
  }
  return [...new Set(names)];
}

interface Node { finding: Finding; index: number; key: string }

const isAi = (g: Finding): boolean => g.check.startsWith('ai.') || g.sources.some((x) => x.startsWith('ai:'));

/** Two findings at one place: same cause, or different problems that merely share the place. */
function sameProblem(a: Node, b: Node): boolean {
  if (a.key.startsWith(ENV_PREFIX)) return true;
  if (a.finding.check === b.finding.check) return true;
  return isAi(a.finding) !== isAi(b.finding) && a.finding.class === b.finding.class;
}

/** Whether a same_as link may join two findings: never across two tables or two routes. */
function mayJoinBySameAs(from: Node, to: Node): boolean {
  const kind = (node: Node): string => node.key.split(':').at(0) ?? '';
  if (UNJOINABLE_KINDS.includes(kind(from)) && kind(from) === kind(to) && from.key !== to.key) return false;
  const fromTable = tableKey(from.finding);
  const toTable = tableKey(to.finding);
  return !(fromTable && toTable && fromTable !== toTable);
}

/** The findings that share a root cause, in the order of each group's first finding. */
function clusterByRootCause(findings: Finding[]): Finding[][] {
  const nodes = findings.map((finding, index): Node => ({ finding, index, key: rootKey(finding) }));
  const parent = nodes.map((node) => node.index);
  const find = (index: number): number => {
    const up = parent[index];
    if (up === undefined || up === index) return index;
    const root = find(up);
    parent[index] = root;
    return root;
  };
  const join = (a: number, b: number): void => { parent[find(a)] = find(b); };

  // Same place is not enough: different problems at one place stay separate entries, each with its
  // own title, why and fix. Findings at one place are one problem only when they come from the same
  // check, when an AI finding corroborates a rule check of the same class, or when the AI says same_as.
  // Secrets in one env file are one cause (rotate the file), so they join.
  const firstAt = new Map<string, number[]>();
  for (const node of nodes) {
    const earlier = firstAt.get(node.key) ?? [];
    if (!node.key.startsWith(SINGLETON_PREFIX)) {
      for (const other of earlier) if (sameProblem(node, nodes[other] ?? node)) join(node.index, other);
    }
    firstAt.set(node.key, [...earlier, node.index]);
  }
  const byId = new Map(nodes.map((node) => [node.finding.id, node]));
  for (const node of nodes) {
    const target = node.finding.same_as ? byId.get(node.finding.same_as) : undefined;
    if (target && mayJoinBySameAs(node, target)) join(node.index, target.index);
  }
  const groups = new Map<number, Finding[]>();
  for (const node of nodes) {
    const root = find(node.index);
    const members = groups.get(root) ?? [];
    members.push(node.finding);
    groups.set(root, members);
  }
  return [...groups.values()];
}

const strongestFirst = (a: Finding, b: Finding): number => SEV[b.severity] - SEV[a.severity] || CONF[b.confidence] - CONF[a.confidence] || a.line - b.line;

function toProblem(items: Finding[]): Problem[] {
  const sorted = [...items].sort(strongestFirst);
  const top = sorted.at(0);
  if (top === undefined) return [];
  const isDummy = sorted.every(isTestValue);
  return [{
    key: rootKey(top), top, items: [...sorted, ...sorted.flatMap((g) => g.merged_from ?? [])],
    id: top.sid ?? top.id, class: top.class,
    severity: top.severity,
    confidence: sorted.reduce<Confidence>((best, g) => (CONF[g.confidence] > CONF[best] ? g.confidence : best), 'likely'),
    secret: sorted.some(isSecret),
    testOnly: isDummy,
    exposed: sorted.some(exposedNow),
    keys: !isDummy && sorted.some((g) => isSecret(g) && GROUP_ENV_FILE.test(g.file)) ? keyNames(sorted) : [],
  }];
}

export function groupFindings(findings: Finding[]): Problem[] {
  return clusterByRootCause(findings).flatMap(toProblem).sort(rank);
}

// Severity first, then reach (how many separate things it touches), then certainty.
export function rank(a: Problem, b: Problem): number {
  return (b.exposed ? 1 : 0) - (a.exposed ? 1 : 0)
    || SEV[b.severity] - SEV[a.severity]
    || Math.max(b.items.length, b.keys.length) - Math.max(a.items.length, a.keys.length)
    || CONF[b.confidence] - CONF[a.confidence]
    || a.id.localeCompare(b.id, 'en', { numeric: true });
}
