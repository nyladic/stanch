import type { Ctx, Finding, SrcFile } from '../types.js';
import { mk } from '../finding.js';
import { MAX_SECRET_NAMES_SHOWN, MAX_ACTIONS_SHOWN } from '../config.js';

const WORKFLOW_FILE = /^\.github\/workflows\/[^/]+\.ya?ml$/;

const PR_HEAD_REFERENCE = /github\.event\.pull_request\.head\.(?:sha|ref|repo)|github\.head_ref|github\.event\.workflow_run\.head_(?:sha|branch|repository)|refs\/pull\/[^\s'"]*\/(?:head|merge)/;

const PULL_REQUEST_TARGET = /\bpull_request_target\b/;

const CHECKOUT_INPUT_LINE = /^\s*(?:ref|repository)\s*:/;

const CHECKOUT_KEYWORD = /\b(?:run|git|gh)\b/;
const CHECKOUT_VERB = /\b(?:checkout|fetch|pr checkout)\b/;
/** A keyword, then a checkout verb later on the line. The first keyword leaves the longest rest, so one search and one test decide it (linear, unlike `.*` between two words). */
const isCheckoutCommandLine = (line: string): boolean => {
  const keyword = CHECKOUT_KEYWORD.exec(line);
  return keyword !== null && CHECKOUT_VERB.test(line.slice(keyword.index + keyword[0].length));
};

const SECRET_REFERENCE = /\bsecrets\.([A-Za-z0-9_]+)/g;

const DEFAULT_TOKEN_NAME = 'GITHUB_TOKEN';

const WRITE_ALL_LINE = /^\s*permissions\s*:\s*write-all\b/;

const USES_LINE = /^\s*(?:-\s*)?uses:\s*['"]?([^\s'"#]+)/;

const FIRST_PARTY_ACTION = /^(?:actions|github)\//;

const LOCAL_ACTION_PREFIXES = ['./', 'docker://'] as const;

const COMMIT_SHA = /^[0-9a-f]{40}$/;

export const id = 'ci';

const stripComment = (line: string): string => line.replace(/(^|\s)#.*$/, '');

function findHeadCheckoutLines(lines: readonly string[]): number[] {
  const found: number[] = [];
  lines.forEach((line, i) => {
    if (!PR_HEAD_REFERENCE.test(line)) return;
    if (CHECKOUT_INPUT_LINE.test(line) || isCheckoutCommandLine(line)) found.push(i);
  });
  return found;
}

function findSecretNames(lines: readonly string[]): Map<string, number> {
  const names = new Map<string, number>();
  lines.forEach((line, i) => {
    for (const match of line.matchAll(SECRET_REFERENCE)) {
      const name = match[1] ?? '';
      if (name !== DEFAULT_TOKEN_NAME && !names.has(name)) names.set(name, i);
    }
  });
  return names;
}

function findUnpinnedActions(lines: readonly string[]): { names: string[]; firstLine: number } {
  const names: string[] = [];
  let firstLine = -1;
  lines.forEach((line, i) => {
    const action = USES_LINE.exec(line)?.[1];
    if (action === undefined) return;
    if (LOCAL_ACTION_PREFIXES.some((prefix) => action.startsWith(prefix)) || FIRST_PARTY_ACTION.test(action)) return;
    const at = action.lastIndexOf('@');
    if (at > 0 && COMMIT_SHA.test(action.slice(at + 1))) return;
    names.push(action);
    if (firstLine < 0) firstLine = i;
  });
  return { names, firstLine };
}

function checkPullRequestTarget(ctx: Ctx, file: SrcFile, lines: readonly string[]): Finding[] {
  const out: Finding[] = [];
  const headLines = findHeadCheckoutLines(lines);
  const [firstHeadLine] = headLines;
  if (firstHeadLine !== undefined) {
    out.push(mk(ctx, { check: 'ci.pr_target_checkout', resource: file.rel, severity: 'high', confidence: 'certain', file: file.rel, line: firstHeadLine + 1,
      title: 'pull_request_target workflow checks out the pull request head, so code from a fork runs with repository secrets and a write token', evidence: file.lines[firstHeadLine] ?? '',
      fix: 'Use the pull_request trigger for anything that builds or tests PR code. If pull_request_target is needed, never check out or run the PR head in it, or split it into a workflow that only reads artifacts.' }));
  }
  const secretNames = findSecretNames(lines);
  if (secretNames.size === 0) return out;
  out.push(mk(ctx, { check: 'ci.fork_secrets', resource: file.rel, severity: headLines.length ? 'high' : 'medium', confidence: 'certain', file: file.rel, line: Math.min(...secretNames.values()) + 1,
    title: 'Secrets are available to a workflow that fork pull requests can trigger', evidence: `secrets used: ${[...secretNames.keys()].slice(0, MAX_SECRET_NAMES_SHOWN).join(', ')}`,
    fix: 'Do not give pull_request_target workflows deploy or API secrets. Run untrusted code under pull_request, and gate secret use behind a label or environment approval.' }));
  return out;
}

function checkWorkflow(ctx: Ctx, file: SrcFile): Finding[] {
  const out: Finding[] = [];
  const lines = file.lines.map(stripComment);
  if (lines.some((line) => PULL_REQUEST_TARGET.test(line))) out.push(...checkPullRequestTarget(ctx, file, lines));
  const writeAll = lines.findIndex((line) => WRITE_ALL_LINE.test(line));
  if (writeAll >= 0) {
    out.push(mk(ctx, { check: 'ci.write_all', resource: file.rel, severity: 'high', confidence: 'certain', file: file.rel, line: writeAll + 1,
      title: 'Workflow grants write-all permissions to the job token', evidence: file.lines[writeAll] ?? '', fix: 'Set permissions: contents: read at the top, and grant a write scope only to the job that needs it.' }));
  }
  const unpinned = findUnpinnedActions(lines);
  if (unpinned.names.length) {
    out.push(mk(ctx, { check: 'ci.unpinned_action', resource: file.rel, severity: 'low', confidence: 'certain', file: file.rel, line: unpinned.firstLine + 1,
      title: `${unpinned.names.length} third-party action${unpinned.names.length > 1 ? 's are' : ' is'} not pinned to a commit sha`, evidence: unpinned.names.slice(0, MAX_ACTIONS_SHOWN).join(', '),
      fix: 'Pin each third-party action to a full commit sha (keep the version in a comment), so a moved tag cannot change what runs.' }));
  }
  return out;
}

export function run(ctx: Ctx): Finding[] {
  return ctx.files.filter((f) => WORKFLOW_FILE.test(f.rel)).flatMap((file) => checkWorkflow(ctx, file));
}
