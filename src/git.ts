import { spawnSync } from 'node:child_process';
import { copyEnv } from './env.js';
import { findTool, pathKey, trustedPath } from './exec.js';
import type { SpawnSyncReturns } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';
import { withUnixLineEndings } from './text.js';
import { canonicalPath, isSamePath } from './paths.js';
import { GIT_DEFAULTS, MAX_HISTORY_LINE_LENGTH, MAX_HISTORY_ERROR_LENGTH } from './config.js';
import { GIT_GIT_TIMEOUTS_MS } from './config.js';
import { maskThenCut } from './secret.js';

/** Git settings that keep output stable and stop a repository's own config from running programs. */
const GIT_SAFE_CONFIG = ['-c', 'core.fsmonitor=false', '-c', 'core.quotepath=false'] as const;

/** Lock files and bundles whose added lines are noise, not secrets someone typed. */
const HISTORY_EXCLUDES = ['*package-lock.json', '*.lock', '*yarn.lock', '*pnpm-lock.yaml', '*.min.js', '*.map'] as const;

const RENAME_LINE = /^R\d*\t([^\t]+)\t([^\t]+)$/;

const HUNK_START_LINE = /\+(\d+)/;

const COMMIT_MARK = '\x01';

/** Environment for git: no GIT_* variables, no prompts. */
export function gitEnv(): Record<string, string> {
  const env = Object.fromEntries(Object.entries(copyEnv()).filter(([key]) => !key.startsWith('GIT_')));
  env['GIT_TERMINAL_PROMPT'] = '0';
  return env;
}

/**
 * `root`, plus the repository that owns it when `root` is a linked worktree or a submodule, so a tool planted in either is
 * never found. A worktree's gitdir is `<main>/.git/worktrees/x` and a submodule's is `<parent>/.git/modules/x`, which may
 * itself hold worktrees; the first marker from the left names the outermost owner.
 */
export function untrustedRoots(root: string): string[] {
  try {
    const link = fs.readFileSync(path.join(root, '.git'), 'utf8');
    const target = /^gitdir:\s*(.+?)\s*$/m.exec(link)?.[1];
    if (target !== undefined) {
      const marks = ['worktrees', 'modules'].map((kind) => target.indexOf(`${path.sep}.git${path.sep}${kind}${path.sep}`)).filter((at) => at > 0);
      if (marks.length) return [root, path.resolve(root, target.slice(0, Math.min(...marks)))];
    }
  } catch { /* a plain repository has a .git folder, not a file */ }
  return [root];
}

export function git(root: string, args: string[], { maxBuffer = GIT_DEFAULTS.maxBuffer, timeout = GIT_DEFAULTS.timeoutMs }: { maxBuffer?: number; timeout?: number } = {}): SpawnSyncReturns<string> {
  // The repository is untrusted: git is found only outside it, and started by its full path with a PATH cleaned the same way.
  const roots = untrustedRoots(root);
  const binary = findTool('git', roots);
  if (binary === null) return { pid: 0, output: [], stdout: '', stderr: 'git was not found on PATH outside the repository', status: null, signal: null, error: new Error('git was not found on PATH outside the repository') };
  return spawnSync(binary, [...GIT_SAFE_CONFIG, ...args], { cwd: root, env: { ...gitEnv(), [pathKey()]: trustedPath(roots) }, encoding: 'utf8', maxBuffer, timeout });
}

export function isTopLevel(root: string): boolean {
  const result = git(root, ['rev-parse', '--show-toplevel'], { timeout: GIT_GIT_TIMEOUTS_MS.topLevel });
  if (result.status !== 0) return false;
  try { return isSamePath(canonicalPath(result.stdout.trim()), canonicalPath(root)); } catch { return false; }
}

/** Whether git knows who a commit in `dir` would be by. A fresh machine or CI runner often has no name and email. */
export function hasCommitIdentity(dir: string): boolean {
  return git(dir, ['var', 'GIT_COMMITTER_IDENT']).status === 0 && git(dir, ['var', 'GIT_AUTHOR_IDENT']).status === 0;
}

/** Tracked plus untracked-not-ignored files, relative to root. Null when git cannot list. */
export function listFiles(root: string): string[] | null {
  const result = git(root, ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], { timeout: GIT_GIT_TIMEOUTS_MS.listFiles });
  if (result.status !== 0) return null;
  return [...new Set(result.stdout.split('\0').filter(Boolean))].filter((file) => fs.existsSync(path.join(root, file)));
}

export interface HistoryAdd { commit: string; file: string; line: number; text: string }

/** The lines every commit on every branch added, in commit order. */
export function historyAdditions(root: string): { ok: boolean; error?: string; adds: HistoryAdd[] } {
  const result = git(root, ['log', '--all', '--reverse', '-p', '-U0', '--no-color', '--no-ext-diff', '--no-textconv', '--no-renames', '--diff-filter=AM', '--format=%x01%H', '--',
    '.', ...HISTORY_EXCLUDES.map((pattern) => `:(exclude)${pattern}`)]);
  if (result.error !== undefined || result.status !== 0) {
    const reason = [result.error?.message, result.stderr].find(Boolean) ?? 'git log failed';
    return { ok: false, error: maskThenCut(reason, MAX_HISTORY_ERROR_LENGTH), adds: [] };
  }
  return { ok: true, adds: parseAdditions(result.stdout) };
}

function parseAdditions(log: string): HistoryAdd[] {
  const adds: HistoryAdd[] = [];
  let commit = '';
  let file = '';
  let line = 0;
  for (const text of withUnixLineEndings(log).split('\n')) {
    if (text.startsWith(COMMIT_MARK)) { commit = text.slice(1).trim(); file = ''; continue; }
    if (text.startsWith('+++ ')) { file = text.startsWith('+++ b/') ? text.slice(6) : ''; continue; }
    if (text.startsWith('@@')) { line = Number(HUNK_START_LINE.exec(text)?.[1] ?? 0); continue; }
    if (!text.startsWith('+') || !file) continue;
    if (text.length < MAX_HISTORY_LINE_LENGTH) adds.push({ commit, file, line, text: text.slice(1) });
    line++;
  }
  return adds;
}

/** Files renamed since `previousHead`, plus staged renames, as old path to new path. Empty outside a repo. */
export function renamesSince(dir: string, previousHead?: string | null): Record<string, string> {
  const renames: Record<string, string> = {};
  const collect = (args: string[]): void => {
    const result = git(dir, args);
    if (result.status !== 0) return;
    for (const text of result.stdout.split('\n')) {
      const [, from, to] = RENAME_LINE.exec(text) ?? [];
      if (from !== undefined && to !== undefined) renames[from] = to;
    }
  };
  if (previousHead) collect(['diff', '-M', '--name-status', previousHead, 'HEAD']);
  collect(['diff', '-M', '--name-status', '--cached']);
  return renames;
}

/** The commit HEAD points at, or null outside a repo or before the first commit. */
export function currentHead(dir: string): string | null {
  const result = git(dir, ['rev-parse', 'HEAD']);
  return result.status === 0 ? result.stdout.trim() || null : null;
}
