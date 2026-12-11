import { copyEnv } from './env.js';
import { runTool, untrustedRoots, type ToolResult } from './exec.js';
import path from 'node:path';
import fs from 'node:fs';
import { withUnixLineEndings } from './text.js';
import { canonicalPath, isSamePath } from './paths.js';
import { GIT_DEFAULTS, MAX_HISTORY_LINE_LENGTH, MAX_HISTORY_ERROR_LENGTH } from './config.js';
import { GIT_GIT_TIMEOUTS_MS } from './config.js';
import { maskThenCut } from './secret.js';
import { isObjectId } from './ids.js';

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

export function git(root: string, args: string[], { maxBuffer = GIT_DEFAULTS.maxBuffer, timeout = GIT_DEFAULTS.timeoutMs }: { maxBuffer?: number; timeout?: number } = {}): ToolResult {
  // The repository is untrusted: git is found only outside it and its owners, and started by its full path.
  return runTool('git', [...GIT_SAFE_CONFIG, ...args], untrustedRoots(root), { cwd: root, env: gitEnv(), maxBuffer, timeout });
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
  return [...new Set(result.stdout.split('\0').filter(Boolean))].filter((file) => existsAsEntry(root, file));
}

/** A file or a link, even a dangling one: a link must reach the readers, which refuse it by name. */
function existsAsEntry(root: string, file: string): boolean {
  try { fs.lstatSync(path.join(root, file)); return true; } catch { return false; }
}

/**
 * Untracked files that the repository's own ignore rules hide. The repository is untrusted, so a `.gitignore` it ships must
 * not decide what is scanned: the caller adds back the ignored files that are scan inputs.
 */
export function listIgnoredUntracked(root: string): string[] {
  const result = git(root, ['ls-files', '-z', '--others', '--ignored', '--exclude-standard', '--', '.', ':(exclude,glob)**/node_modules/**'], { timeout: GIT_GIT_TIMEOUTS_MS.listFiles });
  if (result.status !== 0) return [];
  return [...new Set(result.stdout.split('\0').filter(Boolean))].filter((file) => existsAsEntry(root, file));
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

/**
 * Files renamed since `previousHead`, plus staged renames, as old path to new path. Empty outside a repo.
 * `previousHead` comes from the findings memory under .stanch, which the scanned repository can supply, so it is used only
 * when it is a full object id. A value such as `--output=<path>` would otherwise make git write a file. Stanch states no
 * minimum git version, and `--end-of-options` needs git 2.24, so the check is the guard and the flag is not used.
 */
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
  if (isObjectId(previousHead)) collect(['diff', '-M', '--name-status', previousHead, 'HEAD']);
  collect(['diff', '-M', '--name-status', '--cached']);
  return renames;
}

/** The commit HEAD points at, or null outside a repo or before the first commit. */
export function currentHead(dir: string): string | null {
  const result = git(dir, ['rev-parse', 'HEAD']);
  return result.status === 0 ? result.stdout.trim() || null : null;
}
