#!/usr/bin/env node
// Hook contract, from https://code.claude.com/docs/en/hooks (section "PreToolUse", read 30 Nov 2026):
//  - stdin is one JSON object: common fields (session_id, cwd, hook_event_name, agent_id and agent_type when the
//    call comes from a subagent) plus tool_name, tool_input, tool_use_id.
//  - Write and Edit carry tool_input.file_path, always absolute (Claude Code expands ~ and relative paths first).
//  - NotebookEdit is named in the docs (matcher examples) but its tool_input table is not documented; the tool's own
//    field is notebook_path, so we accept notebook_path or file_path and nothing else. MultiEdit is not in the docs;
//    it stays in the matcher in case a version still sends it, and uses file_path.
//  - To deny, print {"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",
//    "permissionDecisionReason":"..."}} and exit 0. Top-level decision/reason are deprecated for PreToolUse.
//    (Exit 2 with the reason on stderr also blocks; we use the JSON form.)
// PreToolUse guard for single-finding fixes. It sits outside the model: inside a .stanch-worktrees fix worktree it
// denies any write outside the finding's scope, to a protected path, or through a symlink. Elsewhere, including any other folder under .stanch-worktrees, it does nothing.
import path from 'node:path';
import { canonicalPath, isSamePath } from '../paths.js';
import { checkPath, existsAtBase, readScope, symlinkOnPath, trackedSpelling } from '../fix/scope.js';
import { open as openStore } from '../store/index.js';
import { isSafeId } from '../ids.js';
import { ERROR_CODES, StanchError } from '../errors.js';
import { parseHookInput, parseJson } from '../parse.js';
import { errorMessage } from '../text.js';
import type { FixScope, HookInput } from '../types.js';
import { FIX_WORKTREES_DIR, SCOPE_VERSION, GUARD_ERROR_MAX_LENGTH } from '../config.js';

const FIXER_AGENT = /fixer/i;

const GUARD_PREFIX = 'Stanch fix guard';

interface ActiveOpts { inProgress?: (scope: FixScope) => boolean }

const deny = (reason: string): never => {
  process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: `${GUARD_PREFIX}: ${reason}` } }));
  process.exit(0);
};

/** The realpath of the nearest existing ancestor of `target`, re-joined with the part that does not exist yet. */
function resolveExisting(target: string): string {
  let current = target;
  const missing: string[] = [];
  for (;;) {
    try { return path.join(canonicalPath(current), ...missing.reverse()); } catch {
      const parent = path.dirname(current);
      if (parent === current) return target;
      missing.push(path.basename(current));
      current = parent;
    }
  }
}

/** The fix worktree root containing `target`, or null. */
export function fixRoot(target: string): string | null {
  let current = resolveExisting(path.resolve(target));
  for (;;) {
    const parent = path.dirname(current);
    if (parent === current) return null;
    if (path.basename(parent) === FIX_WORKTREES_DIR) return current;
    current = parent;
  }
}

/** True only while the finding of this fix is in_progress in the project's own store. */
function inProgressInStore(scope: FixScope): boolean {
  try {
    const store = openStore(scope.projectDir, { readonly: true });
    try { return store.get(scope.id)?.status === 'in_progress'; } finally { store.close(); }
  } catch { return false; }
}

/** Is `worktree` the folder fix-prepare makes for this scope? */
function isPreparedWorktree(scope: FixScope, worktree: string): boolean {
  try {
    const project = canonicalPath(scope.projectDir);
    const expected = path.join(path.dirname(project), FIX_WORKTREES_DIR, `${path.basename(project)}-${scope.id}`);
    return isSamePath(canonicalPath(expected), canonicalPath(worktree));
  } catch { return false; }
}

/**
 * The scope of a real, active Stanch fix at wt, or null. Active means: a valid scope file, in the folder fix-prepare
 * would have made for it, and its finding in progress in the store. Any other folder, even one under
 * .stanch-worktrees, is not ours and is left alone.
 */
export function activeScope(wt: string, { inProgress = inProgressInStore }: ActiveOpts = {}): FixScope | null {
  let scope: FixScope;
  try { scope = readScope(wt); } catch { return null; }
  if (scope.version !== SCOPE_VERSION || !isSafeId(scope.id) || !isPreparedWorktree(scope, wt)) return null;
  return inProgress(scope) ? scope : null;
}

/** The reason a write to `target` must be refused inside the fix worktree `wt`, or null when it is allowed. */
function refuseWrite(wt: string, scope: FixScope, cwd: string, target: string): string | null {
  const absolute = path.resolve(cwd, target);
  const lexical = path.relative(wt, absolute);
  const real = path.relative(wt, resolveExisting(absolute));
  if (lexical.startsWith('..') || path.isAbsolute(lexical) || real.startsWith('..') || path.isAbsolute(real)) return `${target} is outside the fix worktree`;
  const symlink = symlinkOnPath(wt, lexical);
  if (symlink) return `${symlink} is a symlink; writes through symlinks are refused`;
  const rel = trackedSpelling(wt, scope.base, lexical.split(path.sep).join('/'));
  const verdict = checkPath(scope, rel, existsAtBase(wt, scope.base, rel));
  return verdict.ok ? null : verdict.reason;
}

export function decide(input: HookInput, opts: ActiveOpts = {}): string | null {
  const toolInput = input.tool_input ?? {};
  const target = toolInput.file_path ?? toolInput.notebook_path;
  const cwd = input.cwd ?? process.cwd();
  const root = fixRoot(cwd) ?? (target === undefined ? null : fixRoot(path.resolve(cwd, target)));
  const scope = root === null ? null : activeScope(root, opts);
  if (root === null || scope === null) {
    return FIXER_AGENT.test(input.agent_type ?? '') ? 'the fixer may only write inside its fix worktree' : null;
  }
  if (target === undefined || target === '') return 'this write names no file path, so it cannot be checked against the fix scope';
  return refuseWrite(root, scope, cwd, target);
}

/** Null is the one JSON value the guard has always refused, because it cannot be read as a tool call. */
function guardParsed(parsed: unknown): string | null {
  if (parsed === null) throw new StanchError(ERROR_CODES.invalidInput, 'The hook input was empty.');
  return decide(parseHookInput(parsed));
}

function runGuard(raw: string): never {
  let parsed: unknown;
  try { parsed = parseJson(raw, 'hook input'); } catch { return process.exit(0); } // text that is not JSON is not a tool call: nothing to guard
  let reason: string | null;
  try { reason = guardParsed(parsed); } catch (error) { reason = `guard error (${errorMessage(error).slice(0, GUARD_ERROR_MAX_LENGTH)}), refusing`; }
  if (reason !== null) deny(reason);
  return process.exit(0);
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('fix-guard.js')) {
  let raw = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk: Buffer | string) => { raw += chunk.toString(); });
  process.stdin.on('end', () => { runGuard(raw); });
}
