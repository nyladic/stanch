// Fix scope: which paths a single-finding fix may touch. Shared by fix-prepare, fix-finish and the guard hook.
import path from 'node:path';
import fs from 'node:fs';
import { git } from '../git.js';
import { readJsonFile } from '../fsutil.js';
import { parseFixScope } from '../parse.js';
import type { FixScope } from '../types.js';
import { DATABASE_MIGRATIONS_DIR, LOCKS } from '../config.js';
import { SCOPE_GIT_TIMEOUTS_MS } from '../config.js';

/** Always denied, whatever the finding says. Matched case-insensitively against the path relative to the worktree. */
const DENIED: readonly string[] = [
  '**/test/**', '**/tests/**', '**/__tests__/**', '**/__mocks__/**', '**/spec/**', '**/specs/**', '**/e2e/**', '**/fixtures/**',
  '**/*.test.*', '**/*.spec.*', '**/spec*.md', '**/*-spec.md', 'docs/spec*',
  '.stanch*', '.stanch*/**', '**/.stanch*/**', '.git', '.git/**',
  '.env*', '**/.env*', ...LOCKS.map((l) => `**/${l}`),
  '.github/**', '.gitlab-ci.yml', '.circleci/**', '.travis.yml', 'azure-pipelines.yml', 'bitbucket-pipelines.yml', 'Jenkinsfile', '.buildkite/**',
  '**/Dockerfile*', '**/docker-compose*', '**/compose.y*ml', '**/.dockerignore',
  '.claude-plugin/**', '.claude/**', 'hooks/hooks.json', 'src/hooks/fix-guard.ts', 'dist/src/hooks/fix-guard.js', 'bin/stanch.ts', 'bin/report.ts', 'dist/bin/stanch.js', 'dist/bin/report.js', 'agents/fixer.md', 'skills/fix/**', 'skills/check/**', 'skills/status/**', 'skills/report/**',
];

const CASE_INSENSITIVE_PLATFORMS: readonly string[] = ['darwin', 'win32'];

const SCOPE_MIGRATIONS = '**/migrations/**';

/** Glob to RegExp: ** crosses folders, * and ? do not. */
export function globRe(glob: string): RegExp {
  let pattern = '';
  for (let index = 0; index < glob.length; index++) {
    const char = glob.charAt(index);
    if (char === '*' && glob.charAt(index + 1) === '*') {
      if (glob.charAt(index + 2) === '/') {
        // `**/**/` means what `**/` means; leaving the repeats in makes the regex backtrack in polynomial time.
        const open = '(?:.*/)?';
        if (!pattern.endsWith(open)) pattern += open;
        index += 2;
      } else { if (!pattern.endsWith('.*')) pattern += '.*'; index += 1; }
    } else if (char === '*') pattern += '[^/]*';
    else if (char === '?') pattern += '[^/]';
    else pattern += char.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${pattern}$`, 'i');
}
const matches = (globs: readonly string[], rel: string): boolean => globs.some((glob) => globRe(glob).test(rel));
export const normRel = (p: unknown): string => path.posix.normalize(String(p).split(path.sep).join('/')).replace(/^\.\//, '');

export function buildScope({ id, finding, base, branch, projectDir }: { id: string; finding: { file?: string | undefined; class?: string | undefined }; base: string; branch: string; projectDir: string }): FixScope {
  const file = normRel(finding.file);
  const db = finding.class === 'database';
  const dirs = new Set([path.posix.dirname(file)]);
  if (db) dirs.add(DATABASE_MIGRATIONS_DIR);
  return {
    version: 1, id, branch, base, projectDir,
    allowedFiles: [file], allowedDirs: [...dirs],
    // a new file in an allowed dir is fine; an existing one must be named by the finding
    denied: db ? [...DENIED] : [...DENIED, SCOPE_MIGRATIONS],
    deniedExisting: db ? [SCOPE_MIGRATIONS] : [],
  };
}

/** Is a worktree-relative path writable under this scope? existsAtBase says whether the base commit has it. */
export function checkPath(scope: FixScope, relIn: string, existsAtBase: boolean): { ok: true } | { ok: false; reason: string } {
  const rel = normRel(relIn);
  if (rel.startsWith('../') || rel === '..' || path.posix.isAbsolute(rel)) return { ok: false, reason: `${rel} is outside the fix worktree` };
  if (matches(scope.denied, rel)) return { ok: false, reason: `${rel} is a protected path (tests, specs, Stanch state, env files, lockfiles, CI, Docker, migrations and Stanch's own files are never editable by a fix)` };
  if (scope.allowedFiles.includes(rel)) return { ok: true }; // exact: on a case-sensitive system src/FOO.ts is not src/foo.ts
  if (existsAtBase && matches(scope.deniedExisting, rel)) return { ok: false, reason: `${rel} is an existing migration other than the one the finding names; add a NEW migration file instead` };
  if (!existsAtBase && scope.allowedDirs.includes(path.posix.dirname(rel))) return { ok: true };
  return { ok: false, reason: `${rel} is outside the scope of ${scope.id}: allowed are ${scope.allowedFiles.join(', ')} and new files in ${scope.allowedDirs.join(', ')}` };
}

/** macOS and Windows file systems fold case by default; Linux does not. */
export const caseInsensitiveFs = CASE_INSENSITIVE_PLATFORMS.includes(process.platform);
/**
 * The spelling git tracks for a path. On a case-insensitive system `SRC/Foo.ts` and `src/foo.ts` are one file, so the
 * path is compared as git spells it; on a case-sensitive one the path is returned as given.
 */
export function trackedSpelling(wt: string, base: string, rel: string, { insensitive = caseInsensitiveFs }: { insensitive?: boolean } = {}): string {
  const p = normRel(rel);
  if (!insensitive) return p;
  const listing = git(wt, ['ls-tree', '-r', '--name-only', '-z', base], { timeout: SCOPE_GIT_TIMEOUTS_MS.listTree });
  if (listing.status !== 0) return p;
  const lower = p.toLowerCase();
  return listing.stdout.split('\0').find((tracked) => tracked !== '' && tracked.toLowerCase() === lower) ?? p;
}

export function existsAtBase(wt: string, base: string, rel: string): boolean {
  return git(wt, ['cat-file', '-e', `${base}:${normRel(rel)}`], { timeout: SCOPE_GIT_TIMEOUTS_MS.catFile }).status === 0;
}

const lstatOrNull = (target: string): fs.Stats | null => { try { return fs.lstatSync(target); } catch { return null; } };

/** First symlink on the way from root down to rel (existing components only), or null. */
export function symlinkOnPath(root: string, rel: string): string | null {
  let cur = root;
  for (const part of normRel(rel).split('/')) {
    cur = path.join(cur, part);
    const stats = lstatOrNull(cur);
    if (stats === null) return null;
    if (stats.isSymbolicLink()) return path.relative(root, cur);
  }
  return null;
}
export const readScope = (wt: string): FixScope => parseFixScope(readJsonFile(path.join(wt, '.stanch-fix', 'scope.json')));
