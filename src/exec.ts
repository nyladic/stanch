// Where a tool Stanch starts comes from. The scanned repository is untrusted, so a bare name such as `npm` must never
// mean a file inside it. On Windows a child process looks in its own working directory before PATH, and a PATH entry
// that is empty or relative means the current folder. Every tool is therefore found here, from PATH, and started by its
// full path.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { copyEnv, readEnv } from './env.js';

export interface FindOptions {
  /** PATH to search. Defaults to the environment's. */
  pathEnv?: string;
  platform?: NodeJS.Platform;
  /** PATHEXT on Windows. Defaults to the environment's. */
  pathExt?: string;
  isFile?: (file: string) => boolean;
  /** The real folder behind a path. A path that does not exist is returned as spelled. */
  real?: (dir: string) => string;
}

const DEFAULT_PATHEXT = '.COM;.EXE;.BAT;.CMD';

function isRunnableFile(file: string, platform: NodeJS.Platform): boolean {
  try {
    if (!fs.statSync(file).isFile()) return false;
    if (platform !== 'win32') fs.accessSync(file, fs.constants.X_OK);
    return true;
  } catch { return false; }
}

function realOrSame(dir: string): string {
  try { return fs.realpathSync.native(dir); } catch { return dir; }
}

/**
 * The folders a scanned repository's own tools may live in: the repository itself plus, for a linked worktree or a
 * submodule, the repository that owns it. Only `untrustedRoots` and `distrust` make one, so a caller cannot look a tool up
 * with the project folder alone.
 */
export type Untrusted = readonly string[] & { readonly __untrusted: true };

/** Brand a list of folders as untrusted. Tests and `untrustedRoots` use it; production code asks `untrustedRoots`. */
export const distrust = (...roots: string[]): Untrusted => Object.assign(roots, { __untrusted: true as const });

/** The repository a `gitdir:` line points into, or null. Git writes forward slashes on Windows too, so both kinds count there. */
export function ownerFromGitdir(root: string, target: string, flavor: typeof path.posix = path): string | null {
  const spelled = flavor.sep === '\\' ? target.replaceAll('/', '\\') : target;
  const marks = ['worktrees', 'modules'].map((kind) => spelled.indexOf(['', '.git', kind, ''].join(flavor.sep))).filter((at) => at > 0);
  return marks.length ? flavor.resolve(root, spelled.slice(0, Math.min(...marks))) : null;
}

/**
 * `root`, plus the repository that owns it when `root` is a linked worktree or a submodule. A worktree's gitdir is
 * `<main>/.git/worktrees/x` and a submodule's is `<parent>/.git/modules/x`, which may itself hold worktrees; the first marker
 * from the left names the outermost owner.
 */
export function untrustedRoots(root: string): Untrusted {
  try {
    const link = fs.readFileSync(path.join(root, '.git'), 'utf8');
    const target = /^gitdir:\s*(.+?)\s*$/m.exec(link)?.[1];
    const owner = target === undefined ? null : ownerFromGitdir(root, target);
    if (owner !== null) return distrust(root, owner);
  } catch { /* a plain repository has a .git folder, not a file */ }
  return distrust(root);
}

/** Whether `dir` is `root` or inside it, by real path, so a link into the repository does not hide it. */
function isInside(dir: string, root: string, flavor: typeof path.posix, fold: boolean): boolean {
  const spell = (p: string): string => (fold ? p.toLowerCase() : p);
  const rel = flavor.relative(spell(root), spell(dir));
  // By path component, split with the platform's own separator: a folder named `..tools` is inside, and so is one named
  // `..\\tools` on POSIX, where a backslash is an ordinary name character. Only a first component of exactly `..` leaves.
  const first = rel.split(flavor.sep)[0];
  return rel === '' || (first !== '..' && !flavor.isAbsolute(rel));
}

/**
 * The full path of a tool, or null when PATH has none. `name` with a folder part is the user's own choice and is returned
 * as an absolute path from the current folder. A bare name is looked up only in absolute PATH entries that are not inside
 * `root`, the project being scanned.
 */
export function findTool(name: string, root: Untrusted, options: FindOptions = {}): string | null {
  const platform = options.platform ?? process.platform;
  const win = platform === 'win32';
  const flavor = win ? path.win32 : path.posix;
  if (name.includes('/') || (win && name.includes('\\'))) return flavor.resolve(name);
  const pathEnv = options.pathEnv ?? readEnv('PATH') ?? '';
  const exts = win ? (options.pathExt ?? readEnv('PATHEXT') ?? DEFAULT_PATHEXT).split(';').filter(Boolean) : [''];
  const hasExt = win && flavor.extname(name) !== '';
  const names = win && !hasExt ? exts.map((ext) => name + ext) : [name];
  const isFile = options.isFile ?? ((file: string) => isRunnableFile(file, platform));
  const real = options.real ?? realOrSame;
  const realRoots = [root].flat().map((r) => real(flavor.resolve(r)));
  for (const dir of pathEnv.split(win ? ';' : ':')) {
    const trimmed = win ? dir.replace(/^"|"$/g, '') : dir;
    if (trimmed === '' || !flavor.isAbsolute(trimmed)) continue;
    if (realRoots.some((r) => isInside(real(trimmed), r, flavor, win))) continue;
    for (const candidate of names) {
      const full = flavor.join(trimmed, candidate);
      // The program's own final target must be outside too: a link in a trusted folder may point into the repository.
      if (isFile(full) && !realRoots.some((r) => isInside(real(full), r, flavor, win))) return full;
    }
  }
  return null;
}

/** The name PATH has in this environment: Windows spells it as it likes, and a second spelling would shadow ours. */
export function pathKey(): string {
  return Object.keys(process.env).find((key) => key.toUpperCase() === 'PATH') ?? 'PATH';
}

/**
 * A PATH for a child process: the folder of the running node first, so `#!/usr/bin/env node` finds that node, then only
 * the absolute PATH entries that are not inside `root`. Nothing the repository planted can be found through it.
 */
export function trustedPath(root: Untrusted, options: FindOptions & { execPath?: string } = {}): string {
  const platform = options.platform ?? process.platform;
  const win = platform === 'win32';
  const flavor = win ? path.win32 : path.posix;
  const real = options.real ?? realOrSame;
  const realRoots = [root].flat().map((r) => real(flavor.resolve(r)));
  const execDir = flavor.dirname(options.execPath ?? process.execPath);
  const entries = [execDir, ...(options.pathEnv ?? readEnv('PATH') ?? '').split(win ? ';' : ':')]
    .map((dir) => (win ? dir.replace(/^"|"$/g, '') : dir))
    .filter((dir) => dir !== '' && flavor.isAbsolute(dir) && !realRoots.some((r) => isInside(real(dir), r, flavor, win)));
  return [...new Set(entries)].join(win ? ';' : ':');
}

/** How to start npm. Node cannot start a `.cmd` file without a shell, so on Windows npm runs as node plus npm-cli.js. */
export type NpmLauncher = { file: string; prefix: string[] } | { file?: undefined; reason: string };

export function npmLauncher(found: string | null, options: { platform?: NodeJS.Platform; exists?: (file: string) => boolean; execPath?: string } = {}): NpmLauncher {
  if (found === null) return { reason: 'npm was not found on PATH' };
  const platform = options.platform ?? process.platform;
  if (platform !== 'win32' || !/\.(?:cmd|bat)$/i.test(found)) return { file: found, prefix: [] };
  const exists = options.exists ?? fs.existsSync;
  const cli = path.win32.join(path.win32.dirname(found), 'node_modules', 'npm', 'bin', 'npm-cli.js');
  if (!exists(cli)) return { reason: 'npm is a .cmd file and its npm-cli.js was not found next to it' };
  return { file: options.execPath ?? process.execPath, prefix: [cli] };
}

export type ToolResult = SpawnSyncReturns<string>;

export interface RunOptions {
  cwd: string;
  timeout: number;
  maxBuffer?: number;
  /** The environment to start from. Defaults to the process environment. Its PATH is always replaced. */
  env?: Record<string, string>;
}

const failed = (message: string): ToolResult => ({ pid: 0, output: [], stdout: '', stderr: message, status: null, signal: null, error: new Error(message) });

/**
 * The only place Stanch starts another program, except for `stanch gate` (src/gate/session.ts). The program is found outside every untrusted root, started by its full path
 * (npm as node plus npm-cli.js on Windows), and given a PATH cleaned the same way. A tool that cannot be found or launched
 * comes back as a result with `error` set and is never replaced by a bare name.
 */
export function runTool(name: string, args: string[], roots: Untrusted, options: RunOptions): ToolResult {
  const found = findTool(name, roots);
  if (found === null) return failed(`${name} was not found on PATH outside the repository`);
  const launcher = npmLauncher(found);
  if (launcher.file === undefined) return failed(launcher.reason);
  return spawnSync(launcher.file, [...launcher.prefix, ...args], {
    cwd: options.cwd, encoding: 'utf8', timeout: options.timeout, ...(options.maxBuffer === undefined ? {} : { maxBuffer: options.maxBuffer }),
    env: { ...(options.env ?? copyEnv()), [pathKey()]: trustedPath(roots) },
  });
}
