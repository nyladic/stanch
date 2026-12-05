// Where a tool Stanch starts comes from. The scanned repository is untrusted, so a bare name such as `npm` must never
// mean a file inside it. On Windows a child process looks in its own working directory before PATH, and a PATH entry
// that is empty or relative means the current folder. Every tool is therefore found here, from PATH, and started by its
// full path.
import fs from 'node:fs';
import path from 'node:path';
import { readEnv } from './env.js';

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

/** Whether `dir` is `root` or inside it, by real path, so a link into the repository does not hide it. */
function isInside(dir: string, root: string, flavor: typeof path.posix, fold: boolean): boolean {
  const spell = (p: string): string => (fold ? p.toLowerCase() : p);
  const rel = flavor.relative(spell(root), spell(dir));
  return rel === '' || (!rel.startsWith('..') && !flavor.isAbsolute(rel));
}

/**
 * The full path of a tool, or null when PATH has none. `name` with a folder part is the user's own choice and is returned
 * as an absolute path from the current folder. A bare name is looked up only in absolute PATH entries that are not inside
 * `root`, the project being scanned.
 */
export function findTool(name: string, root: string, options: FindOptions = {}): string | null {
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
  const realRoot = real(flavor.resolve(root));
  for (const dir of pathEnv.split(win ? ';' : ':')) {
    const trimmed = win ? dir.replace(/^"|"$/g, '') : dir;
    if (trimmed === '' || !flavor.isAbsolute(trimmed)) continue;
    if (isInside(real(trimmed), realRoot, flavor, win)) continue;
    for (const candidate of names) {
      const full = flavor.join(trimmed, candidate);
      if (isFile(full)) return full;
    }
  }
  return null;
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
