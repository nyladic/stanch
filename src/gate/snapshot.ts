// A clean copy of one exact commit. What the checks see is what the commit holds and nothing else.
import fs from 'node:fs';
import path from 'node:path';
import { ERROR_CODES, StanchError } from '../errors.js';
import { readInside } from '../fsutil.js';
import { canonicalPath, isSamePath } from '../paths.js';
import { inside } from '../state-dir.js';
import type { Session } from './session.js';

const GIT_SECONDS = 300;
/** Nothing a repository's own settings name is started, and looking at the owner's folder writes nothing, not even its index. */
const SAFE = ['--no-optional-locks', '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null'] as const;
/** Settings that make git start a program while it compares or checks out files, and that no option switches off. */
const STARTS_PROGRAMS = /^filter\..*\.(?:clean|smudge|process)$/i;
const WHO = ['-c', 'user.name=stanch', '-c', 'user.email=stanch@localhost', '-c', 'commit.gpgsign=false'] as const;

export interface Snapshot { dir: string; commit: string; tree: string }

const refuse = (why: string, hint?: string): never => { throw new StanchError(ERROR_CODES.invalidInput, why, hint); };

/**
 * Run git for the gate itself. The settings are read first, every time, because a check's preparation can change them too.
 * Reading them starts nothing. The home folder is empty, so every setting that shows comes from the project.
 */
async function git(session: Session, cwd: string, args: readonly string[]): Promise<string | null> {
  if (args[0] !== 'config') {
    const settings = await must(session, cwd, ['config', '--list', '--includes', '--name-only', '-z'], 'Git could not read its settings.');
    const starts = settings.split('\0').find((key) => STARTS_PROGRAMS.test(key));
    if (starts !== undefined) return refuse(`The git setting ${starts} of this project starts programs, and only your policy may do that.`);
  }
  const ran = await session.run(['git', ...SAFE, ...args], cwd, GIT_SECONDS);
  return ran.ended.kind === 'exit' && ran.ended.code === 0 ? ran.stdout : null;
}
async function must(session: Session, cwd: string, args: readonly string[], why: string): Promise<string> {
  return (await git(session, cwd, args)) ?? refuse(why);
}

/** The commit checked out in `folder`, once it is certain that nothing there is uncommitted. */
async function cleanCommit(session: Session, folder: string): Promise<{ commit: string; tree: string }> {
  const top = await git(session, folder, ['rev-parse', '--show-toplevel']);
  if (top === null || !isSamePath(canonicalPath(top.trim()), folder)) return refuse(`${folder} is not the top folder of a git repository.`);
  // Looking inside a submodule would use its settings too, so a submodule is refused before anything is compared.
  const index = await must(session, folder, ['ls-files', '-s', '-z'], 'Git could not list the files.');
  if (index.split('\0').some((line) => line.startsWith('160000 '))) return refuse('The gate does not support submodules, and this project has one.');
  const dirty = await must(session, folder, ['status', '--porcelain', '--untracked-files=all', '--ignore-submodules=all'], 'Git could not say whether everything is committed.');
  if (dirty.trim() !== '') return refuse('Something in the folder is not committed, and the gate checks one exact commit.', 'Commit or remove it, then run the gate again.');
  const commit = (await must(session, folder, ['rev-parse', '--verify', 'HEAD^{commit}'], 'There is no commit to check.')).trim();
  const tree = (await must(session, folder, ['rev-parse', '--verify', `${commit}^{tree}`], 'There is no commit to check.')).trim();
  return { commit, tree };
}

/** Refuse what would make the copy differ from the commit, or let a check reach out of it by following a link. */
async function refuseOddEntries(session: Session, dir: string): Promise<void> {
  const listed = await must(session, dir, ['ls-tree', '-r', '-z', 'HEAD'], 'Git could not list the commit.');
  for (const line of listed.split('\0').filter(Boolean)) {
    const tab = line.indexOf('\t');
    const [mode] = line.slice(0, tab).split(' ');
    const name = line.slice(tab + 1);
    if (mode === '160000') refuse(`The gate does not support submodules, and ${name} is one.`);
    if (path.basename(name) === '.gitattributes' && /\bfilter=lfs\b/.test(readInside(dir, name).toString('utf8'))) refuse('The gate does not support files kept in Git LFS.');
    if (mode === '120000') {
      const target = path.resolve(path.dirname(path.join(dir, name)), fs.readlinkSync(path.join(dir, name)));
      let real = target;
      try { real = canonicalPath(path.join(dir, name)); } catch { /* a link to nothing */ }
      if (!inside(target, dir) || !inside(real, dir)) refuse(`The link ${name} leads out of the project, so a check could change files outside it.`);
    }
  }
}

export async function takeSnapshot(session: Session, folder: string): Promise<Snapshot> {
  const { commit, tree } = await cleanCommit(session, folder);
  const dir = path.join(session.scratch, 'src');
  await must(session, session.scratch, ['clone', '-q', '--no-local', '--no-checkout', folder, dir], 'The commit could not be copied.');
  await must(session, dir, ['checkout', '-q', '--detach', commit], 'The commit could not be checked out.');
  const at = await must(session, dir, ['rev-parse', 'HEAD', 'HEAD^{tree}'], 'The copy could not be read.');
  const changed = await must(session, dir, ['status', '--porcelain', '--untracked-files=all'], 'The copy could not be read.');
  if (at.trim() !== `${commit}\n${tree}` || changed.trim() !== '') refuse('The copy does not match the commit.');
  // The copy must not be able to push to, or fetch from, the folder it came from.
  await must(session, dir, ['remote', 'remove', 'origin'], 'The copy could not be cut off from the folder.');
  await refuseOddEntries(session, dir);
  return { dir, commit, tree };
}

/** A fresh copy of the prepared snapshot, for one check. */
export async function copyOf(session: Session, snapshot: Snapshot, name: string): Promise<string> {
  const dir = session.folder(name);
  const ran = await session.run(['cp', '-a', '--reflink=auto', `${snapshot.dir}/.`, dir], session.scratch, GIT_SECONDS);
  if (ran.ended.kind !== 'exit' || ran.ended.code !== 0) refuse('The project could not be copied for a check.');
  return dir;
}

/** Plant a fault in a copy and commit it there, so a tool that reads the commit sees it too. False when the patch does not fit. */
export async function plant(session: Session, dir: string, patchText: string, name: string): Promise<boolean> {
  const file = path.join(session.scratch, `${name}.patch`);
  fs.writeFileSync(file, patchText, { mode: 0o600 });
  await git(session, dir, ['update-index', '-q', '--refresh']);
  if ((await git(session, dir, ['apply', '--index', '--whitespace=nowarn', file])) === null) return false;
  return (await git(session, dir, [...WHO, 'commit', '-q', '-m', 'planted fault'])) !== null;
}
