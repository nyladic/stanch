import { prepare, finish, verify } from '../src/fix/flow.js';
import type { Fail, FinishOk, PrepareOk, VerifyOk } from '../src/fix/flow.js';
import { normalizeId } from '../src/ids.js';
import { maskSecrets } from '../src/secret.js';
import { describeError } from '../src/errors.js';
import { EXIT, ERROR_MAX_LENGTH } from '../src/config.js';

function printPrepared(result: Fail | PrepareOk): number {
  if (!result.ok) {
    console.log(maskSecrets(result.message));
    return result.refused ? EXIT.refused : EXIT.failed;
  }
  console.log(`worktree: ${result.worktree}\nbranch: ${result.branch}\nbase: ${result.base}\nallowed: ${result.scope.allowedFiles.join(', ')} and new files in ${result.scope.allowedDirs.join(', ')}`);
  return EXIT.done;
}

function printOutcome(cmd: string, result: Fail | FinishOk | VerifyOk): number {
  console.log(maskSecrets(result.message));
  if (cmd === 'fix-finish' && 'awaiting' in result && result.awaiting) console.log(`status: awaiting re-check\ncommit: ${result.commit}\ncheck: ${result.check}\nrun: ${result.run ?? ''}`);
  return result.ok ? EXIT.done : EXIT.failed;
}

export async function runFix(cmd: string, args: string[]): Promise<number> {
  const [dir, raw] = args;
  const id = raw === undefined ? undefined : (normalizeId(raw) ?? raw);
  if (!dir || !id) { console.error(`usage: stanch ${cmd} <dir> <id>`); return EXIT.usage; }
  try {
    if (cmd === 'fix-prepare') return printPrepared(await prepare(dir, id));
    return printOutcome(cmd, cmd === 'fix-finish' ? await finish(dir, id) : await verify(dir, id));
  } catch (error) { console.error(`stanch ${cmd} failed: ${describeError(error).slice(0, ERROR_MAX_LENGTH)}`); return EXIT.usage; }
}
