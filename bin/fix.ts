import { prepare, finish, verify } from '../src/fix/flow.js';
import type { Fail, FinishOk, PrepareOk, VerifyOk } from '../src/fix/flow.js';
import { normalizeId } from '../src/ids.js';
import { describeError } from '../src/errors.js';
import { EXIT, ERROR_MAX_LENGTH } from '../src/config.js';
import { usageOf } from '../src/cli/help.js';
import { outcomeScreen, preparedScreen } from '../src/cli/screens.js';
import { show, showError } from '../src/cli/ui.js';

function printPrepared(id: string, result: Fail | PrepareOk): number {
  if (!result.ok) {
    show(outcomeScreen(id, result.message), process.stdout);
    return result.refused ? EXIT.refused : EXIT.failed;
  }
  const { worktree, branch, base, scope } = result;
  show(preparedScreen({ id, worktree, branch, base, allowedFiles: scope.allowedFiles, allowedDirs: scope.allowedDirs }), process.stdout);
  return EXIT.done;
}

function printOutcome(cmd: string, id: string, result: Fail | FinishOk | VerifyOk): number {
  const awaiting = cmd === 'fix-finish' && 'awaiting' in result && result.awaiting ? { commit: result.commit, check: result.check, run: result.run ?? '' } : undefined;
  show(outcomeScreen(id, result.message, awaiting), process.stdout);
  return result.ok ? EXIT.done : EXIT.failed;
}

export async function runFix(cmd: string, args: string[]): Promise<number> {
  const [dir, raw] = args;
  const id = raw === undefined ? undefined : (normalizeId(raw) ?? raw);
  if (!dir || !id) {
    showError(`${cmd} needs the project folder and a finding id.`, process.stderr);
    process.stderr.write(`usage: ${usageOf(cmd)}\n`);
    return EXIT.usage;
  }
  try {
    if (cmd === 'fix-prepare') return printPrepared(id, await prepare(dir, id));
    return printOutcome(cmd, id, cmd === 'fix-finish' ? await finish(dir, id) : await verify(dir, id));
  } catch (error) { showError(describeError(error).slice(0, ERROR_MAX_LENGTH), process.stderr); return EXIT.usage; }
}
