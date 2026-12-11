// The help text. One entry per command, so the guide and `stanch help <command>` can never disagree.
import { bold, code, heading, row, text, type Screen } from './ui.js';

interface Command { name: string; args: string; does: string; about: string; options?: readonly (readonly [string, string])[]; example: string; exits: readonly (readonly [string, string])[] }

const OK = ['0', 'it worked'] as const;
const FAILED = ['2', 'a usage error, or the command could not finish'] as const;
const SHARD_OPTIONS = [['--pass=NAME', 'access, money-data, flows, claims, logic or general'], ['--shard=N', 'the shard number, 1 when left out']] as const;
const FIX_EXITS = [OK, ['1', 'the fix or the check did not pass'], FAILED, ['3', 'Stanch refused, as it does for a secret']] as const;

const COMMANDS: readonly Command[] = [
  {
    name: 'scan', args: '[dir]', does: 'read the project and plan the AI review',
    about: 'Reads the project without running it, records what it finds and plans what the AI subagents will read.',
    options: [['--light', 'plan at most 3 AI subagents'], ['--recheck', 'plan only what changed since the last full check'], ['--model=NAME', 'price the estimate for opus, sonnet or haiku'], ['--no-audit', 'skip the dependency check'], ['--no-history', 'skip the git history'], ['--audit-snapshot=FILE', 'read saved dependency advice']],
    example: 'stanch scan . --light', exits: [OK, FAILED],
  },
  {
    name: 'report', args: '[dir]', does: 'write the report and show the verdict',
    about: 'Puts the scan and the AI review together, decides the verdict and writes .stanch/report.md and .stanch/report.html.',
    options: [['--client=NAME', 'name the client in the report'], ['--objective=TEXT', 'say what the check was for'], ['--code-deleted-on=DATE', 'say when the code was deleted, as 2026-12-08']],
    example: 'stanch report .', exits: [OK, FAILED],
  },
  { name: 'status', args: '[dir]', does: 'count the findings and name the next one', about: 'Shows how many findings are open, fixed or stuck, and which one is next.', example: 'stanch status .', exits: [OK, FAILED] },
  { name: 'shards', args: '[dir]', does: 'list review files that are missing', about: 'Lists the planned AI review files that are not written yet.', example: 'stanch shards .', exits: [OK, ['1', 'some are missing'], FAILED] },
  { name: 'progress', args: '[dir] started|done N', does: 'say how far the review is', about: 'Prints one line for review batch N, counted from the files already written.', example: 'stanch progress . done 2', exits: [OK, FAILED] },
  { name: 'checklist', args: '[dir]', does: 'list old findings a subagent must answer', about: 'Prints the findings of the last run that one subagent must confirm or close.', options: SHARD_OPTIONS, example: 'stanch checklist . --pass=access --shard=1', exits: [OK, FAILED] },
  { name: 'reported', args: '[dir]', does: 'list what was already found', about: 'Prints the problems already found in one subagent\'s files, so it does not raise them twice.', options: SHARD_OPTIONS, example: 'stanch reported . --pass=access --shard=1', exits: [OK, FAILED] },
  { name: 'fix-prepare', args: '<dir> <id>', does: 'make a branch and worktree for one fix', about: 'Makes a branch and a worktree for one finding, and records which files the fix may touch.', example: 'stanch fix-prepare . S-001', exits: FIX_EXITS },
  { name: 'fix-finish', args: '<dir> <id>', does: 'commit the fix and scan again', about: 'Checks the change against the allowed files, commits it on the fix branch and scans again.', example: 'stanch fix-finish . S-001', exits: FIX_EXITS },
  { name: 'fix-verify', args: '<dir> <id>', does: 'mark the fix verified if a fresh check proves it', about: 'Reads the fresh check of the fix and marks the finding verified only when that check proves it.', example: 'stanch fix-verify . S-001', exits: FIX_EXITS },
  {
    name: 'gate', args: '<dir> --policy FILE', does: 'run your own release checks on one commit',
    about: 'Copies the commit, runs the checks your policy file names, and shows which release areas passed, failed or were not checked. It runs your project\'s code, and no other Stanch command does. Linux only for now, and early.',
    options: [['--policy FILE', 'your checks, kept in a file outside the project']],
    example: 'stanch gate . --policy ~/gates/shop.json', exits: [['0', 'every required area passed or was accepted'], ['1', 'a required area failed'], ['2', 'a required area was not checked'], ['3', 'the folder or the policy was refused']],
  },
];

const rowsFor = (names: readonly string[]) => COMMANDS.filter((c) => names.includes(c.name)).map((c) => row(c.name, c.does));

export const isCommand = (name: string): boolean => COMMANDS.some((c) => c.name === name);

export const usageOf = (name: string): string => { const c = COMMANDS.find((command) => command.name === name); return c === undefined ? 'stanch <command> [dir]' : `stanch ${c.name} ${c.args}`; };

export const guideScreen = (): Screen => ({
  view: ['help', 'every command'],
  groups: [
    [bold('A launch check for apps built with AI.'), text('Stanch looks for leaked keys, open databases, unchecked admin routes and broken customer flows, and explains them plainly.')],
    [text('In Claude Code, run /stanch:check.')],
    [heading('In Claude Code'), row('/stanch:check', 'check the app before you launch it'), row('/stanch:done', 'list what the app should do, and check it is connected'), row('/stanch:fix ID', 'fix one finding on its own branch'), row('/stanch:status', 'count the findings and name the next one'), row('/stanch:report', 'show the last verdict and report')],
    [heading('In a terminal (no model call)'), ...rowsFor(['scan', 'report', 'status', 'gate'])],
    [heading('Used by the plugin (no model call)'), ...rowsFor(['shards', 'progress', 'checklist', 'reported', 'fix-prepare', 'fix-finish', 'fix-verify'])],
    [heading('Options'), row('-h, --help', 'this guide, or one command after its name'), row('--version', 'the version that is running')],
    [heading('Environment'), row('STANCH_STATE_DIR', 'where Stanch keeps its memory of findings'), row('NO_COLOR', 'set it to turn colour off')],
    [heading('Exit codes'), row('0', 'it worked'), row('1', 'a check found a problem'), row('2', 'a usage error, or the command could not finish'), row('3', 'Stanch refused, as it does for a secret')],
    [text('See one command with stanch help scan.')],
  ],
});

export function commandScreen(name: string): Screen {
  const command = COMMANDS.find((c) => c.name === name);
  if (command === undefined) return guideScreen();
  return {
    view: ['help', command.name],
    groups: [
      [code(usageOf(name))],
      [text(command.about)],
      command.options === undefined ? [] : [heading('Options'), ...command.options.map(([flag, does]) => row(flag, does))],
      [heading('Examples'), code(command.example)],
      [heading('Exit codes'), ...command.exits.map(([n, means]) => row(n, means))],
    ],
  };
}
