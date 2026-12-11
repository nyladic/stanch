// Every screen Stanch prints, kept as a golden file and checked against the style Tabstop and Connect share.
// To accept a deliberate change, run the suite once with STANCH_GOLDEN=write and read the diff.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { commandScreen, guideScreen } from '../src/cli/help.js';
import { AREAS, REQUIRED_AREAS } from '../src/gate/areas.js';
import { gateScreen } from '../src/gate/screen.js';
import { outcomeScreen, preparedScreen, reportScreen, scanScreen, shardsScreen, statusScreen } from '../src/cli/screens.js';
import { draw, lookOf, showError, type Screen } from '../src/cli/ui.js';
import { stanchVersion } from '../src/version.js';
import { PEM_RSA_CANARY, STRIPE_LIVE_CANARY } from './fake-secrets.js';
import { BUILT, f, repo, ROOT, scanEnv, type Raw } from './helpers.js';

const PLAIN = { color: false, blue: '1', width: 96 };
const COLOUR = { color: true, blue: '1;38;5;63', width: 96 };
const found = [f({ severity: 'critical', title: 'A live secret key is written into your code', file: 'config.go', line: 12 }), f({ severity: 'high' }), f({ severity: 'low', devOnly: true }), f({ severity: 'low', noted: true })];
const scanOf = (o: Raw = {}): Raw => scanEnv(found, { scope: ['a.ts', 'b.ts'], stack: { name: 'Next.js', supported: true }, tools: { fileList: 'git', git: 'ran', npmAudit: 'skipped: no package-lock.json', osvScanner: 'not installed' }, ...o });
const ESTIMATE: Raw = { files: 42, subagents: 8, minutes: [4, 15], costUsd: [2.4, 7.1], model: 'Opus 5.5', runs: 26, basis: 'based on 26 measured runs, 1 and 3 December 2026', startedAt: '' };
const mapOf = (recheck?: Raw, estimate: Raw = ESTIMATE): Raw => ({ scopePlan: { recheck }, estimate });
const stored = (o: Raw = {}): Raw => ({ id: 'S-001', status: 'open', severity: 'high', title: 'Admin route has no login check', file: 'app/admin/route.ts', line: 4, check: 'auth.admin', ...o });

const gateRecord = (result: string, over: Raw = {}): Raw => ({
  project: 'shop', commit: 'abc123456789', result, accepted: [{ area: 'release-gate', reason: 'I read the review myself.', until: '2027-01-15' }],
  areas: AREAS.map((area) => ({ area, required: REQUIRED_AREAS.some((name) => name === area), checks: ['tests'], status: 'passed', why: '', ...over[area] })),
  checks: [{ id: 'tests', outcome: 'passed', reason: '', limits: 'Only what the tests cover.' }, ...(over.checks ?? [])],
});
const NOT_READ: Raw = { 'release-gate': { status: 'not checked', checks: [], why: 'The independent review and GitHub checks are not read yet' }, evidence: { checks: [] } };

const SCREENS: Record<string, Screen> = {
  'help-gate': commandScreen('gate'),
  'gate-passed': gateScreen(gateRecord('passed', NOT_READ), '/home/me/.local/state/stanch/0123456789abcdef/gate/run'),
  'gate-failed': gateScreen(gateRecord('failed', { ...NOT_READ, database: { status: 'not applicable', checks: [], why: 'It keeps none.' }, concurrency: { status: 'failed', checks: ['races'], why: 'races failed with exit code 66' }, checks: [{ id: 'races', outcome: 'failed', reason: 'failed with exit code 66', limits: 'Only races the tests reach.', log: { file: 'races.log' } }] }), '/home/me/.local/state/stanch/0123456789abcdef/gate/run'),
  'gate-incomplete': gateScreen(gateRecord('incomplete', { ...NOT_READ, security: { status: 'not checked', checks: [], why: 'No check covers it' } }), ''),
  help: guideScreen(),
  'help-scan': commandScreen('scan'),
  'help-fix-prepare': commandScreen('fix-prepare'),
  'scan-full': scanScreen(scanOf(), mapOf(), { light: false, seconds: '1.4' }),
  'scan-light': scanScreen(scanOf({ stack: { name: 'other', supported: false }, findings: [] }), mapOf(undefined, undefined), { light: true, seconds: '0.2' }),
  'scan-errors': scanScreen(scanOf({ status: 'failed', errors: ['files changed during the scan'] }), mapOf({ state: 'fallback', reason: 'There is no earlier complete full check to compare with, so this is a full check.' }), { light: false, seconds: '1.4' }),
  'scan-recheck': scanScreen(scanOf(), mapOf({ state: 'active', changed: ['a.ts'], deleted: [], reviewed: ['a.ts', 'b.ts'], carriedFiles: ['c.ts'], baselineDate: '2026-12-03T10:00:00Z' }), { light: false, seconds: '1.4' }),
  'scan-needs-full': scanScreen(scanOf(), mapOf({ state: 'needs-full', reason: 'More than a third of the planned files changed.' }), { light: false, seconds: '1.4' }),
  'status-none': statusScreen({ records: [], next: null, inconclusive: false }),
  'status-open': statusScreen({ records: [stored(), stored({ status: 'wont_fix' })], next: stored(), inconclusive: true }),
  'status-secret': statusScreen({ records: [stored()], next: stored({ check: 'secrets.stripe' }), inconclusive: false }),
  'status-clear': statusScreen({ records: [stored({ status: 'fixed' })], next: null, inconclusive: false }),
  'report-not-yet': reportScreen({ verdict: 'not yet', blockers: Array.from({ length: 7 }, () => found[0]), unfinished: ['AI pass access'] }),
  'report-go': reportScreen({ verdict: 'go', blockers: [], unfinished: [] }),
  'shards-missing': shardsScreen(['ai-access.json', 'ai-logic.json']),
  'shards-present': shardsScreen([]),
  'fix-prepared': preparedScreen({ id: 'S-001', worktree: '/home/me/My Apps/.stanch-worktrees/shop-S-001', branch: 'stanch/fix-S-001', base: 'abc1234', allowedFiles: ['app/admin/route.ts'], allowedDirs: ['app/admin'] }),
  'fix-awaiting': outcomeScreen('S-001', 'Committed abc1234. The check is gone and no new serious finding appeared.', { commit: 'abc1234', check: 'auth.admin', run: '0123456789abcdef' }),
  'fix-refused': outcomeScreen('S-001', 'S-001 is a secret. Stanch never edits secrets.\nDo these steps yourself.\n1. Create a new key.'),
};

for (const [name, screen] of Object.entries(SCREENS)) {
  test(`screen ${name} matches its golden file, plain and coloured`, () => {
    for (const [file, look] of [[`${name}.txt`, PLAIN], [`${name}.colour.txt`, COLOUR]] as const) {
      const golden = path.join(ROOT, 'test', 'golden', file);
      const got = draw(screen, look);
      if (process.env['STANCH_GOLDEN'] === 'write') fs.writeFileSync(golden, got);
      assert.equal(got, fs.readFileSync(golden, 'utf8').replaceAll('\r\n', '\n'), file);
    }
  });

  test(`screen ${name} follows the shared style`, () => {
    const plain = draw(screen, PLAIN);
    assert.equal(draw(screen, COLOUR).replace(/\x1b\[[\d;]*m/g, ''), plain, 'colour carries no meaning of its own');
    assert.doesNotMatch(plain, /\x1b|;/);
    assert.doesNotMatch(plain, /[a-z]: /i, 'no colon inside a sentence or after a label');
    assert.doesNotMatch(plain, /\n\n\n| $|\t/m);
    assert.match(plain, /^Stanch · [^\n]+\n\n[\s\S]*[^\n]\n$/);
    assert.ok(plain.split('\n').every((line) => line.length <= 96), 'fits the width');
  });
}

test('a path with spaces is kept whole, and a long one is never cut', () => {
  const worktree = `/home/me/My  Apps/${'deep/'.repeat(30)}shop`;
  assert.ok(draw(preparedScreen({ id: 'S-001', worktree, branch: 'b', base: 'c', allowedFiles: ['a b.ts'], allowedDirs: ['x'] }), PLAIN).includes(`worktree    ${worktree}\n`));
});

test('colour needs a real terminal, and NO_COLOR, a dumb terminal or a pipe turns it off', () => {
  const look = (tty: boolean, env: Record<string, string>) => lookOf({ write: () => true, isTTY: tty, columns: 80 }, (name) => env[name]);
  assert.equal(look(true, { TERM: 'xterm' }).color, true);
  assert.equal(look(true, { TERM: 'xterm', NO_COLOR: '1' }).color, false);
  assert.equal(look(true, { TERM: 'dumb' }).color, false);
  assert.equal(look(false, { TERM: 'xterm' }).color, false);
  assert.deepEqual([look(true, { COLORTERM: 'truecolor' }).blue, look(true, { TERM: 'xterm-256color' }).blue, look(true, { TERM: 'xterm' }).blue], ['1;38;2;91;108;255', '1;38;5;63', '1']);
  assert.deepEqual([look(true, {}).width, look(false, {}).width], [80, 96]);
});

test('what a repository supplies cannot print a secret or a terminal escape', () => {
  const shown = draw(outcomeScreen('S-001', `\x1b[2J password=hunter2hunter ${STRIPE_LIVE_CANARY}\nnext`), PLAIN);
  assert.doesNotMatch(shown, /\x1b|hunter2hunter/);
  assert.ok(!shown.includes(STRIPE_LIVE_CANARY));
  const key = draw(outcomeScreen('S-001', `Git could not commit the fix. ${PEM_RSA_CANARY}`), PLAIN);
  for (const line of PEM_RSA_CANARY.split('\n').slice(1, -1)) assert.ok(!key.includes(line), 'a line inside a private key was shown');
});

const run = (...args: string[]) => spawnSync(process.execPath, [path.join(BUILT, 'bin', 'stanch.js'), ...args], { encoding: 'utf8', cwd: repo({ 'a.ts': 'x\n' }) });

test('help goes to standard output, and every spelling of it agrees', () => {
  const guide = run('help');
  assert.equal(guide.status, 0); assert.equal(guide.stderr, '');
  assert.equal(guide.stdout, draw(guideScreen(), PLAIN));
  for (const flag of ['-h', '--help']) assert.equal(run(flag).stdout, guide.stdout);
  for (const args of [['help', 'scan'], ['scan', '--help'], ['scan', '-h']]) assert.equal(run(...args).stdout, draw(commandScreen('scan'), PLAIN));
});

test('--version names the version, and no command at all shows the status', () => {
  assert.equal(run('--version').stdout, `stanch ${stanchVersion()}\n`);
  assert.equal(run().stdout, run('status').stdout);
});

test('a mistake is a plain sentence on standard error, with exit code 2', () => {
  for (const [args, said] of [[['bogus'], /^Stanch has no command bogus\. Run stanch help/], [['scan', 'no-such-folder'], /^no-such-folder is not a folder\./], [['fix-prepare'], /^fix-prepare needs the project folder and a finding id\.\nusage: stanch fix-prepare <dir> <id>\n$/]] as const) {
    const out = run(...args);
    assert.equal(out.status, 2); assert.equal(out.stdout, ''); assert.match(out.stderr, said);
  }
  let red = '';
  showError('It broke.', { write: (text) => { red += text; }, isTTY: true, columns: 80 });
  assert.match(red, /It broke\./);
});
