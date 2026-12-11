// What `stanch gate` shows at the end. It names what was checked and never says that anything works.
import { posix as path } from 'node:path'; // the gate runs on Linux only
import { exactRow, heading, item, needsYou, plural, row, text, type Line, type Screen } from '../cli/ui.js';
import type { AreaState, Result } from './areas.js';
import type { CheckRecord, GateRecord } from './record.js';

const VERDICTS: Record<Result, (required: readonly AreaState[]) => string> = {
  passed: () => 'Passed. Every required area was checked, or you accepted that it was not.',
  failed: (required) => `Failed. ${plural(required.filter((state) => state.status === 'failed').length, 'required area')} failed.`,
  incomplete: (required) => `Incomplete. ${plural(required.filter((state) => state.status === 'not checked').length, 'required area')} not checked.`,
};

const sentence = (words: string): string => words.replace(/[.\s]+$/, '');

function areaLine(state: AreaState, accepted: ReadonlySet<string>): Line {
  const taken = state.status === 'not checked' && accepted.has(state.area) ? ', accepted' : '';
  if (state.status === 'passed') return row(state.area, state.checks.length === 0 ? 'passed' : `passed by ${state.checks.join(', ')}`);
  return row(state.area, `${state.status}${taken}. ${sentence(state.why)}.`);
}

/** `folder` holds the record and the logs, or is empty when they could not be written. */
export function gateScreen(record: GateRecord, folder: string): Screen {
  const required = record.areas.filter((state) => state.required);
  const accepted = new Set<string>(record.accepted.map((entry) => entry.area));
  const trouble = record.checks.filter((check) => check.outcome !== 'passed');
  const where = (check: CheckRecord): string | undefined => {
    const log = check.canary?.step?.log ?? check.log;
    return log === undefined || folder === '' ? undefined : path.join(folder, log.file);
  };
  const limits = record.checks.filter((check) => check.outcome === 'passed');
  return {
    view: ['gate', record.project, record.commit.slice(0, 9), record.result],
    groups: [
      [needsOr(record.result, VERDICTS[record.result](required))],
      [heading('Required'), ...required.map((state) => areaLine(state, accepted))],
      [heading('Not required'), ...record.areas.filter((state) => !state.required).map((state) => areaLine(state, accepted))],
      trouble.length === 0 ? [] : [heading('Look at these'), ...trouble.map((check) => item(`${check.id} ${check.reason}.`, where(check)))],
      limits.length === 0 ? [] : [heading('What the passed checks leave out'), ...limits.map((check) => row(check.id, check.limits))],
      record.accepted.length === 0 ? [] : [heading('Risks you accepted'), ...record.accepted.map((entry) => row(entry.area, `${sentence(entry.reason)}. Until ${entry.until}.`))],
      [text('Passed means these checks passed on this commit. It does not say that the app works.')],
      folder === '' ? [] : [exactRow('record', path.join(folder, 'record.json'))],
    ],
  };
}

const needsOr = (result: Result, verdict: string): Line => (result === 'passed' ? heading(verdict) : needsYou(verdict));
