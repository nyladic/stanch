// Type guards for what Stanch reads back from its own files in .stanch. Each checks the fields the readers use.
import { isRecord } from './parse.js';
import { PASS_VALUES } from './types.js';
import type { PathHash, Carried, ChecklistFile, EstimateRecord, PassName, PassPlan, RecheckPlan, ScopePlan } from './types.js';

const isNumberPair = (v: unknown): boolean => Array.isArray(v) && v.length === 2 && v.every((n) => typeof n === 'number');
export const isPathHashes = (v: unknown): v is PathHash[] => Array.isArray(v) && v.every((x) => isRecord(x) && typeof x['path'] === 'string' && typeof x['hash'] === 'string');

export function isRecheckPlan(v: unknown): v is RecheckPlan {
  if (!isRecord(v)) return false;
  if (v['state'] === 'fallback') return typeof v['reason'] === 'string';
  if (v['state'] === 'needs-full') return typeof v['reason'] === 'string' && typeof v['changed'] === 'number' && typeof v['planned'] === 'number';
  const lists = ['changed', 'added', 'deleted', 'findingFiles', 'importers', 'reviewed'];
  return v['state'] === 'active' && typeof v['baselineDate'] === 'string' && lists.every((k) => Array.isArray(v[k])) && isPathHashes(v['carriedFiles']);
}

export const isEstimateRecord = (v: unknown): v is EstimateRecord =>
  isRecord(v) && typeof v['files'] === 'number' && typeof v['subagents'] === 'number' && isNumberPair(v['minutes']) && isNumberPair(v['costUsd']) && typeof v['model'] === 'string' && typeof v['basis'] === 'string' && typeof v['startedAt'] === 'string';

export const isCarried = (v: unknown): v is Carried =>
  isRecord(v) && typeof v['date'] === 'string' && Array.isArray(v['findings']) && Array.isArray(v['judged']) && typeof v['notCarried'] === 'number';

export const isChecklistFile = (v: unknown): v is ChecklistFile => isRecord(v) && Array.isArray(v['items']) && Array.isArray(v['doNotRaise']);

export const isScopePlan = (v: unknown): v is ScopePlan => isRecord(v) && isRecord(v['passes']) && PASS_VALUES.every((name) => isRecord(isRecord(v['passes']) ? v['passes'][name] : undefined));

export const passNameOf = (text: string): PassName | undefined => PASS_VALUES.find((name) => name === text);

/** A plan entry for every pass, built from one function. */
export function mapPasses(make: (name: PassName) => PassPlan): Record<PassName, PassPlan> {
  return { access: make('access'), 'money-data': make('money-data'), flows: make('flows'), claims: make('claims'), logic: make('logic'), general: make('general') };
}
