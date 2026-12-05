import { asText } from './text.js';
import { DEFAULT_SUGGESTIONS } from './config.js';
import { IDS_ID_DIGITS } from './config.js';

// One place that reads a finding id the way people type it: s-001, S-001, s001, " S-1 " and 1 all mean S-001.
const TYPED_ID = /^(?:S-?)?(\d{1,6})$/i;

const TRAILING_NUMBER = /(\d+)$/;

const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,30}$/;

const numberOf = (id: string): number => Number(TRAILING_NUMBER.exec(id)?.[1] ?? '');

/** The canonical id for what the user typed, or null when it is not an id. */
export function normalizeId(input: unknown): string | null {
  const digits = TYPED_ID.exec(asText(input).trim())?.[1];
  if (digits === undefined || Number(digits) < 1) return null;
  return `S-${String(Number(digits)).padStart(IDS_ID_DIGITS, '0')}`;
}

/** Up to `max` ids from `ids` nearest to the wanted id by number. */
export function closestIds(wanted: unknown, ids: string[], max = DEFAULT_SUGGESTIONS): string[] {
  const wantedId = normalizeId(wanted);
  const known = [...new Set(ids)].filter((id) => normalizeId(id));
  if (wantedId === null) return known.sort((a, b) => numberOf(a) - numberOf(b)).slice(0, max);
  const distance = (id: string): number => Math.abs(numberOf(id) - numberOf(wantedId));
  return known.sort((a, b) => distance(a) - distance(b) || numberOf(a) - numberOf(b)).slice(0, max);
}

/** An id that is safe to put in a branch name and a folder name. */
export const isSafeId = (id: string): boolean => SAFE_ID.test(id);

const OBJECT_ID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;

/**
 * A full git object id, 40 hex characters (sha1) or 64 (sha256). Anything else, such as a branch name, a short id or a
 * value that starts with a dash, is not one. Values from .stanch or the repository must pass this before they reach git,
 * so git can never read one as an option.
 */
export const isObjectId = (value: unknown): value is string => typeof value === 'string' && OBJECT_ID.test(value);
