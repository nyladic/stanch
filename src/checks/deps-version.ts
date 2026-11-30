
const VERSION_PARTS = /(\d+)(?:\.(\d+))?(?:\.(\d+))?/;

const UPPER_BOUND = /<\s*(\d[\w.+-]*)/;

const INCLUSIVE_UPPER_BOUND = /<=\s*\d[\w.+-]*/g;

const LOWER_BOUND = /(?:>=|>)\s*(\d[\w.+-]*)/;
// Version numbers as advisories write them, and the vulnerable ranges they come with.

export type Version = readonly [number, number, number];

/** The first three numbers of a version string, or null when it holds none. */
export function parseVersion(text: string | undefined): Version | null {
  const match = VERSION_PARTS.exec(text ?? '');
  return match ? [Number(match[1]), Number(match[2] ?? 0), Number(match[3] ?? 0)] : null;
}

export function compareVersions(a: Version, b: Version): number {
  for (let part = 0; part < 3; part++) {
    if (a[part] !== b[part]) return (a[part] ?? 0) - (b[part] ?? 0);
  }
  return 0;
}

export const formatVersion = (version: Version): string => version.join('.');

interface RangeBound { upper: Version; holdsInstalled: boolean }

function boundOf(alternative: string, installed: Version | null): RangeBound | null {
  const upperMatch = UPPER_BOUND.exec(alternative.replace(INCLUSIVE_UPPER_BOUND, ''));
  if (!upperMatch) return null;
  const upper = parseVersion(upperMatch[1]);
  if (!upper) return null;
  const lowerMatch = LOWER_BOUND.exec(alternative);
  const lower = lowerMatch ? parseVersion(lowerMatch[1]) : null;
  const holdsInstalled = installed !== null && (!lower || compareVersions(installed, lower) >= 0) && compareVersions(installed, upper) < 0;
  return { upper, holdsInstalled };
}

/** Upper bound (the first patched version) of the vulnerable range alternative that holds `installed`, else the lowest bound. */
export function patchedFrom(range: string, installed: Version | null): Version | null {
  const bounds = range.split('||').map((alternative) => boundOf(alternative, installed)).filter((bound): bound is RangeBound => bound !== null);
  const holding = bounds.find((bound) => bound.holdsInstalled);
  if (holding) return holding.upper;
  if (installed) return null;
  return bounds.sort((a, b) => compareVersions(a.upper, b.upper))[0]?.upper ?? null;
}
