// The one trusted masker for data Stanch did not produce itself: AI envelopes, verify files, claims.
// Every string in the value goes through the same masking the report uses, and a string under a credential-named key
// is masked whatever it looks like. Property names are masked too; an id key keeps its value only in the shape of an id.
import { maskKeyed, maskSecrets } from './secret.js';

/** Keys that hold ids, not secrets, and the one shape each may take. A value that is not that shape is masked like any other, so a secret placed under one of these keys is not kept. */
const ID_SHAPES: ReadonlyMap<string, RegExp> = new Map([
  ['fingerprint', /^(sha256:)?[0-9a-f]{1,128}$/], ['commit', /^[0-9a-f]{7,64}$/], ['stanch', /^[0-9]{1,3}(\.[0-9]{1,3}){0,2}$/],
  ['kind', /^[a-z][a-z_-]{0,31}$/], ['pass', /^[a-z][a-z-]{0,31}$/], ['status', /^[a-z][a-z_-]{0,31}$/],
]);

const maskString = (v: string, mask: (s: string) => string, key: string): string => {
  if (ID_SHAPES.get(key)?.test(v) === true) return v;
  return (key ? maskKeyed(key, v) : null) ?? mask(v);
};

/** Deep copy of parsed JSON with every string masked. */
export function redactDeep(v: unknown, mask: (s: string) => string = maskSecrets, key = ''): unknown {
  if (typeof v === 'string') return maskString(v, mask, key);
  if (Array.isArray(v)) return v.map((x: unknown) => redactDeep(x, mask, key));
  if (typeof v === 'object' && v !== null) return Object.fromEntries(Object.entries(v).map(([k, x]) => [mask(k), redactDeep(x, mask, k)]));
  return v;
}

/** The same masking applied in place, so a typed value keeps its type. Use this on values Stanch built. */
export function redactInPlace(v: unknown, mask: (s: string) => string = maskSecrets, key = ''): void {
  if (Array.isArray(v)) {
    v.forEach((x: unknown, i) => { if (typeof x === 'string') v[i] = maskString(x, mask, key); else redactInPlace(x, mask, key); });
  } else if (typeof v === 'object' && v !== null) {
    const rec: Record<string, unknown> = Object.fromEntries(Object.entries(v));
    for (const [k, x] of Object.entries(rec)) {
      if (typeof x === 'string') Reflect.set(v, k, maskString(x, mask, k)); else redactInPlace(x, mask, k);
    }
  }
}
