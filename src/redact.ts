// The one trusted masker for data Stanch did not produce itself: AI envelopes, verify files, claims.
// Every string in the value goes through the same masking the report uses, and a string under a credential-named key
// is masked whatever it looks like. Keys and other values are kept.
import { maskKeyed, maskSecrets } from './secret.js';

/** Keys whose string value is never masked: they hold ids, not secrets. */
const REDACT_KEEP_KEYS: ReadonlySet<string> = new Set(['fingerprint', 'commit', 'stanch', 'kind', 'pass', 'status']);

/** A run token is 32 hex characters; anything else under that key is masked like any value. */
const RUN_TOKEN = /^[0-9a-f]{32}$/;

const maskString = (v: string, mask: (s: string) => string, key: string): string => {
  if (REDACT_KEEP_KEYS.has(key) || (key === 'run' && RUN_TOKEN.test(v))) return v;
  return (key ? maskKeyed(key, v) : null) ?? mask(v);
};

/** Deep copy of parsed JSON with every string masked. */
export function redactDeep(v: unknown, mask: (s: string) => string = maskSecrets, key = ''): unknown {
  if (typeof v === 'string') return maskString(v, mask, key);
  if (Array.isArray(v)) return v.map((x: unknown) => redactDeep(x, mask, key));
  if (typeof v === 'object' && v !== null) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, redactDeep(x, mask, k)]));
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
