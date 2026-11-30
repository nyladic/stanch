import { maskSecrets } from './secret.js';
import { KEY_PATTERNS } from './config.js';
import { MASKING } from './config.js';
import { asText } from './text.js';
import { PEM_BLOCK, CREDENTIAL_ASSIGN } from './config.js';
// Secret masking (spec R6). Values of 16 chars or fewer are fully replaced by type and length
// (`[<type> secret, N chars]`); longer values become first4 + `[masked]`.
// secret.ts has its own maskValue that drops the doubled word when the type is "secret": the two wordings are both
// kept in reports and tests, so they stay separate.

export function maskValue(value: unknown, type = 'secret'): string {
  const v = asText(value);
  if (v.length <= MASKING.fullReplaceMaxLength) return `[${type} secret, ${v.length} chars]`;
  return `${v.slice(0, MASKING.keptPrefixLength)}[masked]`;
}

/** Collects every raw secret seen in a run so a final sweep can remove any leftover copy. */
export class Masker {
  raw = new Map<string, string>();
  register(value: string | undefined | null, type = 'secret'): void { if (value && value.length >= MASKING.minRegisteredLength) this.raw.set(value, type); }
  /** Pattern based masking, then sweep of registered raw values. */
  text(text: unknown): string {
    let out = asText(text);
    out = out.replace(PEM_BLOCK, (_m: string, t: string) => `[${t.toLowerCase()} block]`);
    for (const p of KEY_PATTERNS) out = out.replace(p.re, (m: string) => maskValue(m, p.type));
    out = out.replace(CREDENTIAL_ASSIGN, (_m: string, name: string, q: string, val: string) => `${name}=${q}${maskValue(val, 'credential')}${q}`);
    return this.sweep(maskSecrets(out)); // URL passwords, short and unquoted values, any other supported form
  }
  sweep(text: string): string {
    let out = text;
    const vals = [...this.raw.keys()].sort((a, b) => b.length - a.length);
    for (const v of vals) if (out.includes(v)) out = out.split(v).join(maskValue(v, this.raw.get(v)));
    return out;
  }
}
