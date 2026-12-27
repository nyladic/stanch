// The one secret matcher. The scan's final sweep, the report masker and the pre-commit staged check all use it, so
// what is masked and what is refused can never drift apart. Order of trust: exact formats, then URL userinfo, then
// credential-named key/value pairs in any common syntax. A placeholder is an exact known form, never a substring.
import { MASKING } from './config.js';
import { asText } from './text.js';
import { CODE_EXTENSIONS } from './langs.js';

/** Whole words in a key that mark it as a credential. */
const CREDENTIAL_WORDS: ReadonlySet<string> = new Set(['password', 'passwd', 'pwd', 'pw', 'pass', 'passphrase', 'secret', 'token', 'apikey', 'privatekey', 'secretkey', 'accesskey', 'auth', 'credential']);

/** Word sequences that mark a key as a credential. */
const CREDENTIAL_WORD_SEQUENCES: readonly (readonly string[])[] = [
  ['api', 'key'], ['private', 'key'], ['secret', 'key'], ['access', 'key'], ['client', 'secret'], ['signing', 'key'], ['encryption', 'key'], ['service', 'role', 'key'], ['master', 'key'],
];

/** Values that are never real secrets, given as the end of a stored value or an environment lookup. */
const ENV_REFERENCE = /^(?:process\.env|import\.meta\.env|Deno\.env|env\.|os\.environ|os\.getenv)/;

/** Stanch's own redaction tokens. Only these count as already masked. */
const MASK_TOKEN_SOURCE = String.raw`\[(?:[A-Za-z0-9_ -]+ )?secret, \d+ chars\]`;

const KNOWN: [string, RegExp, boolean?][] = [
  ['private key', /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, true],
  ['jwt', /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}/g],
  ['sk_live', /\bsk_live_[A-Za-z0-9]{4,}/g],
  ['rk_live', /\brk_live_[A-Za-z0-9]{4,}/g],
  ['whsec', /\bwhsec_[A-Za-z0-9]{4,}/g],
  ['sb_secret', /\bsb_secret_[A-Za-z0-9_-]{4,}/g],
  ['anthropic', /\bsk-ant-[A-Za-z0-9_-]{6,}/g],
  ['openai', /\bsk-[A-Za-z0-9_-]{16,}/g],
  ['github', /\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})/g],
  ['aws', /\b(?:AKIA|ASIA)[A-Z0-9]{12,}\b/g],
];

/**
 * A file name read as a key: "AuthController.php:47" has the credential word "auth" in it. Only a line reference after it is not a secret; any other value
 * under such a key is masked (auth.json, secret.env and password.txt are real Secret data keys).
 * A file name has a dot and a known code or config extension as its last part (auth.ts, auth.sh), or a known extension followed by one environment or backup
 * suffix (secret.env.local, .env.production). config.json.token and app.auth.token are not file names: their last part is no extension and no such suffix.
 */
const FILE_EXTENSIONS: ReadonlySet<string> = new Set([...CODE_EXTENSIONS, 'json', 'yml', 'yaml', 'toml', 'env', 'ini', 'conf', 'xml', 'html', 'md', 'sql', 'txt', 'gradle', 'plist', 'properties', 'sh', 'bash', 'zsh', 'cfg']);
const FILE_SUFFIXES: ReadonlySet<string> = new Set(['local', 'dev', 'development', 'prod', 'production', 'test', 'testing', 'staging', 'stage', 'example', 'sample', 'template', 'dist', 'bak', 'orig', 'old', 'backup', 'tmp']);
export function isFileName(key: string): boolean {
  const parts = key.toLowerCase().split('.');
  if (parts.length < 2) return false;
  const last = parts.at(-1) ?? '';
  if (FILE_EXTENSIONS.has(last)) return true;
  return parts.length >= 3 && FILE_SUFFIXES.has(last) && FILE_EXTENSIONS.has(parts.at(-2) ?? '');
}
/** Digits, optionally :digits (a column), then at most one ":" or "." (a diagnostic's colon, or the end of a sentence). Any other character after the digits makes it a value. */
const LINE_REFERENCE = /^\d+(?::\d+)?[:.]?$/;
/**
 * The one place that decides a value after a file-named key is not a secret: it is a bare line (and column) reference written after a colon ("auth.ts:47", "auth.ts: 47:9").
 * A quoted value or an = assignment is data, never a location, so it is not exempt whatever it holds.
 */
export const isLineReference = (key: string, value: string, separator: string, quoted: boolean): boolean =>
  !quoted && separator.includes(':') && !separator.includes('=') && isFileName(key) && LINE_REFERENCE.test(value);

// key, optional quotes (also JSON escaped inside a string), separator, then a quoted value of any length or a bare one.
// Quoted values are escape-aware: inside them \" and \' never end the value, only the first unescaped matching quote does
// (a value opened with \" inside a JSON string ends at \" and skips \\\"). A quote that never closes masks to the end of the line.
const KEYPART = String.raw`(\\?["']?)(?<![\w.-])([A-Za-z0-9_.-]+)(\\?["']?)(\s*[:=]\s*)`;

// Linear: at every position at most one of the three alternatives applies (three backslashes and a character; a backslash that
// does not start that and is not followed by the quote; any other character), so a failed match cannot be retried another way.
const QA = String.raw`\\(?<aq>["'\x60])(?<av>(?:\\\\\\[^\n]|(?!\\\\\\[^\n])\\(?!\k<aq>)|[^\\\n])*?)\\\k<aq>`;

const QB = String.raw`(?<bq>["'\x60])(?<bv>(?:\\[^\n]|[^\\\n])*?)\k<bq>`;

const QC = String.raw`(?<ce>\\?)(?<cq>["'\x60])(?<cv>[^\n]*)`;

const BARE = String.raw`(?![{(\s])(?<bare>\$\{[^}\s]*\}|(?:\[masked\]|[^\s"'\x60,;)}\]&])+)`;

// scheme://userinfo@ found without a regex, so a scheme of any length is read and the work stays linear: every "://" is found with
// indexOf, its scheme run is walked back once, and its userinfo run forward once (neither run can contain "/", so runs never overlap).
// Same matches as /\b([a-z][a-z0-9+.-]*:\/\/)([^\s\/?#"'`<>]+)@/gi.
const SCHEME_CHAR = /[a-z0-9+.-]/i;
const LETTER = /[a-z]/i;
const WORD = /\w/;
const USERINFO_CHAR = /[^\s/?#"'`<>]/;
function replaceUserinfo(text: string, replace: (match: string, scheme: string, info: string) => string): string {
  let out = '';
  let last = 0;
  let from = 0;
  for (;;) {
    const colon = text.indexOf('://', from);
    if (colon === -1) break;
    from = colon + 3;
    let runStart = colon;
    while (runStart > last && SCHEME_CHAR.test(text.charAt(runStart - 1))) runStart--;
    let start = runStart;
    while (start < colon && !(LETTER.test(text.charAt(start)) && (start === 0 || !WORD.test(text.charAt(start - 1))))) start++;
    if (start === colon) continue;
    let end = from;
    while (end < text.length && USERINFO_CHAR.test(text.charAt(end))) end++;
    let at = end - 1;
    while (at >= from + 1 && text.charAt(at) !== '@') at--;
    if (at < from + 1 || text.charAt(at) !== '@') continue;
    out += text.slice(last, start) + replace(text.slice(start, at + 1), text.slice(start, from), text.slice(from, at));
    last = at + 1;
    from = last;
  }
  return out + text.slice(last);
}

// Stanch's own redaction tokens, and nothing else, count as already masked. "..." in a value is part of the value.
const TOKEN = MASK_TOKEN_SOURCE;
const EXACT = [new RegExp(`^${TOKEN}$`), /^.{4}\[masked\]$/s, /^\[private key masked\]$/, /^\[[a-z0-9_ ]+ block\]$/, /^\[userinfo masked\]$/];
const done = (v: string): boolean => EXACT.some((re) => re.test(v));

/** Exact placeholders only: empty, changeme, your-...-here, xxx..., <...>, ${...}, example. */
export function isPlaceholderValue(v: unknown): boolean {
  const s = asText(v).trim();
  return s === '' || /^changeme$/i.test(s) || /^your[-_ ].*[-_ ]here$/i.test(s) || /^x{3,}$/i.test(s) || /^<[^<>]*>$/.test(s) || /^\$\{[^}]*\}$/.test(s) || /^example$/i.test(s);
}

export function maskValue(v: string, type = 'secret'): string {
  return v.length <= MASKING.fullReplaceMaxLength ? `[${type} secret, ${v.length} chars]`.replace('secret secret', 'secret') : `${v.slice(0, MASKING.keptPrefixLength)}[masked]`;
}

// Whole word parts of a key: snake, kebab, dotted and camelCase all split into lower case parts.
const parts = (k: string): string[] => k.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
/** Does this key name a credential, by whole word parts? */
export function isCredentialKey(key: string): boolean {
  const p = parts(key);
  // A plural names the same thing (credentials, secrets, tokens, passwords).
  if (p.some((x) => CREDENTIAL_WORDS.has(x) || (x.endsWith('s') && CREDENTIAL_WORDS.has(x.slice(0, -1))))) return true;
  return CREDENTIAL_WORD_SEQUENCES.some((seq) => p.some((_, i) => seq.every((w, j) => p[i + j] === w)));
}

/** One pass over text. Every non-placeholder secret is reported through `hit(label)` and replaced by its masked form. */
export function sweepSecrets(text: unknown, onHit?: (label: string) => void): string {
  const hit = (label: string): void => { onHit?.(label); };
  let out = replaceUserinfo(asText(text), (m: string, scheme: string, info: string) => {
    if (info === MASKING.harmlessUserinfo) return m;
    const pw = info.includes(':') ? info.slice(info.indexOf(':') + 1) : info;
    if (isPlaceholderValue(pw) || done(`[${info}]`) || info === '[userinfo masked]') return m;
    hit('url password');
    return `${scheme}[userinfo masked]@`;
  });
  for (const [type, re, whole] of KNOWN) {
    out = out.replace(new RegExp(re.source, re.flags), (m: string) => { if (done(m)) return m; hit(type); return whole ? '[private key masked]' : maskValue(m, type); });
  }
  // exec loop: a non-credential key must not swallow a credential pair that sits inside its value
  // The key is read first and its value only when the key names a credential. One regex over key and value made every non-credential
  // key (a=a=a=...) swallow the whole rest of the text as its bare value, and the search then restarted just after it: quadratic.
  const keys = new RegExp(KEYPART, 'g');
  const values = new RegExp(`(?:(${TOKEN})|${QA}|${QB}|${QC}|${BARE})`, 'y');
  let res = ''; let at = 0; let km: RegExpExecArray | null;
  while ((km = keys.exec(out))) {
    const [keyAll, q1 = '', key = '', q2 = '', sep = ''] = km;
    const resume = km.index + q1.length + key.length + q2.length + sep.length || km.index + 1;
    if (!isCredentialKey(key)) { keys.lastIndex = resume; continue; }
    values.lastIndex = km.index + keyAll.length;
    const m = values.exec(out);
    if (!m) { keys.lastIndex = km.index + 1; continue; }
    const all = keyAll + m[0];
    const tok = m[1];
    const g = m.groups ?? {};
    const bare = g['bare'];
    const open: [string, string, string, string | null] | null = g['aq'] ? ['\\', g['aq'], g['av'] ?? '', '\\'] : g['bq'] ? ['', g['bq'], g['bv'] ?? '', ''] : g['cq'] ? [g['ce'] ?? '', g['cq'], g['cv'] ?? '', null] : null;
    const v = tok ?? open?.[2] ?? bare ?? '';
    if ((bare != null && /^(?:true|false|null|undefined)$/.test(bare)) || done(v) || ENV_REFERENCE.test(v) || isPlaceholderValue(v) || isLineReference(key, v, sep, open !== null || tok !== undefined)) { keys.lastIndex = resume; continue; }
    hit(`${key} value`);
    const masked = maskValue(v);
    res += out.slice(at, km.index) + `${q1}${key}${q2}${sep}${open ? `${open[0]}${open[1]}${masked}${open[3] === null ? '' : `${open[3]}${open[1]}`}` : masked}`;
    at = km.index + all.length;
    keys.lastIndex = at;
  }
  return res + out.slice(at);
}

export const maskSecrets = (text: unknown): string => sweepSecrets(text);
/** Mask first, then cut: a cut inside a secret would leave a piece no masker can recognise. */
export const maskThenCut = (text: unknown, max: number): string => sweepSecrets(text).slice(0, max);
/** What looks like a credential in text, as readable labels (never the value). */
export function secretLabels(text: unknown): string[] { const l: string[] = []; sweepSecrets(text, (x) => l.push(x)); return l; }
/** Mask the string value of a credential-named key in parsed data; null when the key is not a credential key or the value is fine. */
export function maskKeyed(key: string, value: unknown): string | null {
  if (!isCredentialKey(key)) return null;
  const v = typeof value === 'number' ? String(value) : value;
  if (typeof v !== 'string' || done(v) || ENV_REFERENCE.test(v) || isPlaceholderValue(v)) return null;
  return maskValue(v);
}

// ---- helpers for the known key formats in KEY_PATTERNS (src/config.ts)

/** Decode a JWT payload, or null when it is not a JSON object. */
export function jwtPayload(jwt: string): Record<string, unknown> | null {
  try {
    const payload: unknown = JSON.parse(Buffer.from(jwt.split('.')[1] ?? '', 'base64url').toString('utf8'));
    return typeof payload === 'object' && payload !== null && !Array.isArray(payload) ? Object.fromEntries(Object.entries(payload)) : null;
  } catch { return null; }
}

/** Loose placeholder test for scan matches (substring). secret.ts `isPlaceholderValue` is the exact one used when masking. */
export function isPlaceholder(v: string): boolean {
  return /x{6,}|your[_-]|example|placeholder|changeme|<[^<>]+>|0{10,}|\$\{|process\.env|os\.environ/i.test(v);
}

const EXAMPLE_FILLER = /^(?:change[-_ ]?me|your[-_ .].*|x+|\*+|<.*>|\$\{.*\}|example|dummy|test|testing|sample|placeholder|fake|none|null|todo|secret|password|replace[-_ ].*|insert[-_ ].*|enter[-_ ].*|\.\.\.)$/i;

const squash = (v: string): string => v.toLowerCase().replace(/[^a-z0-9]/g, '');

/**
 * Is this the value of an example or template file that only stands in for a real one: empty, changeme,
 * your-..., xxx, <...>, example, dummy, test, or the variable's own name? Never a live secret.
 */
export function isExamplePlaceholder(value: string, key = ''): boolean {
  const v = value.trim().replace(/^['"]|['"]$/g, '');
  const urlPassword = /^[a-z][\w+.-]*:\/\/[^/\s:@]*:([^@\s]*)@/i.exec(v)?.[1];
  if (urlPassword !== undefined && urlPassword !== v && isExamplePlaceholder(urlPassword, key)) return true;
  if (!v || isPlaceholder(v) || isPlaceholderValue(v) || EXAMPLE_FILLER.test(v)) return true;
  return key !== '' && squash(v) === squash(key);
}
