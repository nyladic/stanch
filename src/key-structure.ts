// Does a key-shaped string have the structure of a real key from its provider? The format regexes in config.ts only find
// candidates. This is the second step, as gitleaks and trufflehog do it: the provider's own alphabet and length, a minimum
// Shannon entropy, and a list of words and runs that only a made-up value carries.
// Prior art:
//   gitleaks rules (regex + entropy + keywords + stopwords): https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml
//   gitleaks allowlists by path, regex and stopword:        https://github.com/gitleaks/gitleaks#configuration
//   trufflehog detector (regex, then optional live check):   https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/stripe/stripe.go
// None of the providers Stanch matches publishes a checksum, so none is checked (GitHub tokens have one, but are not matched here).

export interface Structure { ok: boolean; why: string }

const OK: Structure = { ok: true, why: '' };

/** Shannon entropy in bits per character. */
export function entropy(text: string): number {
  if (!text) return 0;
  const counts = new Map<string, number>();
  for (const ch of text) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let bits = 0;
  for (const n of counts.values()) bits -= (n / text.length) * Math.log2(n / text.length);
  return bits;
}

/** Words that real random keys do not contain, and the AWS documentation example. Matched case-insensitively in the key body. */
const MADE_UP_WORDS = /fake|dummy|example|sample|placeholder|changeme|redacted|notreal|not_real|your_?key|test_?key/i;
const REPEATED_CHAR = /(.)\1{7,}/;
const ALPHABET_RUN_MIN = 24;

/** A run of ALPHABET_RUN_MIN or more characters that each follow the one before in the alphabet or in the digits (abcdefgh..., 0123456789...). */
function hasSequentialRun(body: string): boolean {
  let run = 1;
  for (let i = 1; i < body.length; i++) {
    run = body.charCodeAt(i) === body.charCodeAt(i - 1) + 1 ? run + 1 : 1;
    if (run >= ALPHABET_RUN_MIN) return true;
  }
  return false;
}

function madeUp(body: string): string {
  if (MADE_UP_WORDS.test(body)) return 'it contains a placeholder word';
  if (REPEATED_CHAR.test(body)) return 'it repeats one character';
  if (hasSequentialRun(body)) return 'it is an alphabet or digit run';
  return '';
}

interface Rule { prefix: RegExp; minBody: number; alphabet?: RegExp; minEntropy: number }

const RULES: Readonly<Record<string, Rule>> = {
  // Stripe: sk_live_ or rk_live_ then base62 (trufflehog asks for 20 or more, gitleaks entropy 2). Real keys are 24 or more.
  stripe_live_secret: { prefix: /^(?:sk|rk)_live_/, minBody: 24, alphabet: /^[A-Za-z0-9]+$/, minEntropy: 2.5 },
  webhook_signing_secret: { prefix: /^whsec_/, minBody: 24, alphabet: /^[A-Za-z0-9]+$/, minEntropy: 2.5 },
  supabase_sb_secret: { prefix: /^sb_secret_/, minBody: 24, alphabet: /^[A-Za-z0-9_-]+$/, minEntropy: 3 },
  anthropic_key: { prefix: /^sk-ant-/, minBody: 24, alphabet: /^[A-Za-z0-9_-]+$/, minEntropy: 3 },
  openai_key: { prefix: /^sk-(?:proj-|svcacct-)?/, minBody: 32, alphabet: /^[A-Za-z0-9_-]+$/, minEntropy: 3 },
  // AWS access key ids are 4 letters of prefix then 16 characters of base32 (A to Z and 2 to 7); gitleaks asks for entropy 3.
  aws_access_key: { prefix: /^(?:AKIA|ASIA)/, minBody: 16, alphabet: /^[A-Z2-7]+$/, minEntropy: 3 },
};

/** Whether `value`, matched as `type` by KEY_PATTERNS, has the structure of a real key. A type with no rule (JWT, PEM header) is accepted: its own check decides. */
export function keyStructure(type: string, value: string): Structure {
  const rule = Object.hasOwn(RULES, type) ? RULES[type] : undefined;
  if (!rule) return OK;
  const body = value.replace(rule.prefix, '');
  if (body.length < rule.minBody) return { ok: false, why: `its body is ${body.length} characters, a real ${type.replace(/_/g, ' ')} has at least ${rule.minBody}` };
  if (rule.alphabet && !rule.alphabet.test(body)) return { ok: false, why: 'it uses characters this provider never issues' };
  const fake = madeUp(body);
  if (fake) return { ok: false, why: fake };
  if (entropy(body) < rule.minEntropy) return { ok: false, why: 'its characters are too regular for a random key' };
  return OK;
}

// ---- PEM private key blocks
// The header alone proves nothing: a test that pastes "-----BEGIN PRIVATE KEY-----\nMIIEabc" is not a key. A real block is the header, base64 lines
// and the END line with the same label. The gitleaks private-key rule asks for at least 64 characters of body and the closing KEY----- line:
// https://github.com/gitleaks/gitleaks/blob/master/cmd/generate/config/rules/privatekey.go
// The shortest real body is an Ed25519 key in PKCS#8, 64 base64 characters, so 64 is the minimum here too.

const PEM_HEADER = /-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY-----/g;
const PEM_BODY_MIN = 64;
const PEM_BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
/** An RFC 1421 header line of an encrypted block (Proc-Type: 4,ENCRYPTED), not part of the body. */
const PEM_FIELD_LINE = /^[A-Za-z][A-Za-z-]*: .*$/;
/** The text a source file puts around a block: escaped newlines, quotes, commas and line continuations are not part of the body, and neither is a spaced join (" + "). */
const SOURCE_PUNCTUATION = /\\[nr]|["'`,\\]/g;
const SPACED_JOIN = /\s+\+\s+/g;

function pemBody(body: string): Structure {
  const lines = body.split(/\r?\n|\\r?\\n/).map((line) => line.replace(SOURCE_PUNCTUATION, '').replace(SPACED_JOIN, '').trim()).filter((line) => line !== '' && !PEM_FIELD_LINE.test(line));
  const joined = lines.join('');
  if (joined.length < PEM_BODY_MIN) return { ok: false, why: `the body between BEGIN and END is ${joined.length} characters, a real private key has at least ${PEM_BODY_MIN}` };
  if (!lines.every((line) => PEM_BASE64.test(line))) return { ok: false, why: 'the body is not base64' };
  return OK;
}

/** The structure of every private key block in a file, by the 1-based line of its BEGIN line. A block with no matching END line before the next BEGIN or the end of the file is invalid. */
export function pemStructures(text: string): Map<number, Structure> {
  const out = new Map<number, Structure>();
  for (const match of text.matchAll(PEM_HEADER)) {
    const line = text.slice(0, match.index).split('\n').length;
    const from = match.index + match[0].length;
    const end = text.indexOf(`-----END ${match[1] ?? ''}PRIVATE KEY-----`, from);
    const next = text.indexOf('-----BEGIN ', from);
    if (end === -1 || (next !== -1 && next < end)) out.set(line, { ok: false, why: 'there is no matching END line' });
    else out.set(line, pemBody(text.slice(from, end)));
  }
  return out;
}
