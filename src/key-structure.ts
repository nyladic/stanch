// Does a key-shaped string have the structure of a real key from its provider? The format regexes in config.ts only find
// candidates. This is the second step, as gitleaks and trufflehog do it: the provider's own alphabet and length, and a list of
// words and runs that only a made-up value carries. Entropy is not a refusal: a key with a known provider prefix, length and alphabet
// keeps its severity whatever its entropy, because a short real key can score low and a missed key is worse than a noisy one.
// Prior art:
//   gitleaks rules (regex + entropy + keywords + stopwords): https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml
//   gitleaks allowlists by path, regex and stopword:        https://github.com/gitleaks/gitleaks#configuration
//   trufflehog detector (regex, then optional live check):   https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/stripe/stripe.go
// None of the providers Stanch matches publishes a checksum, so none is checked (GitHub tokens have one, but are not matched here).

export interface Structure { ok: boolean; why: string }

const OK: Structure = { ok: true, why: '' };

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

interface Rule { prefix: RegExp; minBody: number; alphabet?: RegExp }

const RULES: Readonly<Record<string, Rule>> = {
  // Stripe: sk_live_ or rk_live_ then base62 (trufflehog asks for 20 or more, gitleaks entropy 2). Real keys are 24 or more.
  stripe_live_secret: { prefix: /^(?:sk|rk)_live_/, minBody: 24, alphabet: /^[A-Za-z0-9]+$/ },
  webhook_signing_secret: { prefix: /^whsec_/, minBody: 24, alphabet: /^[A-Za-z0-9]+$/ },
  supabase_sb_secret: { prefix: /^sb_secret_/, minBody: 24, alphabet: /^[A-Za-z0-9_-]+$/ },
  anthropic_key: { prefix: /^sk-ant-/, minBody: 24, alphabet: /^[A-Za-z0-9_-]+$/ },
  openai_key: { prefix: /^sk-(?:proj-|svcacct-)?/, minBody: 32, alphabet: /^[A-Za-z0-9_-]+$/ },
  // AWS access key ids are 4 letters of prefix then 16 characters of base32 (A to Z and 2 to 7).
  aws_access_key: { prefix: /^(?:AKIA|ASIA)/, minBody: 16, alphabet: /^[A-Z2-7]+$/ },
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
  return OK;
}

// ---- PEM private key blocks
// The header alone proves nothing: a test that pastes a BEGIN header and a few letters after it is not a key. A real block is the header, base64 lines
// and the END line with the same label. The gitleaks private-key rule asks for at least 64 characters of body and the closing KEY----- line:
// https://github.com/gitleaks/gitleaks/blob/master/cmd/generate/config/rules/privatekey.go
// The shortest real body is an Ed25519 key in PKCS#8, 64 base64 characters, so 64 is the minimum here too.

const PEM_HEADER = /-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY-----/g;
const PEM_BODY_MIN = 64;
/**
 * The whole body is one base64 string (RFC 4648 section 4, as PEM uses it in RFC 7468): the 64-character alphabet A-Z a-z 0-9 + /, a length that is a multiple of 4,
 * and "=" padding only at the very end, at most two. Lines are joined first, so padding before more data on a later line, a 65-character body and a stray "=" all fail.
 */
const PEM_BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;
const isBase64Body = (joined: string): boolean => joined.length % 4 === 0 && PEM_BASE64.test(joined);
/** An RFC 1421 header line of an encrypted block (Proc-Type: 4,ENCRYPTED), not part of the body. */
const PEM_FIELD_LINE = /^[A-Za-z][A-Za-z-]*: .*$/;
/** The text a source file puts around a block: escaped newlines, quotes, commas and line continuations are not part of the body, and neither is a spaced join (" + "). */
const SOURCE_PUNCTUATION = /\\[nr]|["'`,\\]/g;
/** A spaced join in source text. Spaces are first folded to one, so the match never rescans a run of spaces (linear time). */
const FOLD_SPACE = /\s+/g;
const SPACED_JOIN = / \+ /g;

function pemBody(body: string): Structure {
  const lines = body.split(/\r?\n|\\r?\\n/).map((line) => line.replace(SOURCE_PUNCTUATION, '').replace(FOLD_SPACE, ' ').replace(SPACED_JOIN, '').trim()).filter((line) => line !== '' && !PEM_FIELD_LINE.test(line));
  const joined = lines.join('');
  if (joined.length < PEM_BODY_MIN) return { ok: false, why: `the body between BEGIN and END is ${joined.length} characters, a real private key has at least ${PEM_BODY_MIN}` };
  if (!isBase64Body(joined)) return { ok: false, why: 'the body is not valid base64 (RFC 4648: its length must be a multiple of 4 and padding only at the end)' };
  return OK;
}

/** The most BEGIN lines judged in one file. A file with more is reported as not fully checked, and the blocks past the limit are not judged (so they keep their severity). */
export const PEM_MAX_BEGINS = 200;

export interface PemScan {
  /** The structure of each judged block, by the character offset of its BEGIN header in the text (two blocks on one line stay apart). */
  structures: Map<number, Structure>;
  /** True when the file had more BEGIN lines than PEM_MAX_BEGINS: the rest were not judged. */
  truncated: boolean;
  /** Characters moved over by line counting and END searches, so a test can bound the work without a clock. */
  work: number;
}

/**
 * The structure of every private key block in a file, in one pass. A block with no matching END line before the next BEGIN or the end of the file is invalid.
 * The next BEGIN is the next entry of one ordered list, and an END search is reused while
 * its answer is still ahead of the current block, so the work is linear in the text however many BEGIN lines it holds.
 */
export function pemScan(text: string): PemScan {
  const structures = new Map<number, Structure>();
  const begins: number[] = [];
  for (let i = text.indexOf('-----BEGIN '); i !== -1; i = text.indexOf('-----BEGIN ', i + 1)) begins.push(i);
  let work = text.length;
  let truncated = false;
  let judged = 0;
  let next = 0;
  const ends = new Map<string, number>();
  for (const match of text.matchAll(PEM_HEADER)) {
    if (judged >= PEM_MAX_BEGINS) { truncated = true; break; }
    judged++;
    const from = match.index + match[0].length;
    const label = `-----END ${match[1] ?? ''}PRIVATE KEY-----`;
    while (next < begins.length && (begins[next] ?? 0) < from) next++;
    const following = begins[next] ?? -1;
    let end = ends.get(label);
    if (end === undefined || (end !== -1 && end < from)) {
      end = text.indexOf(label, from);
      ends.set(label, end);
      work += (end === -1 ? text.length : end) - from;
    }
    if (end === -1 || (following !== -1 && following < end)) structures.set(match.index, { ok: false, why: 'there is no matching END line' });
    else { structures.set(match.index, pemBody(text.slice(from, end))); work += end - from; }
  }
  return { structures, truncated, work };
}

export const pemStructures = (text: string): Map<number, Structure> => pemScan(text).structures;

/** The words that mark a finding as having an invalid key structure. The finding's title carries them and the report reads them, so both sides use this one constant. */
export const INVALID_STRUCTURE_MARK = 'invalid key structure';
export const hasInvalidStructure = (title: string): boolean => title.includes(INVALID_STRUCTURE_MARK);
