import type { Ctx, Claim, SrcFile } from '../types.js';
import { isJs, isCode, extOf } from '../context.js';
import { isTestPath } from '../finding.js';
import { UTILITY_SHARE_LIMIT, MIN_NODELESS_WORDS, MIN_STRING_WORDS, MIN_SENTENCE_WORDS, MAX_CLAIM_LENGTH, CLAIM_ID_DIGITS } from '../config.js';

const CLAIM_KEYWORDS = /\b(?:encrypt\w*|secure\w*|security|private|privacy|never (?:store|share|sell|log|track|see|keep|retain|save)|at rest|in transit|delet\w+|erase\w*|gdpr|ccpa|soc ?2|hipaa|pci|payments?|refunds?\w*|rate[- ]limit\w*|limit\w*|uptime|sla|verif\w+|guarantee\w*|anonymi\w+|backups?|zero[- ]knowledge|\brls\b|row[- ]level|access control|only (?:admins?|owners?|members?|the (?:owner|user)s?|logged[- ]in users?)\b|compliant|compliance|certified|money[- ]back|we don'?t (?:store|sell|share|track)|\d+(?:\.\d+)?% |(?:virus|malware|antivirus|ransomware)\w*|(?:file|upload|scan)\w*\s+(?:is |are |was |were )?scanned|scanned|soc ?[12]|iso ?27\d+|up to \d+|\d+\s+(?:free |active |team |paid )*(?:projects?|members?|seats?|users?|workspaces?|teams?|apps?|sites?|files?|uploads?|requests?|emails?|credits?|api calls?)|unlimited|quotas?|data residency|penetration test\w*|pen[- ]?test\w*|trusted by|loved by|used by|testimonials?|rated \d|five[- ]star|\d[\d,.]{0,30}[kKmM]?\+?\s+(?:happy |active |paying |satisfied )?(?:customers|users|teams|developers|companies|businesses|creators))/i;

/**
 * A password-hashing promise: a password, passcode or credential word near a hashing word or algorithm, or an algorithm near a
 * hashing word. Read word by word, so a long line costs linear time. A hash word that is really something else does not count:
 * hash router, hash map, hashtag, commit hash, file hash, "to hash files". The word hash alone is never a promise.
 */
const PASSWORD_WORDS: ReadonlySet<string> = new Set(['password', 'passwords', 'passcode', 'passcodes', 'credential', 'credentials', 'pin', 'pins']);
const ALGORITHMS = /^(?:bcrypt|argon2\w*|scrypt|pbkdf2)$/;
const HASH_WORDS = /^(?:hash\w*|salted|salt|salts|bcrypt|argon2\w*|scrypt|pbkdf2)$/;
const HASH_NOT_AFTER: ReadonlySet<string> = new Set(['commit', 'git', 'file', 'files', 'content', 'url', 'to', 'location', 'window']);
const HASH_NOT_BEFORE = /^(?:router|routing|map|maps|table|tables|tags?|set|sets|files?|strings?|values?|function|functions)$/;
/** An install command up to the word that ends it (and, then, but, a comma or the sentence end). The promise beside it stays. */
const INSTALL_COMMAND = /\b(?:npm|yarn|pnpm|pip|gem|cargo|go)\s+(?:install|add|get)\b[^,;]*?(?=\s(?:and|then|but)\s|[,;]|$)/gi;
const PROMISE_WINDOW = 8;

/** Where a hashing promise starts (the character offset of the earlier word of the matched pair), or null when there is none. */
function hashPromiseAt(sentence: string): number | null {
  // An install command is blanked out with spaces, so the offsets stay those of the sentence.
  const text = sentence.replace(INSTALL_COMMAND, (m) => ' '.repeat(m.length));
  const tokens = [...text.matchAll(/[A-Za-z0-9]+/g)].map((m) => ({ w: m[0].toLowerCase(), at: m.index }));
  const words = tokens.map((t) => t.w);
  const places = (test: (w: string, i: number) => boolean): number[] => words.flatMap((w, i) => (test(w, i) ? [i] : []));
  const hash = places((w, i) => HASH_WORDS.test(w) && !(w.startsWith('hash') && (HASH_NOT_AFTER.has(words[i - 1] ?? '') || HASH_NOT_BEFORE.test(words[i + 1] ?? ''))));
  // Both lists are in ascending order, so one pass finds a pair within the window.
  const nearPair = (a: number[], b: number[]): number | null => {
    let k = 0;
    for (const i of a) {
      while (k < b.length && (b[k] ?? 0) < i - PROMISE_WINDOW) k++;
      for (let m = k; m < b.length && (b[m] ?? 0) <= i + PROMISE_WINDOW; m++) if (b[m] !== i) return Math.min(i, b[m] ?? i);
    }
    return null;
  };
  const found = nearPair(places((w) => PASSWORD_WORDS.has(w)), hash) ?? nearPair(places((w) => ALGORITHMS.test(w)), hash);
  return found === null ? null : tokens[found]?.at ?? 0;
}

const isHashPromise = (sentence: string): boolean => hashPromiseAt(sentence) !== null;

const MARKETING_SEGMENT = /^(?:[Pp]ricing|[Pp]lans?|FAQ|[Ff]aqs?|[Ff]eatures?|[Ss]ecurity|[Tt]rust|[Aa]bout|[Tt]erms|[Pp]rivacy|[Cc]ompliance|[Ll]anding|[Mm]arketing|[Hh]ero|[Hh]ome)(?![a-z])/;

const MARKETING_EXTENSIONS = /^(?:tsx|jsx|html|mdx|md|js|ts|vue|svelte)$/;

const API_DIRECTORY = /(^|\/)api\//;

const README_FILE = /(^|\/)README[^/]*$/i;

const README_TEXT_FILE = /(^|\/)README[^/]*\.(?:md|mdx|txt|rst)?$/i;

const README_BARE_FILE = /(^|\/)README$/i;

const DOC_EXTENSIONS = /^(?:md|mdx|html)$/;

/** Generic legal boilerplate (warranty, liability, governing law) promises nothing Stanch could check. */
const LEGAL_BOILERPLATE = /\bas[- ]is\b|\bwithout (?:any )?warrant\w+|\blimitation of liability\b|\b(?:not|never) (?:be )?liable\b|\bliable for\b|\bindemnif\w+|\bgoverning law\b|\ball rights reserved\b|\bterms (?:of (?:service|use)|and conditions)\b|\bdisclaimers?\b|\barbitration\b|\bjurisdiction\b|\bwe reserve the right\b|\bmay (?:update|modify|change|revise) (?:these|this|the) (?:terms|policy|agreement)/i;

const LEGAL_EXCEPTION = /encrypt|soc ?2|iso ?27|hipaa|gdpr|uptime|\bsla\b/i;

const SOCIAL_PROOF_EXCLUDER = /\bup to\b|\bunlimited\b|\bfree\b|\bper\b|\binclud/i;

const SOCIAL_PROOF = /trusted by|loved by|used by|testimonial|rated \d|\d\s*\/\s*5\b|five[- ]star|\d[\d,.]{0,30}[kKmM]?\+?\s+(?:happy |active |paying |satisfied )?(?:customers|users|teams|developers|companies|businesses|creators)\b/i;

const COMPLIANCE = /\bsoc ?[12]\b|\biso ?27\d+|\bhipaa\b|\bpci\b|\bgdpr\b|\bccpa\b|certified|complian(?:t|ce)|penetration test|pen[- ]?test/i;

const UPTIME = /uptime|\bsla\b|\d{2}(?:\.\d+)?%\s*(?:available|availability)/i;

const SCANNING = /virus|malware|antivirus|ransomware|scanned/i;

const ENCRYPTION = /encrypt|zero[- ]knowledge/i;

const BACKUPS = /backups?/i;

const LIMIT = /rate[- ]limit|\bup to \d|\b\d+\s+(?:free |active |team |paid )*(?:projects?|members?|seats?|users?|workspaces?|teams?|apps?|sites?|files?|uploads?|requests?|emails?|credits?|api calls?)|unlimited|quotas?|\blimit/i;

const PRIVACY = /never (?:store|share|sell|log|track|see)|we don'?t (?:store|sell|share|track)|delet|erase|anonymi|privacy|private/i;

const SECURITY = /secur|\brls\b|row[- ]level|access control|only (?:admins?|owners?|members?|the (?:owner|user)s?|logged)|verif/i;

const PAYMENT = /payments?|refund|money[- ]back|pci/i;

const SCANNER = /clam(?:av|scan|d)|virustotal|cloudmersive|metadefender|antivirus|malware[-_ ]?(?:scan|detect)|scan(?:File|Upload|Buffer|ForViruses)|\byara\b|safebrowsing|av-scan|sophos/i;

const LIMIT_CODE = /\b(?:max|limit|quota|seats?|members?|cap|allowed|projects?|plan|free)/i;

const LIMIT_IN_CLAIM = /\bup to (\d[\d,]*)|\b(\d[\d,]*)\s+(?:free |active |team |paid )*(?:projects?|members?|seats?|users?|workspaces?|teams?|apps?|sites?|files?|uploads?|requests?|emails?|credits?|api calls?)/i;

/** Class lists, attribute values and identifiers are not visible text, so a value right after an attribute name is never a claim. */
const ATTR_BEFORE = /\b(?:className|class|classes|style|id|href|src|type|name|key|role|variant|size|color|icon|rel|target|htmlFor|data-[\w-]+|aria-[\w-]+)\s*[=:]\s*\{?\s*(?:cn\(|clsx\(|cva\(|twMerge\()?\s*$/;

const UTILITY_TOKEN = /^[a-z0-9!:[\]/.%#_-]+$/;

const UTILITY_TOKEN_MARK = /[-:[\]/\d]/;

const HTML_TEXT_NODE = />([^<>{}]*[A-Za-z][^<>{}]*)</g;

const NON_PROSE_STRING = /^[\w.:/#-]+$/;

const IMPORT_OR_COMMENT_LINE = /^\s*(?:import\b|export .* from\b|\/\/)/;

const COMMENT_LINE = /^\s*\/\//;

const CODE_PUNCTUATION = /[<>{}=;()]/;

const FENCE_LINE = /^\s*(```|~~~)/;

const INDENTED_CODE_LINE = /^\s{4,}\S/;

const LIST_ITEM_LINE = /^\s*[-*]/;

const README_LINE_PREFIX = /^\s*(?:[-*+>]|\d+\.|#+)\s*/;

const MARKDOWN_MARKS = /[`*_]/g;

const MARKDOWN_LINK = /\[([^\]]{0,300})\]\([^)]{0,300}\)/g;

const HTML_ENTITY = /&#?\w+;/g;

const CLAIMS_QUOTED_STRING = /(['"`])((?:\\.|(?!\1)[^\\\n]){12,200})\1/g;

export const id = 'claims';

type RelTest = RegExp | ((rel: string) => boolean);

const isMarketingPath = (rel: string): boolean => !API_DIRECTORY.test(rel) && !isTestPath(rel) && MARKETING_EXTENSIONS.test(extOf(rel))
  && rel.split('/').some((segment, i, all) => MARKETING_SEGMENT.test(i === all.length - 1 ? segment.replace(/\.[^.]+$/, '') : segment));
const LANDING_PAGE: RelTest[] = [/^(?:src\/)?app\/(?:\([^)]*\)\/)*page\.(?:tsx|jsx|mdx|js|ts)$/, /^(?:src\/)?pages\/index\.(?:tsx|jsx|js|ts)$/, /(^|\/)index\.html$/, /^src\/App\.(?:tsx|jsx)$/, /(^|\/)(?:landing|marketing|home)[^/]*\/[^/]*\.(?:tsx|jsx|html|mdx)$/i, isMarketingPath];
const isLandingPage = (rel: string): boolean => LANDING_PAGE.some((test) => (typeof test === 'function' ? test(rel) : test.test(rel)));
const isClaimSource = (rel: string): boolean => README_FILE.test(rel) || isLandingPage(rel);

/** What a claim promises, from its own words: compliance, uptime, scanning, encryption, backups, limit, security, privacy, payment, other. */
export function claimCategory(text: string): string {
  if (LEGAL_BOILERPLATE.test(text) && !LEGAL_EXCEPTION.test(text)) return 'legal';
  if (!SOCIAL_PROOF_EXCLUDER.test(text) && SOCIAL_PROOF.test(text)) return 'social_proof';
  if (COMPLIANCE.test(text)) return 'compliance';
  if (UPTIME.test(text)) return 'uptime';
  if (SCANNING.test(text)) return 'scanning';
  if (ENCRYPTION.test(text)) return 'encryption';
  if (BACKUPS.test(text)) return 'backups';
  if (isHashPromise(text)) return 'security';
  if (LIMIT.test(text)) return 'limit';
  if (PRIVACY.test(text)) return 'privacy';
  if (SECURITY.test(text)) return 'security';
  if (PAYMENT.test(text)) return 'payment';
  return 'other';
}

function signalFor(ctx: Ctx, claim: { text: string; file: string }, category: string): string | undefined {
  const code = ctx.files.filter((f) => !isClaimSource(f.rel) && !isTestPath(f.rel) && f.rel !== claim.file && (isCode(f.rel) && !DOC_EXTENSIONS.test(extOf(f.rel)) || f.rel === 'package.json'));
  if (category === 'scanning') return code.some((f) => SCANNER.test(f.text)) ? undefined : 'no_scanner_found';
  if (category !== 'limit') return undefined;
  const match = LIMIT_IN_CLAIM.exec(claim.text);
  const digits = match && (match[1] ?? match[2] ?? '').replace(/,/g, '');
  if (!digits) return undefined;
  const number = new RegExp(`(?<![\\d.])${digits}(?![\\d.])`);
  return code.some((f) => f.lines.some((line) => number.test(line) && LIMIT_CODE.test(line))) ? undefined : 'limit_not_found';
}

/** A string whose words are mostly utility tokens (max-w-5xl, sm:px-6, w-[20px], text-sm) is a class list, not a claim. */
export function classLike(value: string): boolean {
  const words = value.trim().split(/\s+/);
  const utility = words.filter((word) => UTILITY_TOKEN.test(word) && UTILITY_TOKEN_MARK.test(word)).length;
  return utility / words.length >= UTILITY_SHARE_LIMIT;
}

const splitSentences = (text: string): string[] => text.split(/(?<=[.!?])\s+/).map((sentence) => sentence.trim()).filter(Boolean);

function readmeLineText(raw: string): string {
  return raw.replace(README_LINE_PREFIX, '').replace(MARKDOWN_MARKS, '').replace(MARKDOWN_LINK, '$1');
}

function landingLineTexts(raw: string, file: SrcFile): string[] {
  const nodes = [...raw.matchAll(HTML_TEXT_NODE)].map((m) => m[1] ?? '');
  if (nodes.length) return nodes;
  const isScript = isJs(file.rel);
  if (isScript && COMMENT_LINE.test(raw)) return [];
  if (isScript && !IMPORT_OR_COMMENT_LINE.test(raw) && !/\brequire\(/.test(raw)) {
    return [...raw.matchAll(CLAIMS_QUOTED_STRING)]
      .filter((m) => !ATTR_BEFORE.test(raw.slice(0, m.index)))
      .map((m) => m[2] ?? '')
      .filter((text) => text.split(/\s+/).length >= MIN_STRING_WORDS && !NON_PROSE_STRING.test(text) && !text.includes('${') && !classLike(text));
  }
  const isPlainSentence = !CODE_PUNCTUATION.test(raw) && raw.trim().split(/\s+/).length >= MIN_NODELESS_WORDS;
  return isPlainSentence ? [raw] : [];
}

const EXCERPT_LEAD = 60;

/** The stored text of a claim: its start, or for a long hashing promise the stretch around the promise itself, so the promise is in the text. */
function excerpt(sentence: string): string {
  if (sentence.length <= MAX_CLAIM_LENGTH) return sentence;
  // A long install command between the two words would push them apart, so it is dropped from the stored text.
  const clean = sentence.replace(INSTALL_COMMAND, ' ').replace(/\s+/g, ' ');
  const at = hashPromiseAt(clean);
  if (at === null) return sentence.slice(0, MAX_CLAIM_LENGTH);
  const start = Math.max(0, at - EXCERPT_LEAD);
  return clean.slice(start, start + MAX_CLAIM_LENGTH);
}

/** `category` and `full` come from the whole sentence; `text` is the stored excerpt, which may be cut. */
interface RawClaim { text: string; file: string; line: number; category: string; full: string }

function claimsFromFile(ctx: Ctx, file: SrcFile, isReadme: boolean): RawClaim[] {
  const out: RawClaim[] = [];
  let isInFence = false;
  file.lines.forEach((raw, i) => {
    let texts: string[];
    if (isReadme) {
      if (FENCE_LINE.test(raw)) { isInFence = !isInFence; return; }
      if (isInFence || INDENTED_CODE_LINE.test(raw) && !LIST_ITEM_LINE.test(raw)) return;
      texts = [readmeLineText(raw)];
    } else texts = landingLineTexts(raw, file);
    for (const text of texts) {
      for (const sentence of splitSentences(text.replace(/&amp;/g, '&').replace(HTML_ENTITY, ' '))) {
        if (sentence.split(/\s+/).length >= MIN_SENTENCE_WORDS && (CLAIM_KEYWORDS.test(sentence) || isHashPromise(sentence))) {
          // Masked first: a secret value in the sentence must not decide the category or the signal.
          const masked = ctx.masker.text(sentence);
          out.push({ text: excerpt(masked), file: file.rel, line: i + 1, category: claimCategory(masked), full: masked });
        }
      }
    }
  });
  return out;
}

/** Promise-like sentences from READMEs and landing page source, with ids, categories and signals. */
export function extractClaims(ctx: Ctx): Claim[] {
  const found: RawClaim[] = [];
  for (const file of ctx.files) {
    const isReadme = README_TEXT_FILE.test(file.rel) || README_BARE_FILE.test(file.rel);
    if (!isReadme && !isLandingPage(file.rel)) continue;
    found.push(...claimsFromFile(ctx, file, isReadme));
  }
  found.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.text.localeCompare(b.text));
  return found.map(({ full, ...claim }, i) => {
    // The category is decided once, here, from the whole sentence. Every later reader uses it; none re-derives it from the cut excerpt.
    const signal = signalFor(ctx, { text: full, file: claim.file }, claim.category);
    return { claim_id: `C-${String(i + 1).padStart(CLAIM_ID_DIGITS, '0')}`, ...claim, ...(signal ? { signal } : {}) };
  });
}
