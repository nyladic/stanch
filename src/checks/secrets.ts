import { createHash } from 'node:crypto';
import { jwtPayload, isPlaceholder, isExamplePlaceholder } from '../secret.js';
import { KEY_PATTERNS } from '../config.js';
import type { Ctx, Finding, KeyKind, Severity, SrcFile } from '../types.js';
import { mk, isTestPath, isExampleFile } from '../finding.js';
import { keyStructure, pemScan, PEM_MAX_BEGINS, INVALID_STRUCTURE_MARK, type Structure } from '../key-structure.js';
import { envLineHit } from './envfiles.js';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { git, historyAdditions, isTopLevel } from '../git.js';
import { MAX_SCANNED_LINE_LENGTH, GIT_PROBE_TIMEOUT_MS, HISTORY_RESOURCE_HASH_LENGTH, SHORT_SHA_LENGTH, PEM_BLOCK, CREDENTIAL_ASSIGN } from '../config.js';

const SERVICE_ROLE_ENV_NAME = /\b((?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC|NUXT_PUBLIC)_[A-Z0-9_]*SERVICE_?ROLE[A-Z0-9_]*)\b/;

/** A variable in an env file whose public prefix makes the bundler inline it into client code. */
const PUBLIC_ENV_LINE = /^\s*(?:export\s+)?((?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC)_[A-Z0-9_]*)\s*[=:]/;

const KEY_SEVERITY: Partial<Record<string, Severity>> = { stripe_live_secret: 'critical', supabase_sb_secret: 'critical', aws_access_key: 'critical', private_key: 'critical', supabase_service_role_jwt: 'critical' };

const DEFAULT_KEY_SEVERITY: Severity = 'high';

/** whsec_ is also used by other providers, so Stripe is named only when the file itself shows Stripe. */
const PROVEN_STRIPE = /\bfrom\s+['"]stripe['"]|require\(\s*['"]stripe['"]|stripe\.webhooks|constructEvent|stripe-signature/i;

const ENV_READ = /^[^'"`]*(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|Deno\.env)\b/;

const NAMED_WEBHOOK_SECRET = /\b([A-Za-z0-9_]*(?:webhook|signing)[_-]?secret[A-Za-z0-9_]*)\s*[:=]\s*(['"`])([A-Za-z0-9_\-+/=]{16,})\2/i;

const DOC_FILE = /\.(md|mdx|txt|rst)$/i;

const HISTORY_WEAK_DOC_FILE = /\.(md|mdx|txt)$/i;

const NOT_A_CREDENTIAL_NAME = /(?:_|\b)(?:name|label|type|path|url|file|dir|header|prefix|field|column|id)$/i;

const NOT_A_CREDENTIAL_VALUE_START = /^(https?:|\/|\.)/;

const SERVICE_ROLE_JWT_TYPE = 'supabase_service_role_jwt';

const PEM_TYPE = 'private_key';

const FIX_ROTATE = 'Rotate this key now, move it to a server-only environment variable, and keep it out of the repository.';

const FIX_MOVE_TO_ENV = 'Move the secret to an environment variable and rotate it.';

const SECRETS_PYTHON_EXTENSION = '.py';

const NO_PEM: ReadonlyMap<number, Structure> = new Map();

export const id = 'secrets';

/** True when idx sits inside an open '...', "..." or `...` string on this line. */
function inString(line: string, idx: number): boolean {
  for (const quote of ["'", '"', '`']) {
    let count = 0;
    for (let i = 0; i < idx; i++) if (line[i] === quote && line[i - 1] !== '\\') count++;
    if (count % 2) return true;
  }
  return false;
}

/** `index` is where the match starts in the text it was found in (a line), so a block is judged by its own place and never by its line. */
export interface KeyHit { type: string; label: string; value: string; kind: KeyKind; index: number }

export function matchLine(line: string): KeyHit[] {
  const out: KeyHit[] = [];
  for (const pattern of KEY_PATTERNS) {
    pattern.re.lastIndex = 0;
    for (const match of line.matchAll(pattern.re)) {
      if (pattern.kind !== 'jwt') {
        out.push({ type: pattern.type, label: pattern.label, value: match[0], kind: pattern.kind, index: match.index });
        continue;
      }
      if (jwtPayload(match[0])?.['role'] !== 'service_role') continue;
      out.push({ type: SERVICE_ROLE_JWT_TYPE, label: 'Supabase service-role key (JWT)', value: match[0], kind: 'live', index: match.index });
    }
  }
  return out;
}

/** What the scan has seen so far, shared across files. */
interface ScanState { ctx: Ctx; treeValues: Set<string>; browserSeen: Set<string> }
/** `isTestFile` is a test path or an example file; `inTestPath` is a test path only. */
interface LineSite { file: SrcFile; line: string; lineNumber: number; isTestFile: boolean; inTestPath: boolean; isDocFile: boolean; pem: ReadonlyMap<number, Structure>;
  /** The offset of this line in the file's text, or -1 when the text is not a line of the file (a plist pair): no block there is judged, so it keeps its severity. */
  lineStart: number }

const severityOf = (type: string): Severity => KEY_SEVERITY[type] ?? DEFAULT_KEY_SEVERITY;

const SEVERITY_RANK: readonly Severity[] = ['low', 'medium', 'high', 'critical'];
const capSeverity = (severity: Severity, cap: Severity): Severity => (SEVERITY_RANK.indexOf(severity) > SEVERITY_RANK.indexOf(cap) ? cap : severity);
const VALID: Structure = { ok: true, why: '' };

/** Where a match sits when that makes it a likely example: a test or fixture path, an example file, or a documentation file. Empty when it sits in real source. */
function placeReason(site: { inTestPath: boolean; isTestFile: boolean; isDocFile: boolean }): string {
  if (site.inTestPath) return 'in a test or fixture file';
  if (site.isTestFile) return 'in an example file';
  return site.isDocFile ? 'in a documentation file' : '';
}

/**
 * The one place a key match is made low confidence, and only an invalid structure does it: the severity is capped at low, the confidence is likely and
 * the title says why. A key of valid structure keeps its severity wherever it sits, because a real key pasted into a test is still leaked (spec section 10, D4);
 * a place where examples live (test, fixture, example or documentation file) only adds a note to the title.
 */
const FIX_INVALID_STRUCTURE = 'Check whether this is a real key. If it is not, replace it with an obvious placeholder such as YOUR_KEY_HERE.';
function qualify(finding: Finding, structure: Structure, place: string): Finding {
  if (structure.ok) return place ? { ...finding, title: `${finding.title} (found ${place})` } : finding;
  const reasons = [`${INVALID_STRUCTURE_MARK}: ${structure.why}`, ...(place ? [place] : [])];
  return { ...finding, severity: capSeverity(finding.severity, 'low'), confidence: 'likely', title: `${finding.title} (low confidence: ${reasons.join('; ')})`, fix: FIX_INVALID_STRUCTURE };
}

function serviceRoleEnvFinding(state: ScanState, site: LineSite, envName: string): Finding[] {
  if (state.browserSeen.has(site.file.rel)) return [];
  state.browserSeen.add(site.file.rel);
  return [qualify(mk(state.ctx, { check: 'secrets.service_role_browser', resource: envName, severity: 'critical', confidence: 'certain', file: site.file.rel, line: site.lineNumber,
    title: `Env var ${envName} puts a service-role key in the browser bundle`, evidence: site.line, fix: 'Remove the NEXT_PUBLIC_/VITE_ prefix, rotate the key, and use it only in server code.' }), VALID, placeReason(site))];
}

function publicPrefixFinding(ctx: Ctx, site: LineSite, hit: KeyHit, variable: string): Finding {
  const prefix = variable.split('_')[0];
  return mk(ctx, { check: 'secrets.key_pattern', resource: hit.type, severity: severityOf(hit.type), confidence: 'certain', file: site.file.rel, line: site.lineNumber,
    title: `${hit.label} in ${variable}: the ${prefix}_ prefix ships this variable to every visitor's browser`, evidence: site.line,
    fix: `Rotate this key now, because anyone who loaded the site can read it. Then remove the ${prefix}_ prefix and call the service from server code only.` });
}

function webhookFinding(ctx: Ctx, site: LineSite, hit: KeyHit, isTestKey: boolean): Finding {
  const isStripe = PROVEN_STRIPE.test(site.file.text) && hit.type === 'webhook_signing_secret';
  return mk(ctx, { check: 'secrets.webhook_secret', resource: hit.type, severity: isTestKey ? 'low' : 'high', confidence: 'certain', file: site.file.rel, line: site.lineNumber,
    title: `Hardcoded ${isStripe ? 'Stripe webhook signing secret' : hit.label}${isTestKey ? ' (test value)' : ''}`, evidence: site.line, fix: FIX_MOVE_TO_ENV });
}

/** A key match as a finding, made low confidence by its structure or its place (see qualify). A test-mode key is already low or noted and is left alone. */
function hitFinding(state: ScanState, site: LineSite, hit: KeyHit): Finding | null {
  const found = rawHitFinding(state, site, hit);
  if (!found || found.noted === true || hit.kind === 'test') return found;
  const structure = hit.type === PEM_TYPE ? ((site.lineStart >= 0 ? site.pem.get(site.lineStart + hit.index) : undefined) ?? VALID) : keyStructure(hit.type, hit.value);
  return qualify(found, structure, placeReason(site));
}

function rawHitFinding(state: ScanState, site: LineSite, hit: KeyHit): Finding | null {
  const { ctx } = state;
  if (isPlaceholder(hit.value)) return null;
  if (hit.type === SERVICE_ROLE_JWT_TYPE && ctx.browser.has(site.file.rel) && !site.isTestFile) {
    if (state.browserSeen.has(site.file.rel)) return null;
    state.browserSeen.add(site.file.rel);
    return mk(ctx, { check: 'secrets.service_role_browser', resource: SERVICE_ROLE_JWT_TYPE, severity: 'critical', confidence: 'certain', file: site.file.rel, line: site.lineNumber,
      title: 'Supabase service-role key in a file that reaches the browser', evidence: site.line, fix: FIX_ROTATE });
  }
  // A downgrade needs the key's kind and its place to agree (spec section 10, D4): a test-mode key in a test path is only noted,
  // a test key elsewhere and any key in an example file stay low, and a live key in a test path keeps its full severity.
  if (hit.kind === 'test' && site.inTestPath) {
    return { ...mk(ctx, { check: 'secrets.key_pattern', resource: hit.type, severity: 'low', confidence: 'certain', file: site.file.rel, line: site.lineNumber,
      title: `${hit.label} in a test file (test-mode key, not counted)`, evidence: site.line, fix: 'Nothing to do unless this is a live key.' }), noted: true };
  }
  const isTestKey = hit.kind === 'test';
  const publicVariable = isTestKey ? null : PUBLIC_ENV_LINE.exec(site.line)?.[1];
  if (publicVariable !== undefined && publicVariable !== null && hit.kind !== 'webhook') return publicPrefixFinding(ctx, site, hit, publicVariable);
  if (hit.kind === 'webhook') return webhookFinding(ctx, site, hit, isTestKey);
  return mk(ctx, { check: 'secrets.key_pattern', resource: hit.type, severity: isTestKey ? 'low' : severityOf(hit.type), confidence: 'certain', file: site.file.rel, line: site.lineNumber,
    title: `${hit.label} in source${isTestKey ? ' (test value)' : ''}`, evidence: site.line, fix: isTestKey ? 'Confirm this is a dummy value.' : FIX_ROTATE });
}

/**
 * A Google API key (AIza...) in a Firebase client config ships in every app and website by design: Google's
 * guidance is to restrict it and rely on Firebase rules, not to hide it. HEURISTIC: only a named
 * client config file counts (firebase_options.dart, google-services.json, GoogleService-Info.plist), and only its own Firebase key field (apiKey, API_KEY, current_key); a marker in any other file proves nothing. The same key shape elsewhere (a server file, a Gemini key) is still a secret.
 */
const GOOGLE_API_KEY = /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g;
const FIREBASE_CLIENT_FILE = /(?:^|\/)(?:firebase_options\.dart|google-services\.json|GoogleService-Info\.plist)$/;
/** A Firebase client file by its name alone. */
const isFirebaseNamedFile = (file: SrcFile): boolean => FIREBASE_CLIENT_FILE.test(file.rel);
const FIREBASE_KEY_FIELD = /^(?:api_?key|current_key)$/i;
/**
 * Whether this Google key is a public Firebase client key: only in a named client file (firebase_options.dart, google-services.json, GoogleService-Info.plist), and only as its
 * own Firebase key field (apiKey, API_KEY, current_key). Any other name, or any other file, stays a finding: no heuristic outside the named files.
 */
export function isPublicFirebaseKey(file: SrcFile, text: string, at: number): boolean {
  if (!isFirebaseNamedFile(file)) return false;
  // bounded: 300 (only the 300 characters before the key are searched)
  const name = /([A-Za-z_][\w-]*)["']?\s*[:=]\s*["']?$/.exec(text.slice(Math.max(0, at - 300), at))?.[1]; // the text before this one key, so each key is judged by its own field
  return name !== undefined && FIREBASE_KEY_FIELD.test(name);
}
/** One text the line rules read: a line of the file, or one plist pair written as NAME = "VALUE" (the pair may span lines or share one with other pairs). */
interface Site { text: string; index: number }
const PLIST_PAIR = /<key>\s*([^<]*?)\s*<\/key>\s*<string>\s*([^<]*?)\s*<\/string>/g;
/** The plist `<key>NAME</key><string>VALUE</string>` pairs of a file as the assignments NAME = "VALUE", each at the line its value ends on, with every line the pair touched. */
function plistPairs(file: SrcFile): { pairs: Site[]; touched: Set<number> } {
  const pairs: Site[] = [];
  const touched = new Set<number>();
  if (!file.text.includes('<key>') || !file.text.includes('<string>')) return { pairs, touched };
  const lineOf = (offset: number): number => file.text.slice(0, offset).split('\n').length - 1;
  for (const match of file.text.matchAll(PLIST_PAIR)) {
    const first = lineOf(match.index);
    const last = lineOf(match.index + match[0].length - 1);
    for (let n = first; n <= last; n++) touched.add(n);
    pairs.push({ text: `${match[1] ?? ''} = "${match[2] ?? ''}"`, index: last });
  }
  return { pairs, touched };
}
/** The texts the Firebase note reads: every line, except that a line a plist pair touched is read as its pairs, so no other value of that line is copied into the note's evidence. */
function siteLines(file: SrcFile): Site[] {
  const { pairs, touched } = plistPairs(file);
  return [...file.lines.flatMap((text, index) => (touched.has(index) ? [] : [{ text, index }])), ...pairs].sort((x, y) => x.index - y.index);
}
export const isGoogleApiKey = (value: string): boolean => /^AIza[0-9A-Za-z_-]{35}$/.test(value);

function firebaseKeyFindings(ctx: Ctx, file: SrcFile): Finding[] {
  const out: Finding[] = [];
  const seen = new Set<string>();
  siteLines(file).forEach(({ text: line, index: i }) => {
    if (line.length > MAX_SCANNED_LINE_LENGTH) return;
    for (const match of line.matchAll(GOOGLE_API_KEY)) {
      if (seen.has(match[0]) || !isPublicFirebaseKey(file, line, match.index)) continue;
      seen.add(match[0]);
      ctx.masker.register(match[0], 'google api key');
      out.push({ ...mk(ctx, { check: 'config.firebase_public_key', resource: 'google_api_key', severity: 'low', confidence: 'likely', file: file.rel, line: i + 1,
        title: 'Firebase or Google API key in a client config (public by design, not counted)', evidence: line,
        fix: 'No rotation needed. Restrict the key in the Google Cloud console (to your app ids or domains and the APIs you use) and rely on Firebase security rules for access.' }), noted: true });
    }
  });
  return out;
}

/** A credential name assigned a literal on a line where no known key format matched. */
function credentialFindings(ctx: Ctx, site: LineSite): Finding[] {
  const out: Finding[] = [];
  CREDENTIAL_ASSIGN.lastIndex = 0;
  for (const match of site.line.matchAll(CREDENTIAL_ASSIGN)) {
    const name = match[1] ?? '';
    const value = match[3] ?? '';
    // The name must sit in code, not inside a quoted string (a URL-parsing line such as split('access_token=')),
    // and the value must be a literal, never a read from the environment.
    if (inString(site.line, match.index) || ENV_READ.test(site.line.slice(match.index))) continue;
    if (isPlaceholder(value) || /\s/.test(value) || !/[A-Za-z]/.test(value) || !/\d/.test(value) || NOT_A_CREDENTIAL_VALUE_START.test(value)) continue;
    if (NOT_A_CREDENTIAL_NAME.test(name) || (isGoogleApiKey(value) && isPublicFirebaseKey(site.file, site.line, match.index + match[0].indexOf(value, name.length)))) continue;
    ctx.masker.register(value, 'credential');
    out.push(mk(ctx, { check: 'secrets.hardcoded_credential', resource: name, severity: 'high', confidence: 'likely', file: site.file.rel, line: site.lineNumber,
      title: `Hardcoded value assigned to ${name}`, evidence: site.line, fix: 'Read it from an environment variable or secret store instead of source.' }));
  }
  return out;
}

function lineFindings(state: ScanState, site: LineSite, isDocFile: boolean): Finding[] {
  const { ctx } = state;
  const hits = matchLine(site.line);
  for (const hit of hits) { ctx.masker.register(hit.value, hit.type); state.treeValues.add(hit.value); }
  const envHit = envLineHit(site.file.rel, site.line);
  if (envHit) state.treeValues.add(envHit.value);
  const envName = SERVICE_ROLE_ENV_NAME.exec(site.line)?.[1];
  if (envName !== undefined && !site.file.rel.endsWith(SECRETS_PYTHON_EXTENSION)) return serviceRoleEnvFinding(state, site, envName);
  const out = hits.flatMap((hit) => hitFinding(state, site, hit) ?? []);
  if (!hits.length && !isDocFile && !site.isTestFile && envName === undefined) out.push(...credentialFindings(ctx, site));
  return out;
}

/** Registers the body of every private key block, so no copy of it can leak. */
function registerPrivateKeys(ctx: Ctx, file: SrcFile): void {
  for (const match of file.text.matchAll(PEM_BLOCK)) {
    const body = match[2] ?? '';
    ctx.masker.register(body.replace(/\s+/g, ''), 'private key');
    for (const line of body.split('\n')) ctx.masker.register(line.trim(), 'private key');
  }
}

function namedWebhookFindings(ctx: Ctx, file: SrcFile): Finding[] {
  const out: Finding[] = [];
  file.lines.forEach((line, i) => {
    const match = NAMED_WEBHOOK_SECRET.exec(line);
    const value = match?.[3] ?? '';
    if (!match || isPlaceholder(value) || matchLine(line).length) return;
    const name = match[1] ?? '';
    ctx.masker.register(value, 'webhook secret');
    out.push(mk(ctx, { check: 'secrets.webhook_secret', resource: name, severity: 'high', confidence: 'likely', file: file.rel, line: i + 1, title: `Hardcoded signing secret in ${name}`, evidence: line, fix: FIX_MOVE_TO_ENV }));
  });
  return out;
}

/** Registers every secret value a file holds, in its lines and in its plist pairs, before any line of it produces evidence, so a finding about one value never carries a piece of another. */
function registerFileSecrets(ctx: Ctx, file: SrcFile): void {
  const texts = [...file.lines, ...plistPairs(file).pairs.map((pair) => pair.text)];
  for (const text of texts) {
    if (text.length > MAX_SCANNED_LINE_LENGTH) continue;
    for (const hit of matchLine(text)) ctx.masker.register(hit.value, hit.type);
    for (const match of text.matchAll(GOOGLE_API_KEY)) ctx.masker.register(match[0], 'google api key');
    for (const match of text.matchAll(CREDENTIAL_ASSIGN)) {
      const value = match[3] ?? '';
      if (!isPlaceholder(value) && !/\s/.test(value) && /[A-Za-z]/.test(value) && /\d/.test(value)) ctx.masker.register(value, 'credential');
    }
    const webhook = NAMED_WEBHOOK_SECRET.exec(text)?.[3];
    if (webhook && !isPlaceholder(webhook)) ctx.masker.register(webhook, 'webhook secret');
  }
}

/** The offset of each line in the text the lines were split from (split on "\n", so each line is followed by one character). */
function lineStarts(lines: readonly string[]): number[] {
  let at = 0;
  return lines.map((line) => { const start = at; at += line.length + 1; return start; });
}

function scanFile(state: ScanState, file: SrcFile): Finding[] {
  const inTestPath = isTestPath(file.rel);
  const isTestFile = inTestPath || isExampleFile(file.rel);
  const isDocFile = DOC_FILE.test(file.rel);
  const scanned = file.text.includes('PRIVATE KEY') ? pemScan(file.text) : null;
  const pem = scanned?.structures ?? NO_PEM;
  // Blocks past the limit are not judged, so they keep their severity; the file is named as not fully checked, never passed as clean.
  if (scanned?.truncated) state.ctx.notRun.push({ check: 'secrets.key_pattern', why: `${file.rel}: private key blocks not fully checked (more than ${PEM_MAX_BEGINS} BEGIN lines, the rest keep their severity)`, file: file.rel });
  registerPrivateKeys(state.ctx, file);
  registerFileSecrets(state.ctx, file);
  const out: Finding[] = file.text.includes('AIza') ? firebaseKeyFindings(state.ctx, file) : [];
  // Every original line is scanned exactly as it always was; the plist pairs are scanned in addition, and a finding both ways found (same check, resource and line) is kept once.
  const starts = lineStarts(file.lines);
  const raw = file.lines.flatMap((line, i) => (line.length > MAX_SCANNED_LINE_LENGTH ? [] : lineFindings(state, { file, line, lineNumber: i + 1, isTestFile, inTestPath, isDocFile, pem, lineStart: starts[i] ?? -1 }, isDocFile)));
  const found = new Set(raw.map((g) => `${g.check}|${g.resource}|${g.line}`));
  const viaPairs = plistPairs(file).pairs.flatMap(({ text: line, index: i }) => (line.length > MAX_SCANNED_LINE_LENGTH ? [] : lineFindings(state, { file, line, lineNumber: i + 1, isTestFile, inTestPath, isDocFile, pem, lineStart: -1 }, isDocFile)));
  out.push(...raw, ...viaPairs.filter((g) => !found.has(`${g.check}|${g.resource}|${g.line}`)));
  if (!isTestFile && !isDocFile) out.push(...namedWebhookFindings(state.ctx, file));
  return out;
}

function historyFindings(ctx: Ctx, treeValues: ReadonlySet<string>, additions: { file: string; line: number; text: string; commit: string }[]): Finding[] {
  const out: Finding[] = [];
  const seen = new Set<string>();
  for (const addition of additions) {
    if (addition.text.length > MAX_SCANNED_LINE_LENGTH) continue;
    const isExample = isExampleFile(addition.file);
    const isWeak = isTestPath(addition.file) || isExample || HISTORY_WEAK_DOC_FILE.test(addition.file);
    const envHit = envLineHit(addition.file, addition.text);
    const key = /^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=/.exec(addition.text)?.[1] ?? '';
    const place = placeReason({ inTestPath: isTestPath(addition.file), isTestFile: isExample, isDocFile: HISTORY_WEAK_DOC_FILE.test(addition.file) });
    for (const hit of [...matchLine(addition.text), ...(envHit ? [envHit] : [])]) {
      if (hit.kind === 'test' || isPlaceholder(hit.value) || treeValues.has(hit.value) || seen.has(hit.value)) continue;
      if (isExample && isExamplePlaceholder(hit.value, key)) continue;
      seen.add(hit.value);
      ctx.masker.register(hit.value, hit.type);
      const valueHash = createHash('sha256').update(hit.value).digest('hex').slice(0, HISTORY_RESOURCE_HASH_LENGTH);
      const inTree = existsSync(path.join(ctx.root, addition.file));
      const where = inTree ? `the file is still in the tree, this value is not` : 'no longer in the tree';
      const note = isExample ? ' (an example file with a real-looking value: replace with a placeholder)' : isWeak ? ' (in a fixture, example or doc: confirm it was never a real key)' : '';
      const found = mk(ctx, { check: 'secrets.key_in_history', resource: `${hit.type}@${valueHash}`, severity: 'high', confidence: isWeak ? 'likely' : 'certain', file: addition.file, line: addition.line,
        title: `${hit.label} in git history (commit ${addition.commit.slice(0, SHORT_SHA_LENGTH)}), ${where}${note}`, evidence: addition.text,
        fix: isExample ? 'Replace the value with a placeholder. If it was ever a real key, rotate it.' : 'Rotate the key (removing it from history does not make it safe), then purge it from history if the repository is or will be shared.' });
      out.push(qualify(found, keyStructure(hit.type, hit.value), place));
    }
  }
  return out;
}

function scanHistory(ctx: Ctx, treeValues: ReadonlySet<string>): Finding[] {
  if (ctx.opts.history === false) {
    ctx.tools['git'] = 'skipped: disabled';
    ctx.notRun.push({ check: 'secrets.key_in_history', why: 'git history scan disabled (--no-history)' });
    return [];
  }
  if (!isTopLevel(ctx.root)) {
    const isInside = git(ctx.root, ['rev-parse', '--is-inside-work-tree'], { timeout: GIT_PROBE_TIMEOUT_MS }).stdout.trim() === 'true';
    const why = isInside ? 'the scanned folder is a subdirectory of a git repository, so its history was not scanned (scan the repository root)' : 'the folder is not a git repository, so there is no history to scan';
    ctx.tools['git'] = isInside ? 'skipped: not a repository root' : 'skipped: not a git repository';
    ctx.notRun.push({ check: 'secrets.key_in_history', why });
    return [];
  }
  const history = historyAdditions(ctx.root);
  if (!history.ok) {
    ctx.tools['git'] = `failed: ${history.error}`;
    ctx.errors.push(`git history scan failed: ${history.error}`);
    ctx.notRun.push({ check: 'secrets.key_in_history', why: `git history scan failed: ${history.error}` });
    return [];
  }
  ctx.tools['git'] = 'ran';
  return historyFindings(ctx, treeValues, history.adds);
}

export function run(ctx: Ctx): Finding[] {
  const state: ScanState = { ctx, treeValues: new Set(), browserSeen: new Set() };
  const out = ctx.files.flatMap((file) => scanFile(state, file));
  return [...out, ...scanHistory(ctx, state.treeValues)];
}
