import { createHash } from 'node:crypto';
import { jwtPayload, isPlaceholder, isExamplePlaceholder } from '../secret.js';
import { KEY_PATTERNS } from '../config.js';
import type { Ctx, Finding, KeyKind, Severity, SrcFile } from '../types.js';
import { mk, isTestPath, isExampleFile } from '../finding.js';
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

const FIX_ROTATE = 'Rotate this key now, move it to a server-only environment variable, and keep it out of the repository.';

const FIX_MOVE_TO_ENV = 'Move the secret to an environment variable and rotate it.';

const SECRETS_PYTHON_EXTENSION = '.py';

const SEED_FILE = /(?:^|\/)(?:seeds?|seeders?|demos?|fixtures?)\/|(?:^|\/)(?:seed|demo)[\w.-]*\.[a-z]+$|[_.-]seed(?:s|ers?)?\.[a-z]+$/i;

const PASSWORD_NAME = /passw(?:or)?d|pwd/i;

const ENV_WORD = /\b(?:NODE_ENV|APP_ENV|RAILS_ENV|RACK_ENV|FLASK_ENV|DJANGO_ENV|GO_ENV|ENVIRONMENT|ENV)\b/i;

const ENV_VALUE = /['"](?:production|prod|development|dev|test|local)['"]/i;

const REFUSAL = /\b(?:return|exit|throw|raise|abort|panic|die)\b|process\.exit|sys\.exit|os\.Exit/;

const COMMENT_LINE = /^\s*(?:\/\/|#|\*|\/\*|--)/;
/** The environment is production (== 'production'), or is not a development one (!= 'development'): the two conditions under which a guard refuses. A negated production test is the opposite and does not count. */
const REFUSES_ON_PRODUCTION = /(?<!!)={2,3}\s*['"](?:production|prod)['"]|['"](?:production|prod)['"]\s*={2,3}|!={1,2}\s*['"](?:development|dev|test|local)['"]/i;

const BLOCK_START = /[{:]\s*$/;
const NEW_SCOPE = /\b(?:function|def|class)\b|=>/;
/**
 * A code line that tests the environment so it is true in production, with the refusal in the same statement (after the test on that line) or, when the line opens a block,
 * in the next two lines before another function begins: the script stops in production. A return elsewhere in the file is not a refusal.
 */
function hasProductionGuard(lines: readonly string[]): boolean {
  return lines.some((line, i) => {
    if (COMMENT_LINE.test(line) || !ENV_WORD.test(line) || !ENV_VALUE.test(line)) return false;
    const test = REFUSES_ON_PRODUCTION.exec(line);
    if (!test) return false;
    if (REFUSAL.test(line.slice(test.index + test[0].length))) return true;
    if (!BLOCK_START.test(line)) return false;
    const body: string[] = [];
    for (const next of lines.slice(i + 1, i + 3)) { if (COMMENT_LINE.test(next)) continue; if (NEW_SCOPE.test(next)) break; body.push(next); }
    return REFUSAL.test(body.join('\n'));
  });
}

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

export interface KeyHit { type: string; label: string; value: string; kind: KeyKind }

export function matchLine(line: string): KeyHit[] {
  const out: KeyHit[] = [];
  for (const pattern of KEY_PATTERNS) {
    pattern.re.lastIndex = 0;
    for (const match of line.matchAll(pattern.re)) {
      if (pattern.kind !== 'jwt') {
        out.push({ type: pattern.type, label: pattern.label, value: match[0], kind: pattern.kind });
        continue;
      }
      if (jwtPayload(match[0])?.['role'] !== 'service_role') continue;
      out.push({ type: SERVICE_ROLE_JWT_TYPE, label: 'Supabase service-role key (JWT)', value: match[0], kind: 'live' });
    }
  }
  return out;
}

/** What the scan has seen so far, shared across files. */
interface ScanState { ctx: Ctx; treeValues: Set<string>; browserSeen: Set<string> }
/** `isTestFile` is a test path or an example file; `inTestPath` is a test path only. */
interface LineSite { file: SrcFile; line: string; lineNumber: number; isTestFile: boolean; inTestPath: boolean }

const severityOf = (type: string): Severity => KEY_SEVERITY[type] ?? DEFAULT_KEY_SEVERITY;

function serviceRoleEnvFinding(state: ScanState, site: LineSite, envName: string): Finding[] {
  if (state.browserSeen.has(site.file.rel)) return [];
  state.browserSeen.add(site.file.rel);
  return [mk(state.ctx, { check: 'secrets.service_role_browser', resource: envName, severity: 'critical', confidence: 'certain', file: site.file.rel, line: site.lineNumber,
    title: `Env var ${envName} puts a service-role key in the browser bundle`, evidence: site.line, fix: 'Remove the NEXT_PUBLIC_/VITE_ prefix, rotate the key, and use it only in server code.' })];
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

function hitFinding(state: ScanState, site: LineSite, hit: KeyHit): Finding | null {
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
  const isTestKey = hit.kind === 'test' || (site.isTestFile && !site.inTestPath);
  const publicVariable = isTestKey ? null : PUBLIC_ENV_LINE.exec(site.line)?.[1];
  if (publicVariable !== undefined && publicVariable !== null && hit.kind !== 'webhook') return publicPrefixFinding(ctx, site, hit, publicVariable);
  if (hit.kind === 'webhook') return webhookFinding(ctx, site, hit, isTestKey);
  return mk(ctx, { check: 'secrets.key_pattern', resource: hit.type, severity: isTestKey ? 'low' : severityOf(hit.type), confidence: 'certain', file: site.file.rel, line: site.lineNumber,
    title: `${hit.label} in source${isTestKey ? ' (test value)' : ''}`, evidence: site.line, fix: isTestKey ? 'Confirm this is a dummy value.' : FIX_ROTATE });
}

/**
 * A Google API key (AIza...) in a Firebase client config ships in every app and website by design: Google's
 * guidance is to restrict it and rely on Firebase rules, not to hide it. HEURISTIC: a file counts as a Firebase
 * client config by its name (firebase_options.dart, google-services.json, GoogleService-Info.plist) or when it
 * has a Firebase config marker in the same bracket group (a marker elsewhere in the file proves nothing). The same key shape elsewhere (a server file, a Gemini key) is still a secret.
 */
const GOOGLE_API_KEY = /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g;
const FIREBASE_CLIENT_FILE = /(?:^|\/)(?:firebase_options\.dart|google-services\.json|GoogleService-Info\.plist)$/;
const FIREBASE_CONFIG_MARKER = /\b(?:authDomain|messagingSenderId|firebaseConfig|FirebaseOptions)\b/;
/** A Firebase client file by its name alone. */
const isFirebaseNamedFile = (file: SrcFile): boolean => FIREBASE_CLIENT_FILE.test(file.rel);
/** A line that names a non-Firebase use of the key (a Gemini, Maps or server key): such a key is a secret even in a file that has a Firebase config. */
const NOT_FIREBASE_KEY_LINE = /gemini|generativ|palm|openai|vertex|maps|vision|translate|server|secret|private|admin|token/i;
const OPENERS = '({[';
const CLOSERS = ')}]';
/** The text of the innermost bracket group around a position, from the start of the line that opens it, or null at the top level. */
function enclosingGroup(text: string, pos: number): string | null {
  let depth = 0;
  let open = -1;
  for (let i = pos - 1; i >= 0; i--) {
    const ch = text.charAt(i);
    if (CLOSERS.includes(ch)) depth++;
    else if (OPENERS.includes(ch)) { if (depth === 0) { open = i; break; } depth--; }
  }
  if (open < 0) return null;
  let end = text.length;
  depth = 0;
  for (let i = open; i < text.length; i++) {
    const ch = text.charAt(i);
    if (OPENERS.includes(ch)) depth++;
    else if (CLOSERS.includes(ch) && --depth === 0) { end = i + 1; break; }
  }
  return text.slice(text.lastIndexOf('\n', open) + 1, end);
}
/**
 * Whether the Google key on this line is a public Firebase client key: the file is named like one, or the key sits inside the same bracket group
 * as a Firebase config marker (authDomain, messagingSenderId, FirebaseOptions) and its line names no other use. A marker elsewhere in the file proves nothing.
 */
export function isPublicFirebaseKey(file: SrcFile, lineIndex: number): boolean {
  if (isFirebaseNamedFile(file)) return true;
  if (!FIREBASE_CONFIG_MARKER.test(file.text)) return false;
  const line = file.lines[lineIndex] ?? '';
  const at = line.search(/AIza/);
  if (at < 0 || NOT_FIREBASE_KEY_LINE.test(line)) return false;
  const start = file.lines.slice(0, lineIndex).reduce((n, l) => n + l.length + 1, 0);
  const group = enclosingGroup(file.lines.join('\n'), start + at);
  return group !== null && FIREBASE_CONFIG_MARKER.test(group);
}
export const isGoogleApiKey = (value: string): boolean => /^AIza[0-9A-Za-z_-]{35}$/.test(value);

function firebaseKeyFindings(ctx: Ctx, file: SrcFile): Finding[] {
  const out: Finding[] = [];
  const seen = new Set<string>();
  file.lines.forEach((line, i) => {
    if (line.length > MAX_SCANNED_LINE_LENGTH) return;
    for (const match of line.matchAll(GOOGLE_API_KEY)) {
      if (seen.has(match[0]) || !isPublicFirebaseKey(file, i)) continue;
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
    if (NOT_A_CREDENTIAL_NAME.test(name) || (isGoogleApiKey(value) && isPublicFirebaseKey(site.file, site.lineNumber - 1))) continue;
    ctx.masker.register(value, 'credential');
    // A known password in a seed or demo script is a development convenience: noted when the script refuses to run in production, low otherwise.
    const isSeedPassword = SEED_FILE.test(site.file.rel) && PASSWORD_NAME.test(name);
    const guarded = isSeedPassword && hasProductionGuard(site.file.lines);
    out.push({ ...mk(ctx, { check: 'secrets.hardcoded_credential', resource: name, severity: isSeedPassword ? 'low' : 'high', confidence: 'likely', file: site.file.rel, line: site.lineNumber,
      title: `Hardcoded value assigned to ${name}${guarded ? ' in a seed script that refuses to run in production (not counted)' : isSeedPassword ? ' in a seed or demo script' : ''}`, evidence: site.line, fix: 'Read it from an environment variable or secret store instead of source.' }), ...(guarded ? { noted: true } : {}) });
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

function scanFile(state: ScanState, file: SrcFile): Finding[] {
  const inTestPath = isTestPath(file.rel);
  const isTestFile = inTestPath || isExampleFile(file.rel);
  const isDocFile = DOC_FILE.test(file.rel);
  registerPrivateKeys(state.ctx, file);
  const out: Finding[] = file.text.includes('AIza') ? firebaseKeyFindings(state.ctx, file) : [];
  file.lines.forEach((line, i) => {
    if (line.length > MAX_SCANNED_LINE_LENGTH) return;
    out.push(...lineFindings(state, { file, line, lineNumber: i + 1, isTestFile, inTestPath }, isDocFile));
  });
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
    for (const hit of [...matchLine(addition.text), ...(envHit ? [envHit] : [])]) {
      if (hit.kind === 'test' || isPlaceholder(hit.value) || treeValues.has(hit.value) || seen.has(hit.value)) continue;
      if (isExample && isExamplePlaceholder(hit.value, key)) continue;
      seen.add(hit.value);
      ctx.masker.register(hit.value, hit.type);
      const valueHash = createHash('sha256').update(hit.value).digest('hex').slice(0, HISTORY_RESOURCE_HASH_LENGTH);
      const inTree = existsSync(path.join(ctx.root, addition.file));
      const where = inTree ? `the file is still in the tree, this value is not` : 'no longer in the tree';
      const note = isExample ? ' (an example file with a real-looking value: replace with a placeholder)' : isWeak ? ' (in a fixture, example or doc: confirm it was never a real key)' : '';
      out.push(mk(ctx, { check: 'secrets.key_in_history', resource: `${hit.type}@${valueHash}`, severity: isExample ? 'low' : 'high', confidence: isWeak ? 'likely' : 'certain', file: addition.file, line: addition.line,
        title: `${hit.label} in git history (commit ${addition.commit.slice(0, SHORT_SHA_LENGTH)}), ${where}${note}`, evidence: addition.text,
        fix: isExample ? 'Replace the value with a placeholder. If it was ever a real key, rotate it.' : 'Rotate the key (removing it from history does not make it safe), then purge it from history if the repository is or will be shared.' }));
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
