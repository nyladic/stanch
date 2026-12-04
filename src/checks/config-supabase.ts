// supabase/config.toml: the auth settings that decide how long a login lasts and where tokens may be sent.
import type { Ctx, Finding, Severity, SrcFile } from '../types.js';
import { mk } from '../finding.js';
import { JWT_EXPIRY_MAX_SECONDS, MIN_PASSWORD_LENGTH } from '../config.js';

const SUPABASE_CONFIG = /(^|\/)supabase\/config(\.[\w-]+)?\.toml$/;

const PRODUCTION_FILE = /prod/i;

const REMOTE_SECTION_PREFIX = 'remotes.';

const AUTH_SECTION = /(^|\.)auth$/;

const AUTH_EMAIL_SECTION = /(^|\.)auth\.email$/;

const LOCAL_HOST = /localhost|127\.0\.0\.1|0\.0\.0\.0/;

const TOML_TRAILING_COMMENT = /(^|\s)#.*$/;

/** The name in a `[section]` or `[[table]]` line, or null. Strips the leading `[` and trailing `]` runs, so it reads the line once. */
function tomlHeader(line: string): string | null {
  if (!line.startsWith('[') || !line.endsWith(']')) return null;
  let from = 0;
  let to = line.length;
  while (line.charAt(from) === '[') from++;
  while (to > from && line.charAt(to - 1) === ']') to--;
  const inner = line.slice(from, to).trim();
  return inner === '' || inner.includes(']') ? null : inner;
}

export interface TomlEntry { section: string; key: string; val: string; line: number }

/** The key = value lines of a TOML file with their section. A multi-line array is joined into one value. */
export function parseToml(file: SrcFile): TomlEntry[] {
  const out: TomlEntry[] = [];
  let section = '';
  for (let index = 0; index < file.lines.length; index++) {
    const line = (file.lines[index] ?? '').replace(TOML_TRAILING_COMMENT, '').trim();
    const header = tomlHeader(line);
    if (header !== null) { section = header.replace(/\s/g, ''); continue; }
    const assignment = /^([A-Za-z0-9_.-]+)\s*=\s*(.*)$/.exec(line);
    if (!assignment) continue;
    let value = assignment[2] ?? '';
    const startLine = index + 1;
    if (value.startsWith('[') && !value.includes(']')) {
      while (++index < file.lines.length) {
        const continuation = file.lines[index] ?? '';
        value += ' ' + continuation.replace(TOML_TRAILING_COMMENT, '').trim();
        if (continuation.includes(']')) break;
      }
    }
    out.push({ section, key: assignment[1] ?? '', val: value.trim(), line: startLine });
  }
  return out;
}

interface Judgement { severity: Severity; title: string; fix: string }

function urlJudgement(entry: TomlEntry, isProduction: boolean): Judgement | null {
  const urls = [...entry.val.matchAll(/['"]([^'"]*)['"]/g)].map((match) => match[1] ?? '');
  const hostOf = (url: string): string => url.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split('/')[0] ?? '';
  if (urls.some((url) => hostOf(url).includes('*'))) {
    return { severity: 'high', title: `${entry.key} allows a wildcard host`, fix: 'List exact production URLs. A wildcard host lets an attacker receive auth tokens on a site they control.' };
  }
  if (isProduction && urls.some((url) => LOCAL_HOST.test(hostOf(url)))) return { severity: 'medium', title: `${entry.key} points at localhost in production config`, fix: 'Use the production URL.' };
  return null;
}

function judgeEntry(entry: TomlEntry, isProduction: boolean): Judgement | null {
  const inAuth = AUTH_SECTION.test(entry.section);
  if (inAuth && entry.key === 'jwt_expiry' && Number(entry.val) > JWT_EXPIRY_MAX_SECONDS) {
    return { severity: 'medium', title: `JWT expiry is ${entry.val} seconds, longer than a week`, fix: 'Set jwt_expiry to an hour or a day and rely on refresh tokens.' };
  }
  if (inAuth && entry.key === 'minimum_password_length' && Number(entry.val) < MIN_PASSWORD_LENGTH) {
    return { severity: 'medium', title: `Minimum password length is ${entry.val}, under ${MIN_PASSWORD_LENGTH}`, fix: `Set minimum_password_length to ${MIN_PASSWORD_LENGTH} or more.` };
  }
  if (AUTH_EMAIL_SECTION.test(entry.section) && entry.key === 'enable_confirmations' && /^false$/i.test(entry.val)) {
    return { severity: 'medium', title: 'Email confirmations are off, so anyone can sign up with an address they do not own', fix: 'Set enable_confirmations = true before launch.' };
  }
  if (inAuth && (entry.key === 'site_url' || entry.key === 'additional_redirect_urls')) return urlJudgement(entry, isProduction);
  return null;
}

export function supabaseAuth(ctx: Ctx): Finding[] {
  const out: Finding[] = [];
  for (const file of ctx.files) {
    if (!SUPABASE_CONFIG.test(file.rel)) continue;
    const isProductionFile = PRODUCTION_FILE.test(file.rel);
    for (const entry of parseToml(file)) {
      const judgement = judgeEntry(entry, isProductionFile || entry.section.startsWith(REMOTE_SECTION_PREFIX));
      if (!judgement) continue;
      out.push(mk(ctx, { check: 'config.supabase_auth', resource: `${entry.section}.${entry.key}`, severity: judgement.severity, confidence: 'certain', file: file.rel, line: entry.line,
        title: judgement.title, evidence: `${entry.key} = ${entry.val}`, fix: judgement.fix }));
    }
  }
  return out;
}
