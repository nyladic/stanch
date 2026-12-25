import type { Ctx, Finding, SrcFile } from '../types.js';
import { mk, isExampleFile } from '../finding.js';
import { git, isTopLevel } from '../git.js';
import { matchLine, type KeyHit } from './secrets.js';
import { isPlaceholder } from '../secret.js';
import { MIN_LIVE_VALUE_LENGTH, GIT_LS_FILES_TIMEOUT_MS, GIT_CHECK_IGNORE_TIMEOUT_MS, MAX_KEYS_SHOWN, PUBLIC_ENV_NAME } from '../config.js';
import { ENV_FILE_ARGUMENT } from '../config.js';

const SECRET_KEY_NAME = /SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE|SERVICE_?ROLE|API_?KEY|CREDENTIAL|DATABASE_URL|DB_URL|_KEY$/i;

const ENV_ASSIGNMENT = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/;

const BROWSER_PREFIX = /^(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC)_/;

const OUTER_QUOTES = /^['"]|['"]$/g;

const URL_WITH_PASSWORD = /^[a-z][\w+.-]*:\/\/[^/\s:@]+:[^@\s]{4,}@(?!localhost|127\.|0\.0\.0\.0|db\b)/i;

const NOT_A_SECRET_VALUE = /^(?:https?:|\/|\.)/;

export const id = 'envfiles';

interface EnvEntry { key: string; lineIndex: number }

const unquote = (raw: string): string => raw.trim().replace(OUTER_QUOTES, '');

function isLiveValue(key: string, raw: string): boolean {
  const value = unquote(raw);
  if (!value || isPlaceholder(value)) return false;
  if (matchLine(value).some((hit) => hit.kind !== 'test')) return true;
  if (PUBLIC_ENV_NAME.test(key) || !SECRET_KEY_NAME.test(key)) return false;
  if (/^(?:(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC)_)?FIREBASE_API_KEY$/i.test(key) && /^AIza[0-9A-Za-z_-]{35}$/.test(value)) return false; // a Firebase web key is public by design
  if (URL_WITH_PASSWORD.test(value)) return true;
  return value.length >= MIN_LIVE_VALUE_LENGTH && !/\s/.test(value) && !NOT_A_SECRET_VALUE.test(value) && /[A-Za-z]/.test(value) && /\d/.test(value);
}

/**
 * The credential an env-file line holds when it is a live-looking value that no known key format covers
 * (a database URL with a password, a signing secret). History uses it so a removed env file names every
 * credential in it, as the tracked-file check does. null for any other line.
 */
export function envLineHit(rel: string, line: string): KeyHit | null {
  if (!ENV_FILE_ARGUMENT.test(rel)) return null;
  const match = ENV_ASSIGNMENT.exec(line);
  const key = match?.[1];
  if (key === undefined || !isLiveValue(key, match?.[2] ?? '') || matchLine(line).length) return null;
  return { type: 'env_value', label: `Credential ${key} in an env file`, value: unquote(match?.[2] ?? ''), kind: 'live', index: 0 };
}

/** Registers every live value with the masker so no later text can print it. */
function readEntries(ctx: Ctx, file: SrcFile): { keys: EnvEntry[]; live: EnvEntry[] } {
  const keys: EnvEntry[] = [];
  const live: EnvEntry[] = [];
  file.lines.forEach((line, lineIndex) => {
    const match = ENV_ASSIGNMENT.exec(line);
    if (!match) return;
    const key = match[1] ?? '';
    const value = match[2] ?? '';
    keys.push({ key, lineIndex });
    if (!isLiveValue(key, value)) return;
    live.push({ key, lineIndex });
    for (const hit of matchLine(value)) ctx.masker.register(hit.value, hit.type);
    ctx.masker.register(unquote(value), 'env value');
  });
  return { keys, live };
}

const keyNames = (entries: readonly EnvEntry[]): string => `keys: ${entries.slice(0, MAX_KEYS_SHOWN).map((entry) => entry.key).join(', ')}`;

function liveFinding(ctx: Ctx, file: SrcFile, live: readonly [EnvEntry, ...EnvEntry[]]): Finding {
  const publicLive = live.find((entry) => BROWSER_PREFIX.test(entry.key) && matchLine(file.lines[entry.lineIndex] ?? '').some((hit) => hit.kind !== 'test'));
  const publicNote = publicLive ? `, and ${publicLive.key} carries a secret under a public prefix that ships it to the browser` : '';
  return mk(ctx, { check: 'secrets.env_committed', resource: file.rel, severity: 'high', confidence: 'likely', file: file.rel, line: live[0].lineIndex + 1,
    title: `Tracked env file ${file.rel} holds live-looking values${publicNote}`, evidence: keyNames(live),
    fix: 'Rotate these values, remove the file from git (git rm --cached) and add it to .gitignore. Keep a .env.example with names only.' });
}

function unignoredFinding(ctx: Ctx, file: SrcFile, keys: readonly [EnvEntry, ...EnvEntry[]]): Finding {
  return mk(ctx, { check: 'secrets.env_committed', resource: file.rel, severity: 'medium', confidence: 'certain', file: file.rel, line: keys[0].lineIndex + 1,
    title: `Env file ${file.rel} is tracked by git and not covered by .gitignore`, evidence: keyNames(keys),
    fix: 'Add the file to .gitignore, remove it from git (git rm --cached), and keep a .env.example with names only.' });
}

const isNonEmpty = <T>(items: readonly T[]): items is readonly [T, ...T[]] => items.length > 0;

function checkTrackedEnvFile(ctx: Ctx, file: SrcFile): Finding | null {
  const { keys, live } = readEntries(ctx, file);
  if (!isNonEmpty(keys)) return null;
  if (isNonEmpty(live)) return liveFinding(ctx, file, live);
  const isIgnored = git(ctx.root, ['check-ignore', '-q', '--no-index', '--', file.rel], { timeout: GIT_CHECK_IGNORE_TIMEOUT_MS }).status === 0;
  return isIgnored ? null : unignoredFinding(ctx, file, keys);
}

export function run(ctx: Ctx): Finding[] {
  const envFiles = ctx.files.filter((f) => ENV_FILE_ARGUMENT.test(f.rel) && !isExampleFile(f.rel));
  if (!envFiles.length) return [];
  if (!isTopLevel(ctx.root)) { ctx.tools['envFiles'] = 'skipped: not a repository root'; return []; }
  const listing = git(ctx.root, ['ls-files', '-z', '--cached'], { timeout: GIT_LS_FILES_TIMEOUT_MS });
  if (listing.status !== 0) { ctx.tools['envFiles'] = 'failed: git ls-files'; return []; }
  const tracked = new Set(listing.stdout.split('\0').filter(Boolean));
  const out: Finding[] = [];
  for (const file of envFiles) {
    if (!tracked.has(file.rel)) continue;
    const finding = checkTrackedEnvFile(ctx, file);
    if (finding) out.push(finding);
  }
  return out;
}
