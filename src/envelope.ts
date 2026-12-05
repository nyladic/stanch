// Agents write AI and verify envelopes straight to disk, so the file itself can hold a raw credential. Every read
// goes through here first: the file is rewritten in masked form (atomically, 0600) before anything else uses it.
import fs from 'node:fs';
import path from 'node:path';
import { MODES } from './config.js';
import { parseJson } from './parse.js';
import { redactDeep } from './redact.js';
import { assertPlain, assertStanchTree, posix, writeAtomic } from './fsutil.js';
import { maskSecrets } from './secret.js';
import { TEMP_SUFFIX, JSON_SUFFIX } from './config.js';

/** Files Stanch itself keeps in .stanch and writes already masked. Everything else (ai-*.json shards of any layout,
 * verify-*.json, *.tmp leftovers, any unknown file) may hold what an agent or an interrupted run left raw. */
const OWN_FILES: ReadonlySet<string> = new Set(['scan.json', 'map.json', 'baseline.json', 'earlier.json', 'carried.json', 'checklist.json', 'state.json', 'events.jsonl', 'state.lock', 'report.md', 'report.html', '.gitignore']);

/** What the file held, masked, or why it could not be read. `data` is unchecked: pass it to a parser in parse.ts. */
export type MaskedRead = { data: unknown; error?: undefined } | { error: string; data?: undefined };

const isMissing = (cause: unknown): boolean => cause instanceof Error && 'code' in cause && cause.code === 'ENOENT';
const restrict = (file: string): void => { if (posix) fs.chmodSync(file, MODES.file); };

type Parsed = { ok: true; value: unknown } | { ok: false };
function tryParse(raw: string): Parsed {
  try { return { ok: true, value: parseJson(raw) }; } catch { return { ok: false }; }
}

/** Rewrite a file that is not JSON with its secrets masked. A failed rewrite leaves the file as it was. */
function maskBrokenJson(file: string, raw: string): void {
  const masked = maskSecrets(raw);
  if (masked !== raw) writeAtomic(file, masked);
}

/** Read a JSON envelope, leaving only its masked form on disk. */
export function readMaskedValue(file: string): MaskedRead {
  assertPlain(file);
  let raw: string;
  try { raw = fs.readFileSync(file, 'utf8'); } catch (cause) { return { error: isMissing(cause) ? 'file missing' : 'unreadable' }; }
  const parsed = tryParse(raw);
  if (!parsed.ok) {
    try { maskBrokenJson(file, raw); restrict(file); } catch { /* the error below already tells the caller the file is unusable */ }
    return { error: 'not valid JSON' };
  }
  try {
    const data = redactDeep(parsed.value);
    const masked = JSON.stringify(data);
    if (masked !== JSON.stringify(parsed.value)) writeAtomic(file, masked + '\n');
    restrict(file);
    return { data };
  } catch { return { error: 'could not be rewritten masked' }; }
}

/** Mask one leftover file of any kind, atomically at 0600. A binary file is only restricted. */
function sweepFile(file: string): void {
  if (file.endsWith(JSON_SUFFIX)) { readMaskedValue(file); return; }
  const buf = fs.readFileSync(file);
  if (!buf.includes(0)) {
    const raw = buf.toString('utf8');
    const masked = maskSecrets(raw);
    if (masked !== raw) writeAtomic(file, masked);
  }
  restrict(file);
}

function sweepDir(dir: string, isTop: boolean): void {
  let entries: fs.Dirent[];
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const entry of entries) {
    const file = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) { sweepDir(file, false); continue; }
    if (!entry.isFile() || (isTop && OWN_FILES.has(entry.name) && !entry.name.endsWith(TEMP_SUFFIX))) continue;
    try { sweepFile(file); } catch { /* a file that cannot be rewritten is reported by the command that needs it */ }
  }
}

/**
 * Rewrite every leftover file under <dir>/.stanch masked, atomically at 0600. Runs first in every command that touches
 * .stanch, so a changed plan, a changed branch or an interrupted write cannot leave a raw credential behind.
 */
export function sweepStanch(dir: string): void {
  assertStanchTree(dir);
  sweepDir(path.join(path.resolve(dir), '.stanch'), true);
}
