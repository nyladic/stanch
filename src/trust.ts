// A baseline is trusted only when Stanch wrote it on this machine. The files sit inside the scanned repo, which can ship
// its own, so each one gets a MAC from a per-user key kept outside every repo. A file without a good MAC is ignored.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { MODES } from './config.js';
import { redactDeep } from './redact.js';

const KEY_BYTES = 32;
const SIG_SUFFIX = '.sig';

const nonEmpty = (v: string | undefined): string | undefined => (v !== undefined && v !== '' ? v : undefined);

function keyDir(): string {
  const set = nonEmpty(process.env['STANCH_KEY_DIR']);
  if (set !== undefined) return set;
  const base = nonEmpty(process.env['XDG_CONFIG_HOME']) ?? (process.platform === 'win32' ? nonEmpty(process.env['APPDATA']) : undefined) ?? path.join(os.homedir(), '.config');
  return path.join(base, 'stanch');
}

/** The user's key: read when it exists with the right size, otherwise created at 0600 (never inside a repo). Null when it cannot be had. */
function userKey(create: boolean): Buffer | null {
  const file = path.join(keyDir(), 'baseline.key');
  try {
    const key = fs.readFileSync(file);
    if (key.length === KEY_BYTES) return key;
  } catch { /* none yet */ }
  if (!create) return null;
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: MODES.dir });
    const key = crypto.randomBytes(KEY_BYTES);
    fs.writeFileSync(file, key, { mode: MODES.file, flag: 'w' });
    return key;
  } catch { return null; }
}

const canonical = (value: unknown): string => JSON.stringify(redactDeep(JSON.parse(JSON.stringify(value))));
const mac = (key: Buffer, value: unknown): string => crypto.createHmac('sha256', key).update(canonical(value)).digest('hex');

/** Write `<file>.sig` for the value saved at `file`. With no key the signature is removed, so the file is never trusted. */
export function signFile(file: string, value: unknown): void {
  const key = userKey(true);
  try { fs.rmSync(file + SIG_SUFFIX, { force: true }); } catch { /* none */ }
  if (key) fs.writeFileSync(file + SIG_SUFFIX, mac(key, value), { mode: MODES.file });
}

/** True only when `<file>.sig` is the MAC this machine's key gives for the value read from `file`. */
export function isSigned(file: string, value: unknown): boolean {
  const key = userKey(false);
  if (!key) return false;
  try {
    const have = Buffer.from(fs.readFileSync(file + SIG_SUFFIX, 'utf8').trim(), 'hex');
    const want = Buffer.from(mac(key, value), 'hex');
    return have.length === want.length && crypto.timingSafeEqual(have, want);
  } catch { return false; }
}
