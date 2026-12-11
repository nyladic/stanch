// Every fake key is built here at runtime from pieces, so no full key-shaped string sits in the source:
// GitHub push protection and other secret scanners reject the push otherwise.
const j = (sep: string, ...p: string[]): string => p.join(sep);
const u = (...p: string[]): string => p.join('_');

export const STRIPE_LIVE_SECRET = u('sk', 'live', '51HabcdefghijklmnopqrstuvWXYZ0123456789');
export const STRIPE_LIVE_SHORT = u('sk', 'live', 'Ab12Cd34');
export const STRIPE_LIVE_ALPHA = u('sk', 'live', 'abcdefghijklmnopqrstuv');
export const STRIPE_LIVE_ALPHABET = u('sk', 'live', 'abcdefghijklmnopqrstuvwxyz');
export const STRIPE_LIVE_CANARY = u('sk', 'live', 'CANARYlongvalue1234567890abcdef');
export const GITHUB_PAT_CANARY = u('ghp', 'CANARY1234567890abcdefghijklmnopqrst');
export const GITHUB_FINE_CANARY = u('github', 'pat', '11CANARY0abcdefghijklm', 'NOPQRSTUVWXYZ0123456789abcdefghijklmnop');
export const STRIPE_LIVE_CANARY_STORE = u('sk', 'live', 'CANARY1234567890abcdefXYZ');
export const STRIPE_LIVE_EXAMPLE = u('sk', 'live', 'x'.repeat(24));
export const STRIPE_LIVE_ZZZZ = u('sk', 'live', 'zzzz1234567890abcdefABCD');
export const STRIPE_LIVE_HISTORY = u('sk', 'live', 'zzzz1234567890abcdefHIST');
export const STRIPE_TEST_ZZZZ = u('sk', 'test', 'zzzz1234567890abcdefABCD');
export const STRIPE_TEST_PLACEHOLDER = u('sk', 'test', 'placeholder');
export const STRIPE_WEBHOOK_SECRET = u('whsec', 'zzzz1234567890abcdefABCDEFGH');
export const SUPABASE_SECRET_KEY = u('sb', 'secret', 'zzzz1234567890abcdefghij');
export const AWS_ACCESS_KEY = j('', 'AKIA', 'ZZZZ1234567890AB');

const JWT_HEAD = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9';
const JWT_SIG = 'zzzzSIGNATUREzzzzSIGNATUREzzzz';
export const JWT_SERVICE_ROLE = j('.', JWT_HEAD, 'eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Inp6enpwcm9qZWN0cmVmIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTcwMDAwMDAwMH0', JWT_SIG);
export const JWT_ANON = j('.', JWT_HEAD, 'eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Inp6enpwcm9qZWN0cmVmIiwicm9sZSI6ImFub24iLCJpYXQiOjE3MDAwMDAwMDB9', JWT_SIG);
export const JWT_SHORT = j('.', 'eyJhbGciOiJIUzI1NiJ9', 'eyJyb2xlIjoic2VydmljZV9yb2xlIn0', 'c2lnbmF0dXJlc2ln');

const dashes = '-----';
export const PEM_HEAD = j(' ', dashes + 'BEGIN', 'PRIVATE', 'KEY' + dashes);
export const PEM_FOOT = j(' ', dashes + 'END', 'PRIVATE', 'KEY' + dashes);
export const RSA_PEM_HEAD = j(' ', dashes + 'BEGIN', 'RSA', 'PRIVATE', 'KEY' + dashes);
export const RSA_PEM_FOOT = j(' ', dashes + 'END', 'RSA', 'PRIVATE', 'KEY' + dashes);
export const PEM_RSA_CANARY = [RSA_PEM_HEAD, 'MIIEowIBAAKCAQEAcanaryLINE1', 'MIIEowIBAAKCAQEAcanaryLINE2', RSA_PEM_FOOT].join('\n');
export const PEM_RSA_SHORT = [RSA_PEM_HEAD, 'MIIEowIBAAKCAQEAcanaryLINE1', RSA_PEM_FOOT].join('\n');

/** Not key-shaped, but kept here so the fixtures hold no password assignment either. */
export const CANARY_PASSWORD = 'hunter2hunter';

/** A long mixed value that is not key-shaped, for secret-named mobile settings. Built from parts so no scanner sees it in source. */
export const MOBILE_VALUE = j('', 'q9Zr4TmW8x', 'Lk2VnB7cYd', 'P5hGs3Ua');

/** Fixture placeholders (__FAKE_<NAME>__) and the runtime value each one stands for. */
export const FAKES: Record<string, string> = {
  STRIPE_LIVE_CANARY, STRIPE_LIVE_EXAMPLE, STRIPE_LIVE_ZZZZ, STRIPE_TEST_ZZZZ, STRIPE_WEBHOOK_SECRET,
  SUPABASE_SECRET_KEY, AWS_ACCESS_KEY, JWT_SERVICE_ROLE, JWT_ANON, PEM_HEAD, PEM_FOOT, RSA_PEM_HEAD, RSA_PEM_FOOT, CANARY_PASSWORD, MOBILE_VALUE,
};
