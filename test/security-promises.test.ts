import test from 'node:test';
import assert from 'node:assert/strict';
import { scan } from '../src/scan.js';
import { claimCategory } from '../src/checks/claims.js';
import { repo } from './helpers.js';

const claimsOf = (lines: string[]): string[] => {
  const dir = repo({ 'README.md': `# App\n\n${lines.map((l) => `- ${l}`).join('\n')}\n`, 'package.json': '{"name":"x"}' });
  return scan(dir, { audit: false, history: false }).map.claims.map((c) => c.text);
};

const PROMISES = [
  'Passwords are hashed with bcrypt.',
  'Passwords are stored as argon2id hashes, never in plain text.',
  'We hash and salt every password using scrypt.',
  'User passwords are salted and hashed.',
  'Credentials are hashed with PBKDF2 before they are saved.',
  'Sign-in uses bcrypt to protect your password.',
  'We never keep your card numbers on our servers.',
  'Card numbers are never stored, Stripe holds them.',
  'Your data is encrypted at rest and in transit.',
  'Deleting your account removes all your data within 30 days.',
  'Every API request is rate limited per user.',
];
const LOOKALIKES = [
  'Uses a hash router for the single page app.',
  'Tags are shown as hashtags in the feed.',
  'The commit hash is shown in the footer.',
  'Run npm install bcrypt to add the package.',
  'The settings page has a Passwords section.',
  'A hash map caches each lookup in memory.',
  'The password reset page explains how to hash files.',
];

test('security promises: every true promise is extracted as a claim', () => {
  const got = claimsOf(PROMISES);
  for (const p of PROMISES) assert.ok(got.includes(p.replace(/\.$/, '.')) || got.some((t) => t === p), `missing: ${p}`);
});

test('security promises: lookalikes are not claims', () => {
  const got = claimsOf(LOOKALIKES);
  assert.deepEqual(got, []);
});

test('security promises: a hashing promise is a security claim', () => {
  for (const p of PROMISES.slice(0, 6)) assert.equal(claimCategory(p), 'security', p);
});

test('security promises: a promise next to a lookalike is still a promise, and a long line stays fast', () => {
  assert.equal(claimsOf(['Passwords are hashed with bcrypt and a hash map caches profiles.']).length, 1);
  const started = Date.now();
  assert.equal(claimCategory('password '.repeat(20000)), 'other');
  assert.ok(Date.now() - started < 500, 'linear on a long line');
});

test('security promises: an install command beside a promise leaves the promise, and a promise past 400 characters is found', () => {
  assert.equal(claimCategory('Run npm install bcrypt and passwords are hashed with bcrypt'), 'security');
  assert.equal(claimsOf(['Run npm install bcrypt and passwords are hashed with bcrypt.']).length, 1);
  assert.equal(claimCategory('Run npm install bcrypt to add the package'), 'other');
  const later = `${'Many words here keep the first sentence long, '.repeat(12)}so passwords are hashed with argon2.`;
  assert.ok(later.length > 400);
  assert.equal(claimsOf([later]).length, 1);
});

test('security promises: a long sentence keeps the promise in the stored claim text', () => {
  const later = `${'Many words here keep the first sentence long, '.repeat(12)}so passwords are hashed with argon2.`;
  const [text] = claimsOf([later]);
  assert.match(text ?? '', /passwords are hashed with argon2/);
  assert.equal(claimCategory(text ?? ''), 'security');
});

test('security promises: an unrelated password word far before the promise does not decide the stored text', () => {
  const filler = 'Many words here keep the first sentence long, '.repeat(14);
  const [text] = claimsOf([`Our reset flow runs by email and a password form, ${filler}so passwords are hashed with argon2.`]);
  assert.match(text ?? '', /passwords are hashed with argon2/);
  assert.equal(claimCategory(text ?? ''), 'security');
});

test('security promises: a long install command between the password word and the hashing word keeps both in the stored text', () => {
  const install = `npm install ${'some-package-name '.repeat(30)}`;
  const [text] = claimsOf([`Passwords after ${install}, are hashed with bcrypt.`]);
  assert.match(text ?? '', /Passwords/);
  assert.match(text ?? '', /hashed with bcrypt/);
  assert.equal(claimCategory(text ?? ''), 'security');
});

const categoryOf = (line: string): string | undefined => {
  const dir = repo({ 'README.md': `# App\n\n- ${line}\n`, 'package.json': '{"name":"x"}' });
  return scan(dir, { audit: false, history: false }).map.claims[0]?.category;
};

test('security promises: the category is decided from the whole sentence and stored, whatever the excerpt keeps', () => {
  assert.equal(categoryOf(`Passwords ${'x'.repeat(350)} are hashed.`), 'security');
  assert.equal(categoryOf(`Passwords after npm install ${'some-package-name '.repeat(30)}, are hashed with bcrypt.`), 'security');
  assert.equal(categoryOf(`Our reset flow runs by email and a password form, ${'Many words here keep the first sentence long, '.repeat(14)}so passwords are hashed with argon2.`), 'security');
});

test('security promises: a secret value in a sentence does not decide its category', () => {
  const fake = ['token', '=', 'mal', 'ware'].join('');
  assert.notEqual(categoryOf(`Your data is secure with ${fake} and protected access.`), 'scanning');
});

test('security promises: a stored claim with no category is read from its text, and a stored category wins', async () => {
  const { buildReport } = await import('../src/report/index.js');
  const { scanEnv, aiEnv, allAi, tmpProject } = await import('./helpers.js');
  const severityWith = (extra: Record<string, unknown>): string | undefined => {
    const claim = { claim_id: 'C-001', text: 'Passwords are hashed with bcrypt.', file: 'README.md', line: 3, ...extra };
    const dir = tmpProject({ 'scan.json': scanEnv([]), 'map.json': { stanch: '0.1', claims: [claim] }, ...allAi({ claims: aiEnv('claims', [], { claims: [{ claim_id: 'C-001', outcome: 'broken', evidence: [] }] }) }) });
    return buildReport(dir).findings.find((x) => x.class === 'claims')?.severity;
  };
  assert.equal(severityWith({}), 'high', 'no stored category: read from the text, a security promise');
  assert.equal(severityWith({ category: 'other' }), 'medium', 'a stored category is used as it is');
});
