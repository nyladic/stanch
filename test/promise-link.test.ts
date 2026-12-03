import test from 'node:test';
import assert from 'node:assert/strict';
import { buildReport } from '../src/report/index.js';
import { f, scanEnv, aiEnv, allAi, tmpProject, type Raw } from './helpers.js';

const C = (id: string, text: string, file = 'README.md', line = 3) => ({ claim_id: id, text, file, line });
const out = (id: string, outcome: string, extra: Raw = {}) => ({ claim_id: id, outcome, evidence: [], ...extra });
const run = (claims: Raw[], outcomes: Raw[], findings: Raw[], scanFindings: Raw[] = []) => buildReport(tmpProject({
  'scan.json': scanEnv(scanFindings), 'map.json': { stanch: '0.1', claims },
  ...allAi({ claims: aiEnv('claims', [], { claims: outcomes }), access: aiEnv('access', findings) }),
}));
const hashing = (o: Raw = {}) => f({ id: 'A-1', class: 'auth', check: 'ai.access.weak-password-hash', resource: 'lib/auth.ts', file: 'lib/auth.ts', line: 21, severity: 'high', confidence: 'certain',
  title: 'Passwords are hashed with unsalted SHA-1', sources: ['ai:access'], ...o });

test('F5 promises: a README promise that a finding contradicts is marked broken and cites the finding, and no finding is created', () => {
  const r = run([C('C-001', 'Passwords are hashed with bcrypt.')], [out('C-001', 'kept')], [hashing()]);
  assert.equal(r.findings.filter((x) => x.class === 'claims').length, 0, 'linking never creates a finding');
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0]!.severity, 'high');
  assert.match(r.markdown, /broken: Passwords are hashed with bcrypt/);
  assert.match(r.markdown, /broken: Passwords are hashed with bcrypt[^\n]*lib\/auth\.ts/);
  assert.doesNotMatch(r.markdown, /1 other promise or question checked and kept/);
});

test('F5 promises: a cannot_tell promise is marked the same way and creates nothing', () => {
  const r = run([C('C-001', 'We never use cleartext traffic.', 'README.md', 5), C('C-002', 'All requests use HTTPS.')], [out('C-001', 'cannot_tell'), out('C-002', 'cannot_tell')],
    [], [f({ id: 'S-1', check: 'config.android_cleartext', class: 'config', resource: 'AndroidManifest.xml', file: 'android/AndroidManifest.xml', severity: 'medium', title: 'Android allows plain http traffic' })]);
  assert.equal(r.findings.filter((x) => x.class === 'claims').length, 0);
  assert.equal(r.findings.length, 1);
  assert.match(r.markdown, /broken: All requests use HTTPS/);
});

test('G3 promise link: a tagline plus a weak-hash finding creates no finding and changes no severity', () => {
  const weak = hashing({ severity: 'medium' });
  const base = run([C('C-001', 'Passwords are hashed with bcrypt.')], [out('C-001', 'kept')], [weak]);
  for (const tagline of ['Fast, secure password hashing for modern teams', 'Secure password hashing, made simple', 'Passwords, hashed and done right']) {
    const r = run([C('C-001', tagline)], [out('C-001', 'kept')], [weak]);
    assert.deepEqual(r.findings.map((x) => [x.id, x.severity, x.class]), [['A-1', 'medium', 'auth']], tagline);
    assert.match(r.markdown, /1 other promise or question checked and kept/, tagline);
    assert.doesNotMatch(r.markdown, /broken:/, tagline);
  }
  assert.deepEqual(base.findings.map((x) => [x.id, x.severity]), [['A-1', 'medium']], 'a real promise also changes nothing');
});

test('F5 promises lookalikes: a different subject, a low finding, or an already broken claim is not linked twice', () => {
  const unrelated = run([C('C-001', 'Passwords are hashed with bcrypt.')], [out('C-001', 'kept')], [hashing({ title: 'Session tokens are hashed with MD5 before storage', check: 'ai.access.weak-token-hash', resource: 'lib/session.ts' })]);
  assert.equal(unrelated.findings.filter((x) => x.class === 'claims').length, 0, 'a token hash is not a password hash');
  const low = run([C('C-001', 'Passwords are hashed with bcrypt.')], [out('C-001', 'kept')], [hashing({ severity: 'low' })]);
  assert.equal(low.findings.filter((x) => x.class === 'claims').length, 0);
  const other = run([C('C-001', 'Enjoy our fast support.')], [out('C-001', 'kept')], [hashing()]);
  assert.equal(other.findings.filter((x) => x.class === 'claims').length, 0);
  const already = run([C('C-001', 'Passwords are hashed with bcrypt.')], [out('C-001', 'broken', { evidence: [{ file: 'lib/auth.ts', line: 20 }], note: 'sha1' })], [hashing()]);
  assert.equal(already.findings.filter((x) => x.class === 'claims').length, 1, 'a claim the claims pass already judged broken keeps its own finding');
});

test('F5 promises: the claims prompt says it cannot see other passes and that the report links them', () => {
  const t = require_text('agents/claims.md');
  assert.match(t, /Stanch also links promises to the findings of the other passes/);
  assert.match(t, /heuristic/);
});

import fs from 'node:fs';
import path from 'node:path';
import { ROOT } from './helpers.js';
function require_text(rel: string): string { return fs.readFileSync(path.join(ROOT, rel), 'utf8'); }
