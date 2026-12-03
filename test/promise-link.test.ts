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

test('F5 promises: a README promise that a finding contradicts is judged broken and cites the finding', () => {
  const r = run([C('C-001', 'Passwords are hashed with bcrypt.')], [out('C-001', 'kept')], [hashing()]);
  const broken = r.findings.find((x) => x.class === 'claims');
  assert.ok(broken, 'a broken-promise finding exists');
  assert.equal(broken.check, 'claims.broken_promise');
  assert.equal(broken.claim_id, 'C-001');
  assert.match(broken.evidence, /unsalted SHA-1/);
  assert.match(broken.evidence, /lib\/auth\.ts:21/);
  assert.match(r.markdown, /broken: Passwords are hashed with bcrypt/);
  assert.doesNotMatch(r.markdown, /1 other promise or question checked and kept/);
});

test('F5 promises: a cannot_tell promise is linked the same way', () => {
  const r = run([C('C-001', 'We never use cleartext traffic.', 'README.md', 5), C('C-002', 'All requests use HTTPS.')], [out('C-001', 'cannot_tell'), out('C-002', 'cannot_tell')],
    [], [f({ id: 'S-1', check: 'config.android_cleartext', class: 'config', resource: 'AndroidManifest.xml', file: 'android/AndroidManifest.xml', severity: 'medium', title: 'Android allows plain http traffic' })]);
  const links = r.findings.filter((x) => x.class === 'claims' && x.check === 'claims.broken_promise');
  assert.deepEqual(links.map((x) => x.claim_id), ['C-002']);
  assert.match(r.markdown, /broken: All requests use HTTPS/);
});

test('F5 promises lookalikes: a different subject, a low finding, or an already broken claim is not linked twice', () => {
  const unrelated = run([C('C-001', 'Passwords are hashed with bcrypt.')], [out('C-001', 'kept')], [hashing({ title: 'Session tokens are hashed with MD5 before storage', check: 'ai.access.weak-token-hash', resource: 'lib/session.ts' })]);
  assert.equal(unrelated.findings.filter((x) => x.class === 'claims').length, 0, 'a token hash is not a password hash');
  const low = run([C('C-001', 'Passwords are hashed with bcrypt.')], [out('C-001', 'kept')], [hashing({ severity: 'low' })]);
  assert.equal(low.findings.filter((x) => x.class === 'claims').length, 0);
  const other = run([C('C-001', 'Enjoy our fast support.')], [out('C-001', 'kept')], [hashing()]);
  assert.equal(other.findings.filter((x) => x.class === 'claims').length, 0);
  const already = run([C('C-001', 'Passwords are hashed with bcrypt.')], [out('C-001', 'broken', { evidence: [{ file: 'lib/auth.ts', line: 20 }], note: 'sha1' })], [hashing()]);
  assert.equal(already.findings.filter((x) => x.class === 'claims').length, 1);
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
