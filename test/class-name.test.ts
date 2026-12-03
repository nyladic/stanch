import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { salvageEnvelope } from '../src/report/validate.js';
import { aiEnv, f, ROOT as root } from './helpers.js';

test('class: a finding classed by the pass name access is kept as auth, with a note, and nothing is dropped', () => {
  const out = salvageEnvelope(aiEnv('logic', [f({ id: 'L-004', check: 'ai.logic.webhook_unverified', class: 'access' })]), { kind: 'ai', pass: 'logic' });
  assert.deepEqual(out.dropped, []);
  assert.equal(out.findings.length, 1);
  assert.equal(out.findings[0]!.class, 'auth');
  assert.deepEqual(out.notes, ['findings[0].class access read as auth']);
});

test('class: any other unknown class still drops the finding', () => {
  const out = salvageEnvelope(aiEnv('logic', [f({ id: 'L-001', check: 'ai.logic.x', class: 'money' })]), { kind: 'ai', pass: 'logic' });
  assert.equal(out.findings.length, 0);
  assert.equal(out.dropped.length, 1);
});

test('class: every pass prompt names its classes by their exact values, never "access hole"', () => {
  for (const p of ['access', 'money-data', 'flows', 'logic', 'general', 'claims']) {
    const t = fs.readFileSync(path.join(root, 'agents', `${p}.md`), 'utf8');
    assert.doesNotMatch(t, /access hole/i, p);
  }
  assert.match(fs.readFileSync(path.join(root, 'agents', 'logic.md'), 'utf8'), /`"class": "auth"`/);
});
