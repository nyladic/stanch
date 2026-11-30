import test from 'node:test';
import assert from 'node:assert/strict';
import { salvageEnvelope } from '../src/report/validate.js';
import { aiEnv, f } from './helpers.js';

test('an AI finding with no sources gets its own pass as source, not dropped', () => {
  const g = f({ id: 'A-001', check: 'ai.access.x', class: 'auth', sources: undefined });
  delete g.sources;
  const out = salvageEnvelope(aiEnv('access', [g, f({ id: 'A-002', check: 'ai.access.y', class: 'auth', sources: [] })]), { kind: 'ai', pass: 'access' });
  assert.deepEqual(out.dropped, []);
  assert.equal(out.findings.length, 2);
  assert.deepEqual(out.findings[0]!.sources, ['ai:access']);
  assert.deepEqual(out.findings[1]!.sources, ['ai:access']);
});

test('sources that are not strings still drop the finding', () => {
  const out = salvageEnvelope(aiEnv('access', [f({ id: 'A-001', check: 'ai.access.x', class: 'auth', sources: [3] })]), { kind: 'ai', pass: 'access' });
  assert.equal(out.findings.length, 0);
  assert.equal(out.dropped.length, 1);
});
