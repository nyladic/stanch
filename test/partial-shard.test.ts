import test from 'node:test';
import assert from 'node:assert/strict';
import { buildReport } from '../src/report/index.js';
import { tmpProject, scanEnv, aiEnv, allAi, f } from './helpers.js';

test('a partial pass still counts its findings, and the pass stays unfinished', () => {
  const crit = f({ id: 'G-001', check: 'ai.access.idor', resource: 'route /api/x', class: 'auth', severity: 'critical', sources: ['ai:access'] });
  const files = { 'scan.json': scanEnv([]), ...allAi({ access: aiEnv('access', [crit], { status: 'partial', errors: ['ran out of turns'] }) }) };
  const r = buildReport(tmpProject(files));
  assert.equal(r.verdict, 'not yet');
  assert.ok(r.blockers.some((b) => b.title === crit.title && b.resource === crit.resource));
  assert.ok(r.unfinished.some((u) => u.includes('access')));
});

test('a partial pass with only medium findings gives inconclusive, never go', () => {
  const med = f({ id: 'G-002', check: 'ai.access.x', resource: 'route /api/y', class: 'auth', severity: 'medium', sources: ['ai:access'] });
  const files = { 'scan.json': scanEnv([]), ...allAi({ access: aiEnv('access', [med], { status: 'partial' }) }) };
  const r = buildReport(tmpProject(files));
  assert.equal(r.verdict, 'inconclusive');
});

test('a failed pass still contributes nothing', () => {
  const crit = f({ id: 'G-003', check: 'ai.access.z', resource: 'route /api/z', class: 'auth', severity: 'critical', sources: ['ai:access'] });
  const files = { 'scan.json': scanEnv([]), ...allAi({ access: aiEnv('access', [crit], { status: 'failed' }) }) };
  const r = buildReport(tmpProject(files));
  assert.equal(r.verdict, 'inconclusive');
});
