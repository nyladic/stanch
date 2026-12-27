import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { buildReport } from '../src/report/index.js';
import { scan } from '../src/scan.js';
import { isNonProductionPath } from '../src/finding.js';
import { f, scanEnv, aiEnv, allAi, tmpProject, repo, ROOT, type Raw } from './helpers.js';

// The classifier table. true means the path is capped (a test, spec, fixture or mock path), false means it keeps its severity.
const PATHS: [string, boolean][] = [
  ['tests/seed.ts', false], ['tests/seeds/admin.ts', false], ['test/db/seeds.rb', false], ['spec/factories/UserFactory.php', false], ['tests/factories/user.ts', false],
  ['tests/docker-compose.yml', false], ['compose.test.yml', false], ['test/compose.yaml', false], ['spec/docker-compose.override.yml', false],
  ['tests\\billing.test.ts', true], ['src\\__tests__\\user.ts', true], ['spec\\models\\user_spec.rb', true], ['tests\\prod\\billing.test.ts', false], ['tests\\seed.ts', false], ['tests\\factories\\user.ts', false],
  ['tests/billing.test.ts', true], ['src/__tests__/user.ts', true], ['spec/models/user_spec.rb', true], ['src/mocks/stripe.ts', true], ['test/fixtures/users.json', true],
  ['tests/prod/billing.test.ts', false], ['app/Models/Invoice.php', false], ['docker-compose.yml', false], ['src/reseed/handler.ts', false],
];
for (const [file, want] of PATHS) test(`production path classifier: ${file} is ${want ? 'capped' : 'kept'}`, () => { assert.equal(isNonProductionPath(file), want); });

const ai = (o: Raw = {}): Raw => f({ id: 'A-1', check: 'ai.general.example', resource: 'r', class: 'logic', severity: 'high', confidence: 'certain', file: 'tests/billing.test.ts', line: 5, sources: ['ai:general'], scenario: 'A customer buys 3 seats on the 2-seat plan, and the order succeeds.', ...o });
const reportFor = (dir: string) => buildReport(dir);

test('finding 14: a carried finding in a test path gets the same cap (one place, after every source is merged)', () => {
  // The cap runs on the final list, so it is enough to show it applies to a finding that comes from a source other than a fresh shard:
  // a scan envelope that holds an AI-sourced finding is read the same way a carried one is.
  const dir = tmpProject({ 'scan.json': scanEnv([ai({ id: 'S-001', sources: ['ai:general'] })]), ...allAi() });
  assert.equal(reportFor(dir).findings[0]!.severity, 'low');
});

test('finding 14: the cap is applied in exactly one place in the report builder', () => {
  const index = fs.readFileSync(path.join(ROOT, 'src', 'report', 'index.ts'), 'utf8');
  const hits = index.match(/capNonProductionPath/g) ?? [];
  assert.equal(hits.length, 2, 'one import and one call');
  assert.doesNotMatch(index, /\.map\(capNonProductionPath\)\)?,\s*\n?\s*outcomes/);
  assert.doesNotMatch(index.slice(index.indexOf('function readShard('), index.indexOf('type PassRead')), /capNonProductionPath/);
});

const M = (claims: Raw) => ({ stanch: '0.1', claims });
const claimSeverity = (file: string): string | undefined => {
  const claim = { claim_id: 'C-001', text: 'Your card is never charged twice: every payment is processed once.', file, line: 3 };
  const outcome = { claim_id: 'C-001', outcome: 'broken', evidence: [{ file: 'lib/pay.ts', line: 4 }], note: 'The charge can run twice.' };
  const dir = tmpProject({ 'scan.json': scanEnv([]), 'map.json': M([claim]), ...allAi({ claims: aiEnv('claims', [], { claims: [outcome] }) }) });
  return buildReport(dir).findings.find((x: Raw) => x.class === 'claims')?.severity;
};
test('finding 15: a broken promise extracted from tests/README.md is capped like any other AI finding, and the same promise in README.md is not', () => {
  assert.notEqual(claimSeverity('README.md'), 'low');
  assert.equal(claimSeverity('tests/README.md'), 'low');
});

test('finding 12: a deterministic compose finding is not changed by the AI path cap', () => {
  const r = scan(repo({ 'tests/docker-compose.yml': 'services:\n  api:\n    environment:\n      API_SECRET: Zq8vN2kLm9Xp4Rt7\n' }), { audit: false, history: false });
  const g = r.scan.findings.find((x: Raw) => x.check === 'config.compose_secret');
  assert.ok(g, 'a compose finding exists');
  assert.notEqual(g.severity, 'low');
  const src = fs.readFileSync(path.join(ROOT, 'src', 'checks', 'buildcfg.ts'), 'utf8');
  assert.doesNotMatch(src, /isNonProductionPath/);
});
