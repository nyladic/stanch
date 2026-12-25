import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { buildReport } from '../src/report/index.js';
import { f, scanEnv, aiEnv, allAi, tmpProject, ROOT, type Raw } from './helpers.js';

const sev = (file: string, o: Raw = {}, source = 'ai:general'): string => {
  const g = f({ id: 'A-1', check: 'ai.general.example', resource: 'r', class: 'logic', severity: 'high', confidence: 'certain', file, line: 5, sources: [source], scenario: 'A customer buys 3 seats on the 2-seat plan, and the order succeeds.', ...o });
  const r = buildReport(tmpProject({ 'scan.json': scanEnv([]), ...allAi({ general: aiEnv('general', [g]) }) }));
  return r.findings[0]!.severity;
};

// The case table: where an AI finding sits, and the literal severity expected from a high one.
const ROWS: [string, string][] = [
  ['database/seeders/DatabaseSeeder.php', 'low'],
  ['db/seeds.rb', 'low'],
  ['prisma/seed.ts', 'low'],
  ['src/seeds/admin.ts', 'low'],
  ['database/factories/UserFactory.php', 'low'],
  ['tests/billing.test.ts', 'low'],
  ['src/__fixtures__/user.ts', 'low'],
  ['docker-compose.yml', 'low'],
  ['deploy/compose.dev.yaml', 'low'],
  ['.devcontainer/devcontainer.json', 'low'],
  ['app/Models/Invoice.php', 'high'],
  ['src/config.rs', 'high'],
  ['docker-compose.prod.yml', 'high'],
  ['compose.production.yaml', 'high'],
  ['src/reseed/handler.ts', 'high'],
];
for (const [file, want] of ROWS) test(`production reach table: an AI finding at ${file} is ${want}`, () => { assert.equal(sev(file), want); });

test('production reach: a scan finding is not touched by the path rule, only AI findings are', () => {
  assert.equal(sev('database/seeders/DatabaseSeeder.php', {}, 'scan:secrets.key_pattern'), 'high');
});
test('production reach: a finding already low stays low and the report says why a higher one was lowered', () => {
  assert.equal(sev('db/seeds.rb', { severity: 'low' }), 'low');
  const g = f({ id: 'A-1', check: 'ai.general.example', resource: 'r', class: 'logic', severity: 'medium', confidence: 'certain', file: 'db/seeds.rb', line: 5, sources: ['ai:general'], scenario: 'A customer buys 3 seats on the 2-seat plan, and the order succeeds.' });
  const r = buildReport(tmpProject({ 'scan.json': scanEnv([]), ...allAi({ general: aiEnv('general', [g]) }) }));
  assert.match(r.findings[0]!.evidence, /seed, fixture, test or local-only file/);
});

for (const pass of ['access', 'money-data', 'flows', 'logic', 'general']) {
  test(`production reach: agents/${pass}.md asks for a concrete path to harm and scopes seed, fixture, test and local docker files`, () => {
    const t = fs.readFileSync(path.join(ROOT, 'agents', `${pass}.md`), 'utf8');
    assert.match(t, /concrete path to harm in production code/);
    assert.match(t, /route, job or entry point/);
    assert.match(t, /[Ss]eed, fixture, test[^.]*local docker[^.]*at most low/);
    assert.doesNotMatch(t, /at its normal severity/, 'a seed password is no longer at normal severity');
  });
}
