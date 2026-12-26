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
  ['database/seeders/DatabaseSeeder.php', 'high'],
  ['db/seeds.rb', 'high'],
  ['prisma/seed.ts', 'high'],
  ['src/seeds/admin.ts', 'high'],
  ['database/factories/UserFactory.php', 'high'],
  ['src/payments/PaymentFactory.ts', 'high'],
  ['docker-compose.yml', 'high'],
  ['infra/production/docker-compose.yml', 'high'],
  ['compose.yaml', 'high'],
  ['deploy/compose.dev.yaml', 'high'],
  ['.devcontainer/devcontainer.json', 'high'],
  ['tests/billing.test.ts', 'low'],
  ['src/__tests__/user.ts', 'low'],
  ['src/__fixtures__/user.ts', 'low'],
  ['spec/models/user_spec.rb', 'low'],
  ['src/mocks/stripe.ts', 'low'],
  ['test/fixtures/users.json', 'low'],
  ['tests/prod/billing.test.ts', 'high'],
  ['src/production/billing.test.ts', 'high'],
  ['test/fixtures/production.json', 'high'],
  ['app/Models/Invoice.php', 'high'],
  ['src/config.rs', 'high'],
  ['docker-compose.prod.yml', 'high'],
  // Precedence: a seed, factory or compose name keeps a file in production even inside a test folder or with a test-style name, so the cap does not apply.
  ['tests/seeds.test.rb', 'high'],
  ['tests/seed.test.ts', 'high'],
  ['spec/factories/user_factory_spec.rb', 'high'],
  ['tests/compose.test.yaml', 'high'],
  ['compose.production.yaml', 'high'],
  ['src/reseed/handler.ts', 'high'],
];
for (const [file, want] of ROWS) test(`production reach table: an AI finding at ${file} is ${want}`, () => { assert.equal(sev(file), want); });

test('production reach: a scan finding is not touched by the path rule, only AI findings are', () => {
  assert.equal(sev('tests/billing.test.ts', {}, 'scan:secrets.key_pattern'), 'high');
});
test('production reach: a finding already low stays low and the report says why a higher one was lowered', () => {
  assert.equal(sev('tests/seeds.test.rb', { severity: 'low' }), 'low');
  const g = f({ id: 'A-1', check: 'ai.general.example', resource: 'r', class: 'logic', severity: 'medium', confidence: 'certain', file: 'tests/billing.test.rb', line: 5, sources: ['ai:general'], scenario: 'A customer buys 3 seats on the 2-seat plan, and the order succeeds.' });
  const r = buildReport(tmpProject({ 'scan.json': scanEnv([]), ...allAi({ general: aiEnv('general', [g]) }) }));
  assert.match(r.findings[0]!.evidence, /test, spec, fixture or mock file/);
});

for (const pass of ['access', 'money-data', 'flows', 'logic', 'general']) {
  test(`production reach: agents/${pass}.md asks for a concrete path to harm and lowers only test, spec, fixture and mock files, and uses the path to harm for confidence`, () => {
    const t = fs.readFileSync(path.join(ROOT, 'agents', `${pass}.md`), 'utf8');
    assert.match(t, /concrete path to harm in production code/);
    assert.match(t, /route, job or entry point/);
    assert.match(t, /Test, spec, fixture and mock files are at most low/);
    assert.match(t, /Seed files, factories and compose files keep their normal severity/);
    assert.match(t, /"prod" in it is production code/);
    assert.match(t, /lower your confidence, not the severity/);
    assert.doesNotMatch(t, /Seed, fixture, test, demo and local docker files/);
      });
}
