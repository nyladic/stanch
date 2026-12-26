import test from 'node:test';
import assert from 'node:assert/strict';
import { declaresDependencies } from '../src/checks/manifests.js';

// CodeQL js/redos on PR 21: the Composer platform name pattern backtracked exponentially on "ext-0000...".
// A composer.json is untrusted input, so a long odd package name must be judged at once.
const require = (name: string): string => JSON.stringify({ require: { [name]: '*' } });

test('composer platform: a long odd ext- name is judged at once, not after exponential backtracking', () => {
  const name = `ext-${'0'.repeat(40)}!`;
  const began = process.hrtime.bigint();
  assert.equal(declaresDependencies(require(name), 'composer.json'), true);
  const ms = Number(process.hrtime.bigint() - began) / 1e6;
  assert.ok(ms < 200, `took ${ms} ms`);
});

test('composer platform: the names it accepts and refuses are unchanged', () => {
  for (const platform of ['php', 'php-64bit', 'hhvm', 'ext-json', 'ext-pdo_mysql', 'lib-icu-uc', 'ext-a.b-c', 'composer-plugin-api', 'composer-api']) {
    assert.equal(declaresDependencies(require(platform), 'composer.json'), false, platform);
  }
  for (const real of ['ext-', 'ext--a', 'ext-a_', 'ext-a__b', 'monolog/monolog', 'extra-thing']) {
    assert.equal(declaresDependencies(require(real), 'composer.json'), true, real);
  }
});
