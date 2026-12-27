import test from 'node:test';
import assert from 'node:assert/strict';
import { scan } from '../src/scan.js';
import { repo, type Raw } from './helpers.js';

// Round 2, finding 5: only the root npm-shrinkwrap.json is handed to the npm audit. A shrinkwrap in a subfolder pins the versions of its
// package.json, but nothing reads it for advisories, so the report must say so (a not-run note), whatever the audit options are.
const run = (files: Record<string, string>, audit: boolean) => scan(repo(files), { audit, history: false, npmBin: '/nonexistent/npm', osvBin: '/nonexistent/osv' });
const FILES = { 'web/package.json': '{"dependencies":{"a":"1"}}\n', 'web/npm-shrinkwrap.json': '{}\n' };
const notes = (r: ReturnType<typeof run>): Raw[] => r.scan.notRun.filter((n: Raw) => n.file === 'web/npm-shrinkwrap.json');

for (const audit of [true, false]) {
  test(`nested shrinkwrap with audit ${audit}: no missing-lockfile finding, and a not-run note that names the file`, { skip: process.platform === 'win32' }, () => {
    const r = run(FILES, audit);
    assert.equal(r.scan.findings.filter((x: Raw) => x.check === 'config.no_lockfile').length, 0);
    assert.equal(notes(r).length, 1);
    assert.match(String(notes(r)[0]?.why), /web\/npm-shrinkwrap\.json.*not checked for advisories/);
  });
}
test('root shrinkwrap is scanned, so it gets no nested-shrinkwrap note', { skip: process.platform === 'win32' }, () => {
  const r = run({ 'package.json': '{"dependencies":{"a":"1"}}\n', 'npm-shrinkwrap.json': '{}\n' }, true);
  assert.equal(r.scan.notRun.filter((n: Raw) => String(n.why).includes('not checked for advisories') && String(n.why).includes('shrinkwrap')).length, 0);
});
