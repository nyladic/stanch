import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { scan } from '../src/scan.js';
import { buildReport } from '../src/report/index.js';
import { scanEnv, allAi, tmpProject, repo, type Raw } from './helpers.js';

const win = process.platform === 'win32';
const CMD = 'cd android && ./gradlew dependencies --write-locks';
const FLUTTER = { 'pubspec.yaml': 'name: a\nflutter:\n  uses-material-design: true\n', 'pubspec.lock': 'x\n', 'android/app/build.gradle': 'x\n', 'lib/main.dart': 'void main() {}\n' };

/** The by-hand notes a real scan of a Flutter folder writes, so the report is tested on what the scan really says. */
function realNotes(): Raw[] {
  const res = scan(repo(FLUTTER), { audit: true, history: false, npmBin: '/nonexistent/npm', osvBin: '/nonexistent/osv' });
  return res.scan.notApplicable.filter((n: Raw) => n.check === 'dependency_advisory_by_hand');
}
const reportFor = (notApplicable: Raw[]) => {
  const dir = tmpProject({ 'scan.json': scanEnv([], { notApplicable }), ...allAi() });
  const r = buildReport(dir);
  return { r, md: fs.readFileSync(path.join(dir, '.stanch', 'report.md'), 'utf8'), html: fs.readFileSync(path.join(dir, '.stanch', 'report.html'), 'utf8') };
};

test('32 report: a by-hand note shows a "Check by hand" section after "Not checked", with file and command, in md and html', { skip: win }, () => {
  const notes = realNotes();
  assert.equal(notes.length, 1);
  const { md, html } = reportFor(notes);
  for (const [name, text] of [['md', md], ['html', html]] as const) {
    const heading = name === 'md' ? '## Check by hand' : '>Check by hand<';
    assert.ok(text.includes(heading), `${name} has the section`);
    assert.ok(text.indexOf(heading) > text.indexOf('Not checked'), `${name}: after Not checked`);
    const after = text.slice(text.indexOf(heading)).replace(/&quot;|&#34;/g, '"').replace(/&#39;|&#x27;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
    assert.ok(after.includes('android/app/build.gradle'), name);
    assert.ok(after.includes(CMD), name);
    assert.ok(!after.includes('dependency_advisory_by_hand'), `${name}: no internal id`);
  }
});

test('32 report: with no by-hand note there is no "Check by hand" section', () => {
  const { md, html } = reportFor([{ check: 'config.link_unresolved', why: 'not a by-hand note' }]);
  assert.ok(!md.includes('Check by hand'));
  assert.ok(!html.includes('Check by hand'));
});

test('32 report: a by-hand note never changes the verdict', { skip: win }, () => {
  const without = reportFor([]).r;
  const withNote = reportFor(realNotes()).r;
  assert.equal(withNote.verdict, without.verdict);
  assert.equal(withNote.verdict, 'go');
});
