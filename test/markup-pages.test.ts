import test from 'node:test';
import assert from 'node:assert/strict';
import { scan } from '../src/scan.js';
import { repo, type Raw } from './helpers.js';

const LANDING = '<!doctype html>\n<html><body>\n<h1>Slotly</h1>\n<a href="/app/login">Sign in</a>\n<a href="/terms.html">Terms</a>\n<a href="/privacy.html">Privacy</a>\n</body></html>\n';
const files = (): Record<string, string> => ({
  'package.json': '{"name":"x"}',
  'src/main/resources/static/index.html': LANDING,
  'web/Pricing.vue': '<template>\n  <section>\n    <h2>Pricing</h2>\n    <router-link to="/checkout">Buy now</router-link>\n  </section>\n</template>\n',
  'web/Icon.svelte': '<svg viewBox="0 0 8 8"><path d="M0 0h8v8z"/></svg>\n',
  'web/Spacer.vue': '<template><div class="sp"></div></template>\n',
  'api/server.py': 'from flask import Flask\napp = Flask(__name__)\n@app.route("/pay", methods=["POST"])\ndef pay():\n    return "ok"\n',
});
const planOf = (): { passes: Raw; notRead: { file: string; why: string }[] } => {
  const res = scan(repo(files()), { audit: false, history: false });
  return res.map.scopePlan as Raw;
};

test('markup pages: html, vue and svelte pages with links or text go to the flows pass', () => {
  const plan = planOf();
  const flows: string[] = plan.passes.flows.files;
  assert.ok(flows.includes('src/main/resources/static/index.html'), 'the landing page is read by flows');
  assert.ok(flows.includes('web/Pricing.vue'), 'a vue page with a link is read by flows');
});

test('markup pages: they are not added to passes where they add nothing', () => {
  const plan = planOf();
  for (const pass of ['access', 'money-data', 'logic', 'general']) {
    const list: string[] = plan.passes[pass].files;
    assert.ok(!list.some((f) => /\.(?:html|vue|svelte)$/.test(f)), `${pass} reads no markup page`);
  }
});

test('markup pages: a file with no link and no text stays unread, with its reason', () => {
  const plan = planOf();
  const flows: string[] = plan.passes.flows.files;
  assert.ok(!flows.includes('web/Icon.svelte') && !flows.includes('web/Spacer.vue'));
  const why = (f: string) => plan.notRead.find((n) => n.file === f)?.why;
  assert.match(why('web/Icon.svelte') ?? '', /no link, form or button/);
  assert.match(why('web/Spacer.vue') ?? '', /no link, form or button/);
  assert.equal(why('src/main/resources/static/index.html'), undefined, 'a page the flows pass reads is not listed as unread');
});

test('markup pages: a light check skips flows, so a page with links is listed unread with that reason', () => {
  const res = scan(repo(files()), { audit: false, history: false, light: true });
  const plan = res.map.scopePlan as Raw;
  const why = plan.notRead.find((n: { file: string }) => n.file === 'src/main/resources/static/index.html')?.why;
  assert.match(why ?? '', /light check skips/);
});

test('markup pages: a promise on the landing page reaches the claims pass', () => {
  const f = files();
  f['src/main/resources/static/index.html'] = LANDING.replace('<h1>Slotly</h1>', '<h1>Slotly</h1>\n<p>We never store your card details.</p>');
  const res = scan(repo(f), { audit: false, history: false });
  assert.ok((res.map.scopePlan as Raw).passes.claims.files.includes('src/main/resources/static/index.html'));
  assert.ok(res.map.claims.some((c) => c.file === 'src/main/resources/static/index.html' && c.text.includes('card details')));
});

test('markup pages: a text-only svelte page and the coverage row say flows only', () => {
  const f = files();
  f['web/About.svelte'] = '<main><h1>About us</h1><p>We build small tools for teams that ship every week and keep their promises to customers.</p></main>\n';
  const res = scan(repo(f), { audit: false, history: false });
  assert.ok((res.map.scopePlan as Raw).passes.flows.files.includes('web/About.svelte'));
  const row = (res.map.coverage as Raw).languages.find((l: Raw) => l.language === 'HTML, Vue and Svelte');
  assert.equal(row.aiReviewed, 'flows only');
});

test('markup pages: the coverage row says no in a light check, none qualified with no page, flows only with a page', () => {
  const row = (res: { map: { coverage: Raw } }) => res.map.coverage.languages.find((l: Raw) => l.language === 'HTML, Vue and Svelte')?.aiReviewed;
  assert.equal(row(scan(repo(files()), { audit: false, history: false, light: true })), 'no');
  assert.equal(row(scan(repo(files()), { audit: false, history: false })), 'flows only');
  const bare = files();
  delete bare['src/main/resources/static/index.html'];
  delete bare['web/Pricing.vue'];
  assert.equal(row(scan(repo(bare), { audit: false, history: false })), 'none qualified');
});

test('markup pages: a markup page that is a test file does not make the coverage row flows only', () => {
  const only = files();
  delete only['src/main/resources/static/index.html'];
  delete only['web/Pricing.vue'];
  only['tests/fixtures/page.html'] = LANDING;
  const res = scan(repo(only), { audit: false, history: false });
  const row = (res.map.coverage as Raw).languages.find((l: Raw) => l.language === 'HTML, Vue and Svelte');
  assert.ok(row !== undefined, 'the row exists because non-test markup files remain');
  assert.equal(row.aiReviewed, 'none qualified');
});
