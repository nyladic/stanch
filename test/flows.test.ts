import test from 'node:test';
import assert from 'node:assert/strict';
import { scanFx, checks, find } from './helpers.js';

test('unresolved links are low review items', () => {
  const r = scanFx('flows-pos');
  const l = find(r, 'flows.link_unresolved');
  assert.deepEqual(l.map((f) => f.resource).sort(), ['/gone', '/settings/billing', '/terms']);
  for (const f of l) { assert.equal(f.severity, 'low'); assert.equal(f.confidence, 'likely'); }
});
test('swallowed payment catch next to a paid status write', () => {
  const r = scanFx('flows-pos');
  const s = find(r, 'flows.payment_catch_swallowed');
  assert.deepEqual(s.map((f) => `${f.file}:${f.line}`).sort(), ['app/api/pay/route.ts:3', 'app/api/pay2/route.ts:4']);
});
test('negative: existing routes, dynamic, catch-all, groups, public, external, template links, handled catches', () => {
  assert.deepEqual(checks(scanFx('flows-neg'), 'flows.'), []);
});
test('basePath, i18n, rewrites, redirects and public files resolve', () => {
  const r = scanFx('flows-links');
  assert.deepEqual(find(r, 'flows.link_unresolved').map((f) => f.resource), ['/missing']);
});

import { scan } from '../src/scan.js';
import { repo, type Raw } from './helpers.js';
const LINK_REASON = 'no route rules for this stack, so the AI flows pass reviews links';
const linkOf = (list: Raw[]) => list.filter((n: Raw) => n.check === 'flows.link_unresolved');

test('F7 links: a FastAPI repo has no unfinished link check, it is not applicable with the reason', () => {
  const r: Raw = scan(repo({ 'requirements.txt': 'fastapi==0.110\n', 'main.py': 'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/")\ndef home():\n    return {"a": 1}\n', 'templates/index.html': '<a href="/nowhere">x</a>\n' }), { audit: false, history: false });
  assert.deepEqual(linkOf(r.scan.notRun), []);
  assert.deepEqual(linkOf(r.scan.notApplicable), [{ check: 'flows.link_unresolved', why: LINK_REASON }]);
  assert.ok(!r.scan.checked.includes('flows.link_unresolved'));
});

test('F7 links: every non-router stack (Go, Rails, Express with no next or vite) is not applicable, never not run', () => {
  const stacks: Record<string, Record<string, string>> = {
    go: { 'go.mod': 'module a\n', 'main.go': 'package main\nfunc main() {}\n' },
    rails: { Gemfile: 'source "https://rubygems.org"\n', 'config/routes.rb': 'Rails.application.routes.draw do\nend\n' },
    express: { 'package.json': '{"dependencies":{"express":"4"}}', 'server.js': 'const express = require("express")\n' },
  };
  for (const [name, files] of Object.entries(stacks)) {
    const r: Raw = scan(repo(files), { audit: false, history: false });
    assert.deepEqual(linkOf(r.scan.notRun), [], name);
    assert.equal(linkOf(r.scan.notApplicable).length, 1, name);
  }
});

test('F7 links lookalike: Next.js and Vite behaviour is unchanged (a next app with no pages is still not run)', () => {
  const r: Raw = scan(repo({ 'package.json': '{"dependencies":{"next":"14"}}', 'README.md': 'x\n' }), { audit: false, history: false });
  assert.deepEqual(linkOf(r.scan.notRun).map((n: Raw) => n.why), ['no routes found to resolve links against']);
  assert.deepEqual(linkOf(r.scan.notApplicable), []);
});
