import test from 'node:test';
import { STRIPE_LIVE_SECRET, STRIPE_LIVE_SHORT, CANARY_PASSWORD, JWT_SHORT, PEM_RSA_CANARY } from './fake-secrets.js';
import { ROOT } from './helpers.js';
import { pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { mergeFindings, verdictFor, renderReport, buildReport } from '../src/report/index.js';
import { f, scanEnv, aiEnv, allAi, tmpProject, type Raw } from './helpers.js';

const ai = (o?: Raw) => f({ id: 'A-1', sources: ['ai:access'], ...o });

// ---- merge (R3)
test('same check and resource merge across sources and keep both sources', () => {
  const out = mergeFindings([f(), ai({ confidence: 'likely', line: 90 })]);
  assert.equal(out.length, 1);
  assert.deepEqual(out[0]!.sources.sort(), ['ai:access', 'scan:db.rls_missing']);
});

test('two different problems 3 lines apart in one migration stay separate', () => {
  const out = mergeFindings([
    f({ line: 9, check: 'db.policy_true', resource: 'public.messages' }),
    f({ id: 'S-2', line: 12 }),
  ]);
  assert.equal(out.length, 2);
});

test('same file, class and line but different check and table stay apart', () => {
  assert.equal(mergeFindings([f(), ai({ check: 'ai.access.other', resource: 'public.messages' })]).length, 2);
});

test('different resource with the same check stays apart', () => {
  assert.equal(mergeFindings([f(), f({ id: 'S-2', resource: 'public.messages' })]).length, 2);
});

test('different classes on the same line stay apart', () => {
  assert.equal(mergeFindings([f(), ai({ class: 'secrets', check: 'x', resource: 'y' })]).length, 2);
});

test('same_as naming a scan finding id merges even when check and lines differ', () => {
  const out = mergeFindings([f(), ai({ check: 'ai.access.rls', resource: 'orders table', line: 90, same_as: 'S-001' })]);
  assert.equal(out.length, 1);
});

test('merged finding keeps the highest severity, certain over likely, and every evidence', () => {
  const [k] = mergeFindings([
    f({ severity: 'medium', confidence: 'likely', evidence: 'one' }),
    ai({ severity: 'high', confidence: 'certain', evidence: 'two' }),
  ]);
  assert.equal(k!.severity, 'high');
  assert.equal(k!.confidence, 'certain');
  assert.deepEqual(k!.evidences!.sort(), ['one', 'two']);
});

// ---- verdict (R1)
test('go with only medium and low findings and every step finished', () => {
  assert.equal(verdictFor([f(), f({ id: 'x', resource: 'z', severity: 'low' })]).verdict, 'go');
});
test('not yet with one critical', () => {
  const v = verdictFor([f({ severity: 'critical', confidence: 'likely' })]);
  assert.equal(v.verdict, 'not yet');
  assert.equal(v.blockers.length, 1);
});
test('not yet with one certain high', () => {
  assert.equal(verdictFor([f({ severity: 'high' })]).verdict, 'not yet');
});
test('not yet with one likely high too', () => {
  assert.equal(verdictFor([f({ severity: 'high', confidence: 'likely' })]).verdict, 'not yet');
});
test('inconclusive when a step did not finish and nothing blocks', () => {
  assert.equal(verdictFor([f()], { unfinished: ['flows'] }).verdict, 'inconclusive');
});
test('a blocker beats an unfinished step', () => {
  assert.equal(verdictFor([f({ severity: 'critical' })], { unfinished: ['flows'] }).verdict, 'not yet');
});
test('a likely critical marked cannot tell makes it inconclusive, not go', () => {
  const crit = f({ severity: 'critical', confidence: 'likely', claim_id: 'C-1' });
  const v = verdictFor([crit], { cannotTell: new Set(['C-1']) });
  assert.equal(v.verdict, 'inconclusive');
});

// ---- buildReport
const good = (extra = {}) => ({ 'scan.json': scanEnv([f()]), ...allAi(), ...extra });

test('all steps finished and only medium findings gives go', () => {
  const { verdict } = buildReport(tmpProject(good()));
  assert.equal(verdict, 'go');
});

test('missing ai file is inconclusive and the report names the pass', () => {
  const files = good();
  delete files['ai-flows.json'];
  const dir = tmpProject(files);
  const r = buildReport(dir);
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, /flows.*did not finish.*missing/i);
  assert.ok(fs.existsSync(path.join(dir, '.stanch', 'report.md')));
});

test('malformed ai file is inconclusive', () => {
  const r = buildReport(tmpProject(good({ 'ai-claims.json': '{nope' })));
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, /claims.*not valid JSON/i);
});

test('stale ai file (fingerprint differs from scan) is inconclusive and not merged', () => {
  const stale = aiEnv('access', [ai({ severity: 'critical', check: 'c', resource: 'r' })], { fingerprint: 'sha256:bbbb' });
  const r = buildReport(tmpProject(good({ 'ai-access.json': stale })));
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, /access.*stale/i);
  assert.equal(r.findings.length, 1);
});

test('partial or failed status is not finished', () => {
  for (const status of ['partial', 'failed']) {
    const r = buildReport(tmpProject(good({ 'ai-flows.json': aiEnv('flows', [], { status, errors: ['out of context'] }) })));
    assert.equal(r.verdict, 'inconclusive');
    assert.match(r.markdown, /out of context/);
  }
});

test('envelope validation: wrong pass, bad severity, missing field, no fingerprint', () => {
  const bad = [
    aiEnv('claims'),                                          // wrong pass for the file
    aiEnv('flows', [f({ severity: 'huge' })]),
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the destructure is how the field is dropped
    aiEnv('flows', [(({ resource, ...rest }) => rest)(f())]),
    aiEnv('flows', [], { fingerprint: undefined }),
  ];
  for (const env of bad) {
    const r = buildReport(tmpProject(good({ 'ai-flows.json': env })));
    assert.equal(r.verdict, 'inconclusive');
    assert.match(r.markdown, /flows.*(invalid|stale|dropped)/i);
  }
});

test('missing or failed scan is inconclusive and still writes a report', () => {
  const dir = tmpProject(allAi());
  const r = buildReport(dir);
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.markdown, /scan.*did not finish/i);
  const r2 = buildReport(tmpProject({ ...allAi(), 'scan.json': scanEnv([], { status: 'failed' }) }));
  assert.equal(r2.verdict, 'inconclusive');
});

test('an unsupported stack does not by itself stop a go; it is noted', () => {
  const r = buildReport(tmpProject(good({ 'scan.json': scanEnv([], { stack: { supported: false, name: 'go' }, notRun: [{ check: 'stack', why: 'stack "go" is outside Next.js or Vite with Supabase' }] }) })));
  assert.equal(r.verdict, 'go');
  assert.match(r.markdown, /Unsupported stack \(go\): only generic checks ran/i);
});

test('an unsupported stack stays inconclusive when a real gap remains', () => {
  const gap = scanEnv([], { stack: { supported: false, name: 'go' }, notRun: [{ check: 'config.dependency_advisory', why: 'go.mod: osv-scanner is not installed' }] });
  assert.equal(buildReport(tmpProject(good({ 'scan.json': gap }))).verdict, 'inconclusive');
  const missing = good({ 'scan.json': scanEnv([], { stack: { supported: false, name: 'go' } }) });
  delete (missing as Raw)['ai-general.json'];
  assert.equal(buildReport(tmpProject(missing)).verdict, 'inconclusive');
});

test('a likely critical whose claim came back cannot_tell is inconclusive in the report', () => {
  const crit = ai({ severity: 'critical', confidence: 'likely', check: 'ai.claims.e2e', class: 'claims', file: 'app/page.tsx', resource: 'app/page.tsx', claim_id: 'C-1', sources: ['ai:claims'] });
  const claims = aiEnv('claims', [crit], { claims: [{ claim_id: 'C-1', outcome: 'cannot_tell', evidence: [{ file: 'app/page.tsx', line: 8 }] }] });
  const r = buildReport(tmpProject(good({ 'ai-claims.json': claims })));
  assert.equal(r.verdict, 'inconclusive');
});

test('same_as and 3-line distance through files', () => {
  const dir = tmpProject(good({
    'scan.json': scanEnv([f(), f({ id: 'S-2', check: 'db.policy_true', resource: 'public.messages', line: 13 })]),
    'ai-access.json': aiEnv('access', [ai({ check: 'ai.x', resource: 'orders', line: 99, same_as: 'S-001' })]),
  }));
  assert.equal(buildReport(dir).findings.length, 2);
});

// ---- report shape
test('report starts with verdict and why, then fix-these-first, then the rest, then checked and not run', () => {
  const md = buildReport(tmpProject(good({
    'scan.json': scanEnv([f({ severity: 'critical', title: 'LEAK' }), f({ id: 'm', resource: 'q', class: 'config', title: 'CORSY' })]),
  }))).markdown;
  const i = (s: string) => md.indexOf(s);
  assert.ok(md.startsWith('# Stanch: NOT YET'));
  assert.ok(i('Fix these first') < i('LEAK') && i('LEAK') < i('CORSY') && i('CORSY') < i('What was checked') && i('What was checked') < i('Technical details'));
});

test('money-data answers and claim judgments appear', () => {
  const md = buildReport(tmpProject(good({
    'ai-claims.json': aiEnv('claims', [], { claims: [{ claim_id: 'C-1', claim: 'Delete all data', outcome: 'broken', evidence: [{ file: 'a.tsx', line: 7 }] }] }),
  }))).markdown;
  assert.match(md, /broken.*Delete all data.*a\.tsx:7/);
});

// ---- secrets (R6)
test('masked evidence passes through unchanged', () => {
  const md = renderReport({ findings: mergeFindings([f({ severity: 'critical', evidence: 'sk_l[masked]' })]) });
  assert.ok(md.includes('sk_l[masked]'));
});

const CANARY = {
  short: STRIPE_LIVE_SHORT,
  shortPlain: CANARY_PASSWORD,
  long: STRIPE_LIVE_SECRET,
  jwt: JWT_SHORT,
  pem: PEM_RSA_CANARY,
};
test('canary: planted short, long, jwt and multiline secrets never reach report.md or stdout', async () => {
  const dir = tmpProject(good({
    'scan.json': scanEnv([
      f({ severity: 'critical', evidence: `STRIPE = "${CANARY.short}"`, title: `key ${CANARY.long} found`, fix: `rotate ${CANARY.jwt}` }),
      f({ id: 'S-2', resource: 'p', evidence: `password = "${CANARY.shortPlain}"` }),
      f({ id: 'S-3', resource: 'k', evidence: CANARY.pem }),
    ], { errors: [`failed at ${CANARY.long}`] }),
    'ai-access.json': aiEnv('access', [], { errors: [`saw ${CANARY.jwt}`] }),
  }));
  const { runReport } = await import('../bin/report.js');
  let out = '';
  const w = { write: (s: string) => { out += s; return true; } };
  runReport([dir], w, w);
  const md = fs.readFileSync(path.join(dir, '.stanch', 'report.md'), 'utf8');
  const secrets = [CANARY.short, CANARY.shortPlain, CANARY.long, CANARY.jwt, 'canaryLINE1', 'canaryLINE2', 'MIIEowIBAAKCAQEA'];
  for (const s of secrets) {
    assert.ok(!md.includes(s), `report leaks ${s}`);
    assert.ok(!out.includes(s), `stdout leaks ${s}`);
  }
  assert.ok(md.includes('sk_l'), 'long keys keep their first 4 chars');
});

test('long values keep 4 chars, short values become type and length', async () => {
  const { maskSecrets: maskEvidence } = await import('../src/secret.js');
  assert.equal(maskEvidence(STRIPE_LIVE_SECRET.slice(0, 37)), 'sk_l[masked]');
  assert.match(maskEvidence(STRIPE_LIVE_SHORT), /^\[sk_live secret, 16 chars\]$/);
  assert.equal(maskEvidence('sk_l[masked]'), 'sk_l[masked]');
});

// ---- one bad item must not discard a pass (shapes copied from the first real run)
const badFx = (): Raw => {
  const d = pathToFileURL(path.join(ROOT, 'test/fixtures/bad-claims') + path.sep);
  const rd = (n: string) => JSON.parse(fs.readFileSync(new URL(n, d), 'utf8'));
  return { 'scan.json': rd('scan.json'), ...Object.fromEntries(PASS_NAMES.map((p) => [`ai-${p}.json`, rd(`ai-${p}.json`)])), 'ai-general.json': aiEnv('general', [], { fingerprint: rd('scan.json').fingerprint }), 'ai-logic.json': aiEnv('logic', [], { fingerprint: rd('scan.json').fingerprint }) };
};
const PASS_NAMES = ['access', 'money-data', 'flows', 'claims'];

test('real bad shapes: findings of every pass still reach the report, blockers are kept', () => {
  const r = buildReport(tmpProject(badFx()));
  assert.equal(r.verdict, 'not yet');
  const ids = r.findings.map((g) => g.id).sort();
  assert.deepEqual(ids, ['A-001', 'A-002', 'F-001', 'M-001']);
  assert.deepEqual(r.blockers.map((g) => g.id).sort(), ['A-001', 'M-001']);
});

test('real bad shapes: dropped items are listed with why under what could not run', () => {
  const md = buildReport(tmpProject(badFx())).markdown;
  const tail = md.slice(md.indexOf('## Technical details'));
  assert.match(tail, /AI pass access.*dropped claims\[0\].*claim_id missing/);
  assert.match(tail, /AI pass money-data.*dropped claims\[0\].*outcome invalid/);
  assert.match(tail, /AI pass flows.*dropped findings\[1\].*line/);
  assert.match(tail, /AI pass flows.*dropped claims\[0\]/);
  assert.ok(!/AI pass claims.*dropped/.test(tail), 'the clean pass reports nothing dropped');
});

test('real bad shapes: partial passes with no blocker give inconclusive, never go', () => {
  const fx = badFx();
  for (const p of PASS_NAMES) for (const g of fx[`ai-${p}.json`].findings) if (g.severity !== 'medium') g.severity = 'medium';
  const r = buildReport(tmpProject(fx));
  assert.equal(r.verdict, 'inconclusive');
  assert.deepEqual([...r.unfinished].sort(), ['AI pass access', 'AI pass flows', 'AI pass money-data']);
});

test('an invalid claim is dropped, a valid one beside it is kept', () => {
  const r = buildReport(tmpProject(badFx()));
  assert.match(r.markdown, /checked and kept/);
  assert.match(r.markdown, /cannot tell: Is the webhook verified/);
  assert.ok(!/kept \(safe\)|broken \(unsafe\)/.test(r.markdown.split('## Technical details')[0]!));
});

test('outcome with stray case or whitespace is normalised, other text is not guessed', async () => {
  const { normalizeOutcome } = await import('../src/report/validate.js');
  assert.equal(normalizeOutcome('Kept '), 'kept');
  assert.equal(normalizeOutcome(' BROKEN'), 'broken');
  assert.equal(normalizeOutcome('Cannot tell'), 'cannot_tell');
  assert.equal(normalizeOutcome('kept (safe)'), 'kept (safe)');
  assert.equal(normalizeOutcome('false'), 'false');
  assert.equal(normalizeOutcome(3), 3);
});

test('a structurally broken envelope still counts as not finished and merges nothing', () => {
  const bad = (o: Raw) => {
    const fx = badFx();
    fx['ai-claims.json'] = { ...fx['ai-claims.json'], ...o };
    return buildReport(tmpProject(fx));
  };
  const crit = ai({ severity: 'critical', check: 'c', resource: 'r', sources: ['ai:claims'] });
  for (const o of [{ pass: 'access' }, { kind: 'scan' }, { fingerprint: 'sha256:bbbb' }, { findings: 'nope' }, { claims: {} }]) {
    const r = bad({ ...o, ...(o.findings ? {} : { findings: [crit] }) });
    assert.ok(r.unfinished.includes('AI pass claims'), JSON.stringify(Object.keys(o)));
    assert.ok(!r.findings.some((g) => g.check === 'c'));
  }
});

// ---- one problem phrased several ways (real shapes from the r5 reports, no secrets)
const aiF = (pass: string, o: Raw) => f({ id: `${pass}-1`, sources: [`ai:${pass}`], class: 'auth', severity: 'high', confidence: 'likely', file: 'fn/ai-generate/index.ts', line: 10, resource: 'ai-generate', ...o });
test('four phrasings of one trusted-body-user-id problem across passes and classes become one finding', () => {
  const out = mergeFindings([
    aiF('access', { check: 'ai.access.service-role-trusts-body-user-id', title: 'ai-generate takes userId from the request body and acts as that user', evidence: 'const { userId } = await req.json()' }),
    aiF('general', { check: 'ai.general.trusted-client-user-id', severity: 'critical', title: 'ai-generate has no auth and acts on a userId taken from the request body', evidence: 'const { userId } = await req.json()' }),
    aiF('general', { id: 'g2', check: 'ai.general.function-trusts-body-user-id', resource: 'function ai-generate', title: 'ai-generate takes userId from the request body with no identity check', evidence: 'userId comes from body', class: 'flows' }),
    aiF('flows', { check: 'ai.flows.userid-body', class: 'flows', title: 'Function ai-generate trusts userId in body', evidence: 'x'.repeat(400) }),
  ]);
  assert.equal(out.length, 1);
  assert.equal(out[0]!.severity, 'critical');
  assert.equal(out[0]!.sources.length, 3);
  assert.ok(out[0]!.evidences!.length <= 3);
  assert.ok(out[0]!.evidences!.every((e) => e.length <= 160));
});
test('the same claim phrased by a claims pass and a flows pass at one line merges across classes', () => {
  const base = { file: 'src/Pricing.tsx', line: 28, class: 'claims' };
  const out = mergeFindings([
    aiF('claims', { ...base, check: 'ai.claims.unlimited-generations', resource: 'src/Pricing.tsx', title: 'Pricing sells Pro as unlimited AI generations but enforces a 500 credit cap' }),
    aiF('general', { ...base, class: 'flows', check: 'ai.general.unlimited-claim-metered', resource: 'Pro plan', title: 'Pro advertised as unlimited AI generations but capped at 500 credits' }),
  ]);
  assert.equal(out.length, 1);
});
test('two different problems on adjacent lines of one file stay two findings', () => {
  const base = { file: 'app/team/actions.ts', class: 'auth' };
  assert.equal(mergeFindings([
    aiF('access', { ...base, line: 12, check: 'ai.access.invite-no-role-check', resource: 'inviteMember', title: 'Any member can issue workspace invites' }),
    aiF('flows', { ...base, line: 14, class: 'flows', check: 'ai.flows.redirect-in-try', resource: 'inviteMember', title: 'Redirect inside try shows an error after success' }),
  ]).length, 2);
});
test('two different promises at adjacent lines stay apart, and different tables stay apart', () => {
  const a = aiF('claims', { class: 'claims', claim_id: 'C-001', line: 6, resource: 'C-001', check: 'claims.unverifiable_promise', title: 'Unverifiable promise (compliance): "We are certified"' });
  const b = aiF('claims', { class: 'claims', claim_id: 'C-002', line: 7, resource: 'C-002', check: 'claims.unverifiable_promise', title: 'Unverifiable promise (compliance): "We are audited"' });
  assert.equal(mergeFindings([{ ...a, file: 'x' }, { ...b, file: 'x' }]).length, 2);
  const t1 = aiF('access', { class: 'database', file: 'm.sql', line: 5, resource: 'public.orders', check: 'ai.access.delete-policy', title: 'Any member can delete every row' });
  const t2 = aiF('access', { class: 'database', file: 'm.sql', line: 7, resource: 'public.notes', check: 'ai.access.delete-policy', title: 'Any member can delete every row' });
  assert.equal(mergeFindings([t1, t2]).length, 2);
});
