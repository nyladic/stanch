import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';
import { ROOT, type Raw } from './helpers.js';

const yaml: { load(text: string): Raw } = createRequire(import.meta.url)('js-yaml');
const file = path.join(ROOT, '.github/workflows/release.yml');
const wf: Raw = yaml.load(fs.readFileSync(file, 'utf8'));
const stepsText = (job: Raw): string => (job.steps as Raw[]).map((s) => `${s.run ?? ''}\n${JSON.stringify(s.with ?? {})}\n${JSON.stringify(s.env ?? {})}`).join('\n');

test('release workflow: a tag and a release happen only for the merged release pull request, never for a commit title', () => {
  // the release branch the workflow itself creates
  const branch = /git checkout -B (\S+)/.exec(stepsText(wf.jobs['release-pr']))?.[1];
  assert.equal(branch, 'release/next');
  assert.deepEqual(wf.on.pull_request, { types: ['closed'], branches: ['main'] });
  const cond = String(wf.jobs.tag.if);
  for (const clause of ['github.event_name == \'pull_request\'', 'github.event.pull_request.merged == true', `github.event.pull_request.head.ref == '${branch}'`, "github.event.pull_request.base.ref == 'main'", 'github.event.pull_request.head.repo.full_name == github.repository']) assert.ok(cond.includes(clause), `tag job condition lacks: ${clause}`);
  assert.ok(!/head_commit|startsWith/.test(cond), 'a commit title never starts a release');
  assert.ok(!stepsText(wf.jobs.tag).includes('head_commit'), 'the tag job never reads a pushed commit title');
  assert.ok(stepsText(wf.jobs.tag).includes('merge_commit_sha'), 'the release is made at the merge commit');
});

test('release workflow: a push to main opens the release pull request, and never runs for the release merge itself', () => {
  assert.deepEqual(wf.on.push.branches, ['main']);
  const cond = String(wf.jobs['release-pr'].if);
  assert.ok(cond.includes("github.event_name == 'push'"));
  assert.ok(cond.includes("startsWith(github.event.head_commit.message, 'chore(release): ')"), 'the merge of the release pull request does not open another');
});

test('release workflow: actionlint passes and every action is pinned to a full commit sha', () => {
  const lint = spawnSync('actionlint', [file], { encoding: 'utf8' });
  if (lint.error) { assert.equal((lint.error as NodeJS.ErrnoException).code, 'ENOENT', 'actionlint could not run'); } else assert.equal(lint.status, 0, lint.stdout + lint.stderr);
  for (const job of Object.values<Raw>(wf.jobs)) for (const step of (job.steps ?? []) as Raw[]) if (step.uses && !String(step.uses).startsWith('./')) assert.match(String(step.uses), /@[0-9a-f]{40}$/, String(step.uses));
});
