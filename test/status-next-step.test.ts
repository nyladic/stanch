import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { runStatus } from '../bin/status.js';
import path from 'node:path';
import { ROOT, tmpProject } from './helpers.js';

const status = (dir: string): { code: number; text: string } => {
  let text = '';
  const sink = { write(chunk: string | Uint8Array): boolean { text += String(chunk); return true; } };
  const code = runStatus([dir], sink, sink);
  return { code, text };
};

test('with no findings recorded, status tells the user to run /stanch:check, the command the skill names', () => {
  const { code, text } = status(tmpProject({}));
  assert.equal(code, 0);
  assert.equal(text, 'Stanch · status\n\nNo findings recorded. Run /stanch:check first.\n');
});

test('the status skill and the status text name the same next step', () => {
  const skill = fs.readFileSync(path.join(ROOT, 'skills', 'status', 'SKILL.md'), 'utf8');
  assert.match(skill, /run \/stanch:check first/);
  assert.match(status(tmpProject({})).text, /\/stanch:check/);
});
