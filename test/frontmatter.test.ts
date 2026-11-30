import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ROOT } from './helpers.js';

// GitHub shows "Error in user YAML" above a file whose front matter has a plain value with ": " in it.
function frontMatterFiles(): string[] {
  const agents = fs.readdirSync(path.join(ROOT, 'agents')).map((name) => path.join('agents', name));
  const skills = fs.readdirSync(path.join(ROOT, 'skills')).map((name) => path.join('skills', name, 'SKILL.md'));
  return [...agents, ...skills].filter((file) => file.endsWith('.md'));
}

test('agent and skill front matter is valid plain YAML', () => {
  for (const file of frontMatterFiles()) {
    const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
    const block = /^---\n([\s\S]*?)\n---\n/.exec(text);
    assert.ok(block?.[1], `${file} has no front matter`);
    for (const line of block[1].split('\n')) {
      const value = line.slice(line.indexOf(':') + 1).trim();
      const quoted = /^(["']).*\1$/.test(value) || value.startsWith('|') || value.startsWith('>');
      assert.ok(quoted || !value.includes(': '), `${file} has an unquoted ": " in "${line}"`);
    }
  }
});
