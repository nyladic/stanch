import test from 'node:test';
import assert from 'node:assert/strict';
import { tomlTables, type TomlStats } from '../src/checks/manifests.js';

// Round 2, finding 2: a multi-line value is read once. The reader reports how many characters its nesting scan looked at;
// the count is checked, never the clock. A rescan of the whole value for every line would count about lines x length / 2.

const array = (lines: number): string => `[project]\ndependencies = [\n${Array.from({ length: lines }, (_, i) => `  "package-${i}>=1",`).join('\n')}\n]\n`;

for (const lines of [1000, 20000]) {
  test(`toml reader: a ${lines}-line array is scanned in linear work`, () => {
    const text = array(lines);
    const stats: TomlStats = { chars: 0 };
    const tables = tomlTables(text, stats);
    assert.ok(stats.chars > 0, 'the reader must report its work');
    assert.ok(stats.chars <= 2 * text.length, `${stats.chars} characters scanned for a ${text.length}-character file`);
    const value = tables.find((t) => t.path[0] === 'project')?.keys.get('dependencies') ?? '';
    assert.ok(value.startsWith('[') && value.endsWith(']'));
    assert.ok(value.includes(`"package-${lines - 1}>=1"`));
  });
}

const NESTING: { name: string; text: string; want: string }[] = [
  { name: 'a bracket inside a string does not open a level', text: 'a = [\n  "x[",\n  "y]]",\n]\nb = 1\n', want: 'a|b' },
  { name: 'an inline table over lines', text: 'a = {\n  k = [1,\n 2],\n}\nb = 1\n', want: 'a|b' },
  { name: 'a comment with a bracket is ignored', text: 'a = [\n  1, # [\n  2,\n]\nb = 1\n', want: 'a|b' },
];
for (const row of NESTING) {
  test(`toml reader: nesting and quoting survive the single pass: ${row.name}`, () => {
    assert.equal([...(tomlTables(row.text)[0]?.keys.keys() ?? [])].join('|'), row.want);
  });
}

// Packet 3, finding 1: a table path is stored once and shared by its assignments. The test counts the elements of every distinct array
// reachable from the result, whatever the result's shape, so a copied path per assignment shows as a count that grows with paths x assignments.
function storedElements(root: unknown): number {
  const seen = new Set<unknown>();
  let total = 0;
  const walk = (node: unknown): void => {
    if (typeof node !== 'object' || node === null || seen.has(node)) return;
    seen.add(node);
    if (Array.isArray(node)) { total += node.length; node.forEach(walk); return; }
    if (node instanceof Map) { for (const [k, v] of node) { walk(k); walk(v); } return; }
    Object.values(node).forEach(walk);
  };
  walk(root);
  return total;
}

const deep = (parts: number, assignments: number): string =>
  `[${Array.from({ length: parts }, (_, i) => `p${i}`).join('.')}]\n${Array.from({ length: assignments }, (_, i) => `k${i} = 1`).join('\n')}\n`;

for (const n of [500, 1000, 2000]) {
  test(`toml reader: ${n} assignments under a ${n}-part table path store each path element once`, () => {
    const stored = storedElements(tomlTables(deep(n, n)));
    // the table path (n) plus one key part per assignment (n), with room for small constants; a copied path per assignment stores about n * n
    assert.ok(stored <= 4 * n + 100, `${stored} path elements stored for ${n} parts and ${n} assignments`);
  });
}

test('toml reader: dotted keys store only their own parts under a long table path', () => {
  const n = 1000;
  const text = `[${Array.from({ length: n }, (_, i) => `p${i}`).join('.')}]\n${Array.from({ length: n }, (_, i) => `a${i}.b.c = 1`).join('\n')}\n`;
  const stored = storedElements(tomlTables(text));
  assert.ok(stored <= 6 * n + 100, `${stored} path elements stored`);
});
