import test from 'node:test';
import assert from 'node:assert/strict';
import { tomlTables } from '../src/checks/manifests.js';

// Round 2, finding 2: a multi-line value is read once. The reader reports how many characters its nesting scan looked at;
// the count is checked, never the clock. A rescan of the whole value for every line would count about lines x length / 2.
type Stats = { chars: number };
const read = (text: string, stats: Stats): ReturnType<typeof tomlTables> => (tomlTables as (t: string, s?: Stats) => ReturnType<typeof tomlTables>)(text, stats);

const array = (lines: number): string => `[project]\ndependencies = [\n${Array.from({ length: lines }, (_, i) => `  "package-${i}>=1",`).join('\n')}\n]\n`;

for (const lines of [1000, 20000]) {
  test(`toml reader: a ${lines}-line array is scanned in linear work`, () => {
    const text = array(lines);
    const stats: Stats = { chars: 0 };
    const tables = read(text, stats);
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
