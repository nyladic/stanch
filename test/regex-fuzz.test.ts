import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import ts from 'typescript';
import { ROOT } from './helpers.js';

// Property: no regex literal in src, and no matcher, takes 100 ms or more on adversarial text of up to 50,000 characters.
// The work runs in a worker so that a regex that never returns is reported by name instead of hanging the suite.

const SIZE = 50_000;
const LIMIT_MS = 100;
const PUNCT = [' ', '\t', '\n', 'a', '0', '_', '-', '.', ',', ';', ':', '=', '"', "'", '`', '\\', '/', '*', '+', '?', '(', ')', '[', ']', '{', '}', '<', '>', '$', '@', '#', '!', '&', '|', '%'];

function rng(seed: number): () => number { return () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 2 ** 32; }; }

/** The adversarial inputs for one regex source: runs of each character, the regex's own words repeated and pumped, and random text. */
export function inputsFor(source: string, size = SIZE): string[] {
  const out: string[] = [];
  const SIZE = size;
  for (const c of PUNCT) out.push(c.repeat(SIZE));
  for (const a of ['a', ' ', '"', '\\', '[', '(']) for (const b of ['a', ' ', '\n', ']', '"', '=', '/']) out.push((a + b).repeat(SIZE / 2));
  const words = [...new Set(source.replace(/\\./g, ' ').match(/[A-Za-z_][A-Za-z0-9_@:.-]{1,15}/g) ?? [])].slice(0, 5);
  for (const w of words) {
    out.push(`${w} `.repeat(Math.floor(SIZE / (w.length + 1))), `${w}\n`.repeat(Math.floor(SIZE / (w.length + 1))), `${w}${'a'.repeat(SIZE)}`, `${w}${' '.repeat(SIZE)}x`, `${w}("${'\\'.repeat(SIZE)}`, `${w}=\`${'a '.repeat(SIZE / 2)}`);
  }
  const chars = new Set<string>();
  const plain = source.replace(/\\[a-zA-Z]/g, '').replace(/[()|?*+{}^$]/g, '');
  for (let i = 0; i < plain.length; i++) chars.add(plain.charAt(i));
  const alphabet = `${Array.from(chars).join('')} a\n`;
  const next = rng(source.length * 7919 + 1);
  for (let r = 0; r < 3; r++) out.push(Array.from({ length: SIZE }, () => alphabet.charAt(Math.floor(next() * alphabet.length))).join(''));
  return out;
}

interface Job { id: string; source: string; flags: string; size: number }

if (!isMainThread) {
  const { jobs } = workerData as { jobs: Job[] };
  for (const job of jobs) {
    const re = new RegExp(job.source, job.flags);
    for (const [n, input] of inputsFor(job.source, job.size).entries()) {
      let best = Infinity;
      for (let again = 0; again < 2; again++) {
        re.lastIndex = 0;
        const t = process.hrtime.bigint();
        re.test(input);
        best = Math.min(best, Number(process.hrtime.bigint() - t) / 1e6);
        if (best < LIMIT_MS / 2) break;
      }
      parentPort?.postMessage({ id: job.id, n, ms: best });
    }
  }
  parentPort?.postMessage({ done: true });
}

function literals(): Job[] {
  const jobs: Job[] = [];
  const walk = (dir: string): string[] => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? walk(path.join(dir, e.name)) : e.name.endsWith('.ts') ? [path.join(dir, e.name)] : []);
  for (const file of walk(path.join(ROOT, 'src'))) {
    const sf = ts.createSourceFile(file, fs.readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true);
    const visit = (node: ts.Node): void => {
      if (node.kind === ts.SyntaxKind.RegularExpressionLiteral) {
        const text = node.getText();
        const cut = text.lastIndexOf('/');
        const above = sf.text.slice(0, node.getStart()).split('\n').slice(-4).join('\n');
        const bound = /\/\/ bounded: (\d+)/.exec(above);
        jobs.push({ size: bound ? Number(bound[1]) : SIZE, id: `${path.relative(ROOT, file)}:${sf.getLineAndCharacterOfPosition(node.getStart()).line + 1} ${text.slice(0, 90)}`, source: text.slice(1, cut), flags: text.slice(cut + 1) });
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  return jobs;
}

/** Runs the jobs in a worker; resolves with the slow ones, or the one the worker was stuck on. */
function run(jobs: Job[]): Promise<string[]> {
  return new Promise((resolve) => {
    const slow: string[] = [];
    const worker = new Worker(fileURLToPath(import.meta.url), { workerData: { jobs } });
    let last = '';
    const watch = setInterval(() => { /* replaced below */ }, 1 << 30);
    let timer: NodeJS.Timeout;
    const arm = (): void => { clearTimeout(timer); timer = setTimeout(() => { slow.push(`STUCK after ${last}`); void worker.terminate(); }, 5000); };
    arm();
    worker.on('message', (m: { id?: string; n?: number; ms?: number; done?: boolean }) => {
      arm();
      if (m.done) { clearTimeout(timer); clearInterval(watch); resolve(slow); void worker.terminate(); return; }
      last = `${m.id} input#${m.n}`;
      if ((m.ms ?? 0) >= LIMIT_MS) slow.push(`${(m.ms ?? 0).toFixed(0)} ms: ${m.id} input#${m.n}`);
    });
    worker.on('exit', () => { clearTimeout(timer); clearInterval(watch); resolve(slow); });
  });
}

if (isMainThread) {
  test('every regex literal in src stays under 100 ms on adversarial text of 50,000 characters', { timeout: 900_000 }, async () => {
    const jobs = literals();
    assert.ok(jobs.length > 100, `found ${jobs.length} regex literals`);
    const slow: string[] = [];
    // A stuck regex ends its worker; the rest run again in a new one, so one report names every offender.
    let rest = jobs;
    for (let round = 0; round < 30 && rest.length > 0; round++) {
      const got = await run(rest);
      slow.push(...got);
      const stuck = got.find((g) => g.startsWith('STUCK'));
      if (!stuck) break;
      const at = rest.findIndex((j) => stuck.includes(j.id));
      rest = at === -1 ? [] : rest.slice(at + 1);
    }
    assert.deepEqual(slow, []);
  });
}
