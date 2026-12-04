import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { scan } from '../../src/scan.js';
import { sweepSecrets } from '../../src/secret.js';
import { HANG_CAP_MS, judge } from './growth.js';

// The patterns built at run time (secret masking, env reads, migrations, identifiers) are not literals the regex test can see,
// so this runs the whole scan, and the masker, over repo files made of adversarial text and bounds the time. A worker runs it so
// that a scan that never returns fails with a message instead of hanging the suite.

const SIZE = 50_000;
const pieces = (SIZE: number): Record<string, string> => ({
  spaces: ' '.repeat(SIZE), newlines: '\n'.repeat(SIZE / 5), words: 'a'.repeat(SIZE), digits: '0'.repeat(SIZE),
  quotes: '"\\'.repeat(SIZE / 2), pairs: 'a='.repeat(SIZE / 2), imports: 'import '.repeat(SIZE / 7), authorize: '[Authorize'.repeat(SIZE / 10),
  secured: '@Secured\n'.repeat(SIZE / 9), stacked: `@Secured\n${'@00\n'.repeat(SIZE / 4)}`, keys: 'password = "'.repeat(SIZE / 12), json: '{"a":'.repeat(SIZE / 5),
  backslash: `password = \\"${'\\'.repeat(SIZE)}!`, brackets: '['.repeat(SIZE), parens: '('.repeat(SIZE), angle: '<'.repeat(SIZE), env: 'process.env.'.repeat(SIZE / 12), getenv: 'os.Getenv("'.repeat(SIZE / 12),
  sql: 'create policy "a" on t using ('.repeat(SIZE / 30), alter: 'alter table '.repeat(SIZE / 12), slashes: '/*'.repeat(SIZE / 2), comments: '// a\n'.repeat(SIZE / 5), from: 'from "'.repeat(SIZE / 6),
});
const FILES = ['a.ts', 'a.py', 'a.go', 'A.java', 'A.cs', 'config/routes.rb', 'Dockerfile', 'nginx.conf', 'docker-compose.yml', '.env', 'README.md', 'supabase/migrations/001_a.sql', 'supabase/config.toml', 'package.json', 'next.config.js', '.github/workflows/ci.yml', 'routes/web.php', 'src/main.rs', 'app/build.gradle', 'firestore.rules', 'pubspec.yaml'];

if (!isMainThread) {
  const { dir, names } = workerData as { dir: string; names: string[] };
  const started = Date.now();
  for (const name of names) {
    const timed = (size: number): number => {
      const piece = pieces(size)[name] ?? '';
      const t = Date.now();
      sweepSecrets(piece);
      for (const file of FILES) {
        const target = path.join(dir, file);
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.writeFileSync(target, `${file.endsWith('.go') ? 'import "net/http"\n' : ''}${file.endsWith('.java') ? 'import org.springframework.web;\n@GetMapping("/x")\n' : ''}${piece}\n`);
      }
      scan(dir, { audit: false, history: false });
      const ms = Date.now() - t;
      parentPort?.postMessage({ name, beat: true }); // one scan finished: the hang cap applies to one scan, not to a whole piece
      for (const file of FILES) fs.rmSync(path.join(dir, file), { force: true });
      return ms;
    };
    timed(SIZE / 10); // warm-up
    // One scan costs 21 files of fixed work, so the small run gets a 100 ms floor; escalating ten times larger would scan 500 MB.
    const g = judge((size) => ({ small: Math.max(Math.min(timed(size), timed(size)), 100), big: Math.min(timed(size * 10), timed(size * 10)) }), SIZE / 10, 0);
    parentPort?.postMessage({ name, small: g.small, big: g.big, slow: g.slow });
  }
  parentPort?.postMessage({ done: true, total: Date.now() - started });
}

if (isMainThread) {
  test('a scan of adversarial files, and the masker, grow linearly from 5,000 to 50,000 characters', { timeout: 600_000 }, async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'stanch-adv-'));
    try {
      const names = Object.keys(pieces(SIZE));
      const slow: string[] = [];
      const result = await new Promise<string>((resolve) => {
        const worker = new Worker(fileURLToPath(import.meta.url), { workerData: { dir, names } });
        let last = 'start';
        let timer: NodeJS.Timeout;
        const arm = (): void => { clearTimeout(timer); timer = setTimeout(() => { void worker.terminate(); resolve(`STUCK after ${last}`); }, HANG_CAP_MS * 4); };
        arm();
        worker.on('message', (m: { name?: string; small?: number; big?: number; slow?: boolean; done?: boolean; beat?: boolean }) => {
          arm();
          if (m.beat) { last = m.name ?? last; return; }
          if (m.done) { clearTimeout(timer); resolve('done'); void worker.terminate(); return; }
          last = m.name ?? last;
          // 21 files of the same piece, scanned whole, at 5,000 and at 50,000 characters: growth, confirmed by judge(), not milliseconds.
          if (m.slow) slow.push(`${m.name}: ${m.small} ms -> ${m.big} ms`);
        });
        worker.on('error', (e) => { clearTimeout(timer); resolve(`ERROR ${e.message}`); });
      });
      assert.equal(result, 'done');
      assert.deepEqual(slow, []);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}
