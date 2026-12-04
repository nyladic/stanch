import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { scan } from '../src/scan.js';
import { sweepSecrets } from '../src/secret.js';
import { GROWTH_LIMIT, HANG_CAP_MS } from './growth.js';

// The patterns built at run time (secret masking, env reads, migrations, identifiers) are not literals the regex test can see,
// so this runs the whole scan, and the masker, over repo files made of adversarial text and bounds the time. A worker runs it so
// that a scan that never returns fails with a message instead of hanging the suite.

const SIZE = 50_000;
const pieces = (SIZE: number): Record<string, string> => ({
  spaces: ' '.repeat(SIZE), newlines: '\n'.repeat(SIZE), words: 'a'.repeat(SIZE), digits: '0'.repeat(SIZE),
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
      for (const file of FILES) fs.rmSync(path.join(dir, file), { force: true });
      return ms;
    };
    timed(SIZE / 10); // warm-up
    const base = Math.min(timed(0), timed(0)); // the cost of 21 files and a scan with nothing adversarial in them
    parentPort?.postMessage({ name, small: Math.min(timed(SIZE / 10), timed(SIZE / 10)) - base, big: Math.min(timed(SIZE), timed(SIZE)) - base });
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
        const arm = (): void => { clearTimeout(timer); timer = setTimeout(() => { void worker.terminate(); resolve(`STUCK after ${last}`); }, 60_000); };
        arm();
        worker.on('message', (m: { name?: string; small?: number; big?: number; done?: boolean }) => {
          arm();
          if (m.done) { clearTimeout(timer); resolve('done'); void worker.terminate(); return; }
          last = m.name ?? last;
          // 21 files of the same piece, scanned whole, at 5,000 and at 50,000 characters: growth, not milliseconds.
          const small = m.small ?? 0;
          const big = m.big ?? 0;
          // times are net of the empty-scan cost; a scan under 100 ms beyond that is fast enough that growth does not matter
          if (big > HANG_CAP_MS * 4 || (big > 100 && big / Math.max(small, 5) > GROWTH_LIMIT)) slow.push(`${m.name}: ${small} ms -> ${big} ms`);
        });
        worker.on('error', (e) => { clearTimeout(timer); resolve(`ERROR ${e.message}`); });
      });
      assert.equal(result, 'done');
      assert.deepEqual(slow, []);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}
