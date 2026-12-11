// One rule: a scanned repository can never make Stanch start a program it planted, and can never hide a scan input.
// Every program is started through runTool in exec.ts, and every folder the repository owns is an untrusted root.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { ROOT, tempDir, type Raw } from './helpers.js';
import { scan } from '../src/scan.js';
import { distrust, findTool, runTool, untrustedRoots } from '../src/exec.js';
import { inputPaths } from '../src/context.js';

const posixOnly = process.platform === 'win32' && 'uses shell scripts and Unix file modes';
const tmp = (name: string): string => tempDir(name);
const plant = (dir: string, name: string, marker: string): void => {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, name), `#!/bin/sh\necho started > ${JSON.stringify(marker)}\necho '{}'\n`, { mode: 0o755 });
};
const PACKAGE = '{"name":"p","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}\n';
const LOCK = '{"name":"p","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"}}}\n';
const TOOLS = ['npm', 'git', 'osv-scanner', 'trivy'] as const;

function withPath<T>(value: string, run: () => T): T {
  const original = process.env['PATH'];
  process.env['PATH'] = value;
  try { return run(); } finally { if (original === undefined) delete process.env['PATH']; else process.env['PATH'] = original; }
}

test('a backslash in a folder name is part of the name on POSIX, so ..\\tools is inside the repository', () => {
  const isFile = (file: string): boolean => file === '/repo/..\\tools/npm' || file === '/ok/npm';
  const real = (dir: string): string => dir;
  assert.equal(findTool('npm', distrust('/repo'), { platform: 'linux', pathEnv: '/repo/..\\tools', isFile, real }), null);
  assert.equal(findTool('npm', distrust('/repo'), { platform: 'linux', pathEnv: '/repo/..\\tools:/ok', isFile, real }), '/ok/npm');
});

test('every program Stanch starts ignores tools planted in the repository, its main checkout and its submodule owner', { skip: posixOnly }, () => {
  const main = tmp('main');
  const markers = tmp('markers');
  const layouts: [string, string, string][] = [
    ['plain repository', main, 'bin'],
    ['worktree of the main checkout', path.join(main, 'wt'), '../bin'],
    ['submodule of its owner', path.join(main, 'libs', 'sub'), '../../bin'],
  ];
  fs.mkdirSync(path.join(main, '.git', 'worktrees'), { recursive: true });
  fs.writeFileSync(path.join(main, 'wt-placeholder'), '');
  fs.mkdirSync(path.join(main, 'wt'), { recursive: true });
  fs.writeFileSync(path.join(main, 'wt', '.git'), `gitdir: ${path.join(main, '.git', 'worktrees', 'wt')}\n`);
  fs.mkdirSync(path.join(main, 'libs', 'sub'), { recursive: true });
  fs.writeFileSync(path.join(main, 'libs', 'sub', '.git'), `gitdir: ${path.join(main, '.git', 'modules', 'libs', 'sub')}\n`);
  for (const tool of TOOLS) plant(path.join(main, 'bin'), tool, path.join(markers, tool));
  plant(path.join(main, 'wt', '..\\tools'), 'npm', path.join(markers, 'npm'));
  for (const [label, repo] of layouts) {
    const roots = untrustedRoots(repo);
    const pathEnv = [path.join(main, 'bin'), path.join(repo, '..\\tools'), '/nonexistent-trusted'].join(':');
    withPath(pathEnv, () => {
      for (const tool of TOOLS) {
        const res = runTool(tool, ['--version'], roots, { cwd: repo, timeout: 5000 });
        assert.ok(res.error, `${label}: ${tool} must not be found`);
      }
    });
    assert.deepEqual(fs.readdirSync(markers), [], `${label}: a planted program was started`);
  }
});

test('scanning a worktree never starts an npm planted in the main checkout', { skip: posixOnly }, () => {
  const main = tmp('mainscan');
  const markers = tmp('scanmarkers');
  plant(path.join(main, 'bin'), 'npm', path.join(markers, 'npm'));
  const wt = path.join(main, 'wt');
  fs.mkdirSync(path.join(main, '.git', 'worktrees'), { recursive: true });
  fs.mkdirSync(wt);
  fs.writeFileSync(path.join(wt, '.git'), `gitdir: ${path.join(main, '.git', 'worktrees', 'wt')}\n`);
  fs.writeFileSync(path.join(wt, 'package.json'), PACKAGE);
  fs.writeFileSync(path.join(wt, 'package-lock.json'), LOCK);
  const res = withPath([path.join(main, 'bin'), '/nonexistent-trusted'].join(':'), () => scan(wt, { audit: true, history: false }));
  assert.deepEqual(fs.readdirSync(markers), []);
  assert.match(res.scan.tools['npmAudit'] ?? '', /^failed: /);
});

function sourceFiles(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? sourceFiles(path.join(dir, e.name)) : e.name.endsWith('.ts') ? [path.join(dir, e.name)] : []));
}

test('nothing outside exec.ts starts a program or looks one up', () => {
  // `stanch gate` runs the project's own checks, so it has a runner of its own. It finds programs with exec.ts and starts nothing else.
  const runners = ['src/exec.ts', 'src/gate/session.ts'].map((file) => path.join(ROOT, file));
  const offenders = sourceFiles(path.join(ROOT, 'src')).filter((file) => !runners.includes(file))
    .filter((file) => /child_process|\bfindTool\b|\btrustedPath\b/.test(fs.readFileSync(file, 'utf8')));
  assert.deepEqual(offenders, []);
  const session = fs.readFileSync(path.join(ROOT, 'src/gate/session.ts'), 'utf8');
  assert.deepEqual(session.match(/\bspawn\w*\([^,]+|\bexec\w*\(|\bfork\(/g), ['spawn(program.file'], 'the gate starts only the program it located');
});

test('npm audit reads npm-shrinkwrap.json when both lockfiles exist, copies only it, and the other lockfile is not called covered', { skip: posixOnly }, () => {
  const repo = tmp('shrink');
  const trusted = tmp('shrinktools');
  const seen = path.join(tmp('shrinkseen'), 'cwd.txt');
  fs.writeFileSync(path.join(trusted, 'npm'), `#!/usr/bin/env node\nrequire('fs').writeFileSync(${JSON.stringify(seen)}, require('fs').readdirSync('.').sort().join('\\n'));\nconsole.log('{"vulnerabilities":{}}');\n`, { mode: 0o755 });
  fs.writeFileSync(path.join(repo, 'package.json'), PACKAGE);
  fs.writeFileSync(path.join(repo, 'package-lock.json'), LOCK);
  fs.writeFileSync(path.join(repo, 'npm-shrinkwrap.json'), LOCK);
  const res = withPath([trusted, '/usr/bin', '/bin'].join(':'), () => scan(repo, { audit: true, history: false }));
  const copied = fs.readFileSync(seen, 'utf8').split('\n');
  assert.ok(copied.includes('npm-shrinkwrap.json'));
  assert.ok(!copied.includes('package-lock.json'), 'the lockfile npm ignores must not be copied');
  assert.equal(res.scan.tools['npmAuditLockfile'], 'npm-shrinkwrap.json');
  const why = res.scan.notRun.filter((n: Raw) => n.check === 'config.dependency_advisory').map((n: Raw) => n.why).join('\n');
  assert.match(why, /package-lock\.json/, 'the package-lock.json npm did not audit is handed to osv-scanner, and reported when that cannot run');
});

function gitRepo(name: string): string {
  const repo = tmp(name);
  assert.equal(spawnSync('git', ['init', '-q'], { cwd: repo }).status, 0);
  return repo;
}

test('a .gitignore shipped by the repository cannot hide an untracked lockfile or source file', () => {
  const repo = gitRepo('ignored');
  fs.mkdirSync(path.join(repo, 'src'));
  fs.writeFileSync(path.join(repo, '.gitignore'), 'package-lock.json\nsrc/hidden.ts\n.env\n');
  fs.writeFileSync(path.join(repo, 'package.json'), PACKAGE);
  fs.writeFileSync(path.join(repo, 'package-lock.json'), LOCK);
  fs.writeFileSync(path.join(repo, 'src', 'hidden.ts'), 'export const x = 1;\n');
  fs.writeFileSync(path.join(repo, '.env'), 'A=1\n');
  const { paths, source } = inputPaths(repo);
  assert.equal(source, 'git');
  assert.ok(paths.includes('package-lock.json'));
  assert.ok(paths.includes('src/hidden.ts'));
  assert.ok(!paths.includes('.env'), 'an ignored file that is not a scan input stays out');
});

test('a dangling or linked lockfile is listed in git and in a plain folder, and reported not run', { skip: posixOnly }, () => {
  for (const repo of [gitRepo('dangling'), tmp('dangling-walk')]) {
    fs.writeFileSync(path.join(repo, 'package.json'), PACKAGE);
    fs.symlinkSync(path.join(repo, 'missing-target'), path.join(repo, 'package-lock.json'));
    assert.ok(inputPaths(repo).paths.includes('package-lock.json'));
    const res = scan(repo, { audit: true, history: false });
    assert.match(res.scan.tools['npmAudit'] ?? '', /^failed: /);
    assert.ok(res.scan.notRun.some((n: Raw) => n.check === 'config.dependency_advisory' && /link or not a plain file/.test(n.why)));
  }
});

test('a lockfile-only folder that is a link is not marked not applicable', { skip: posixOnly }, () => {
  const repo = tmp('lockonly');
  fs.symlinkSync(path.join(repo, 'nowhere'), path.join(repo, 'package-lock.json'));
  const res = scan(repo, { audit: true, history: false });
  assert.ok(!(res.scan.notApplicable ?? []).some((n: Raw) => n.check === 'config.dependency_advisory'));
});

test('the reference says osv-scanner and trivy run in a temporary folder with their configuration overridden', () => {
  const doc = fs.readFileSync(path.join(ROOT, 'docs', 'reference.md'), 'utf8');
  assert.doesNotMatch(doc, /still run in the project folder/);
  assert.match(doc, /temporary folder/);
});
