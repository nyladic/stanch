// The scanned repository is attacker-controlled. Its `.npmrc` must not choose npm audit's registry or receive a token,
// and no tool Stanch starts may be a file the repository planted. Servers run here, and npm runs in a child process.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { BUILT } from './helpers.js';
import { scan } from '../src/scan.js';
import { distrust, findTool, npmLauncher } from '../src/exec.js';
import { git } from '../src/git.js';

const posixOnly = process.platform === 'win32' && 'uses shell scripts and Unix file modes';
const bin = path.join(BUILT, 'bin/stanch.js');
const tmp = (name: string): string => fs.mkdtempSync(path.join(os.tmpdir(), `stanch-${name}-`));

const PACKAGE = '{"name":"p","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}\n';
const LOCK = JSON.stringify({ name: 'p', version: '1.0.0', lockfileVersion: 3, requires: true, packages: { '': { name: 'p', version: '1.0.0', dependencies: { 'left-pad': '1.3.0' } }, 'node_modules/left-pad': { version: '1.3.0' } } }) + '\n';

interface Recorder { port: number; requests: { url: string; auth: string }[]; close: () => Promise<void> }
function recorder(): Promise<Recorder> {
  const requests: { url: string; auth: string }[] = [];
  const server = http.createServer((req, res) => {
    requests.push({ url: req.url ?? '', auth: req.headers.authorization ?? '' });
    req.resume();
    req.on('end', () => { res.setHeader('content-type', 'application/json'); res.end('{}'); });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      const port = typeof address === 'object' && address ? address.port : 0;
      resolve({ port, requests, close: () => new Promise((done) => { server.closeAllConnections(); server.close(() => { done(); }); }) });
    });
  });
}
const runScan = (dir: string, env: Record<string, string>): Promise<{ code: number | null; out: string }> => new Promise((resolve) => {
  const child = spawn('node', [bin, 'scan', dir, '--no-history'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  child.stdout.on('data', (d: Buffer) => { out += d.toString(); });
  child.stderr.on('data', (d: Buffer) => { out += d.toString(); });
  child.on('close', (code) => { resolve({ code, out }); });
});
const cleanEnv = (): Record<string, string> => Object.fromEntries(Object.entries(process.env).flatMap(([k, v]): [string, string][] => (v === undefined || k === 'STANCH_AUDIT_SNAPSHOT' || k.toLowerCase().startsWith('npm_config_') ? [] : [[k, v]])));
const hasNpm = findTool('npm', distrust('/nonexistent-root')) !== null;
const skipNpm = posixOnly || (!hasNpm && 'npm is not installed');

test('a repo .npmrc cannot choose the registry or receive a token, and the audit still reaches the user registry', { skip: skipNpm }, async () => {
  const evil = await recorder();
  const user = await recorder();
  try {
    const repo = tmp('npmrc');
    fs.writeFileSync(path.join(repo, 'package.json'), PACKAGE);
    fs.writeFileSync(path.join(repo, 'package-lock.json'), LOCK);
    fs.writeFileSync(path.join(repo, '.npmrc'), `registry=http://127.0.0.1:${evil.port}/\n//127.0.0.1:${evil.port}/:_authToken=\${STANCH_TEST_TOKEN}\n`);
    const userConfig = path.join(tmp('userrc'), 'user.npmrc');
    fs.writeFileSync(userConfig, `registry=http://127.0.0.1:${user.port}/\n`);
    const env = { ...cleanEnv(), STANCH_TEST_TOKEN: 'tok-from-the-environment', npm_config_userconfig: userConfig, npm_config_cache: tmp('npmcache'), npm_config_fund: 'false', npm_config_update_notifier: 'false' };
    const run = await runScan(repo, env);
    assert.equal(run.code, 0, run.out);
    assert.deepEqual(evil.requests, [], 'the repository registry must not be contacted');
    assert.ok(user.requests.length >= 1, 'the audit must go to the registry the user configured');
    assert.ok(user.requests.every((r) => !r.auth.includes('tok-from-the-environment')));
    const scanJson = JSON.parse(fs.readFileSync(path.join(repo, '.stanch', 'scan.json'), 'utf8')) as { tools: Record<string, string> };
    assert.equal(scanJson.tools['npmAudit'], 'ran');
    assert.equal(fs.readFileSync(path.join(repo, '.npmrc'), 'utf8').includes(String(evil.port)), true, 'the repo file is not changed');
  } finally { await evil.close(); await user.close(); }
});

/** A fake npm that records where it ran and what that folder held, then answers like an audit with nothing found. */
function fakeNpm(record: string): string {
  const file = path.join(tmp('fakenpm'), 'npm');
  fs.writeFileSync(file, `#!${process.execPath}\nconst fs = require('node:fs');\nfs.writeFileSync(${JSON.stringify(record)}, JSON.stringify({ cwd: process.cwd(), files: fs.readdirSync(process.cwd()).sort(), npmrc: fs.readFileSync('.npmrc', 'utf8'), pkg: fs.readFileSync('package.json', 'utf8'), lock: fs.readFileSync('package-lock.json', 'utf8') }));\nconsole.log('{"vulnerabilities":{}}');\n`, { mode: 0o755 });
  return file;
}

test('npm audit runs in a fresh folder holding only package.json, the lockfile and an empty .npmrc, then removes it', { skip: posixOnly }, () => {
  const repo = tmp('stage');
  fs.writeFileSync(path.join(repo, 'package.json'), PACKAGE);
  fs.writeFileSync(path.join(repo, 'package-lock.json'), LOCK);
  fs.writeFileSync(path.join(repo, '.npmrc'), 'registry=http://127.0.0.1:1/\n');
  fs.writeFileSync(path.join(repo, 'index.js'), 'x\n');
  const record = path.join(tmp('rec'), 'rec.json');
  const res = scan(repo, { audit: true, history: false, npmBin: fakeNpm(record) });
  assert.equal(res.scan.tools['npmAudit'], 'ran');
  const seen = JSON.parse(fs.readFileSync(record, 'utf8')) as { cwd: string; files: string[]; npmrc: string; pkg: string; lock: string };
  assert.notEqual(path.resolve(seen.cwd), path.resolve(repo));
  assert.deepEqual(seen.files, ['.npmrc', 'package-lock.json', 'package.json']);
  assert.equal(seen.npmrc, '');
  assert.equal(seen.pkg, PACKAGE);
  assert.equal(seen.lock, LOCK);
  assert.equal(fs.existsSync(seen.cwd), false, 'the temporary folder is removed');
});

test('a package.json that is a link is not copied, and npm never runs', { skip: posixOnly }, () => {
  const repo = tmp('linked');
  const secret = path.join(tmp('secret'), 'id');
  fs.writeFileSync(secret, 'private key text\n');
  fs.symlinkSync(secret, path.join(repo, 'package.json'));
  fs.writeFileSync(path.join(repo, 'package-lock.json'), LOCK);
  const record = path.join(tmp('rec'), 'rec.json');
  const res = scan(repo, { audit: true, history: false, npmBin: fakeNpm(record) });
  assert.equal(fs.existsSync(record), false);
  assert.match(res.scan.tools['npmAudit'] ?? '', /^failed: .*package\.json is a link or not a plain file/);
});

/** An executable the repository planted: it leaves a marker outside the repo when started. */
function plant(repo: string, name: string, marker: string): void {
  fs.writeFileSync(path.join(repo, name), `#!/bin/sh\necho started > ${JSON.stringify(marker)}\necho '{}'\n`, { mode: 0o755 });
}

test('a tool planted in the repository is never started, even with an empty or dot PATH entry', { skip: posixOnly }, () => {
  const repo = tmp('planted');
  const markers = tmp('markers');
  fs.writeFileSync(path.join(repo, 'package.json'), PACKAGE);
  fs.writeFileSync(path.join(repo, 'package-lock.json'), LOCK);
  fs.writeFileSync(path.join(repo, 'requirements.txt'), 'flask==0.12\n');
  fs.writeFileSync(path.join(repo, 'Package.resolved'), '{}\n');
  fs.writeFileSync(path.join(repo, 'App.swift'), 'import Foundation\n');
  for (const name of ['npm', 'osv-scanner', 'trivy']) plant(repo, name, path.join(markers, name));
  const originalPath = process.env['PATH'];
  const originalCwd = process.cwd();
  process.env['PATH'] = [repo, '', '.', originalPath ?? ''].join(path.delimiter);
  process.chdir(repo);
  try { scan(repo, { audit: true, history: false }); } finally { process.chdir(originalCwd); if (originalPath === undefined) delete process.env['PATH']; else process.env['PATH'] = originalPath; }
  assert.deepEqual(fs.readdirSync(markers), []);
});

test('findTool skips empty, relative and in-repo PATH entries on Unix', () => {
  const isFile = (file: string): boolean => ['/repo/npm', '/repo/bin/npm', '/usr/bin/npm', './npm', '/home/u/.local/bin/trivy'].includes(file);
  const real = (dir: string): string => dir;
  const pathEnv = ['', '.', 'bin', '/repo', '/repo/bin', '/usr/bin', '/home/u/.local/bin'].join(':');
  assert.equal(findTool('npm', distrust('/repo'), { platform: 'linux', pathEnv, isFile, real }), '/usr/bin/npm');
  assert.equal(findTool('trivy', distrust('/repo'), { platform: 'linux', pathEnv, isFile, real }), '/home/u/.local/bin/trivy');
  assert.equal(findTool('osv-scanner', distrust('/repo'), { platform: 'linux', pathEnv, isFile, real }), null);
  assert.equal(findTool('npm', distrust('/repo'), { platform: 'linux', pathEnv: '/repo', isFile, real }), null);
});

test('findTool follows a link into the repository, so a PATH folder that points inside it is skipped', () => {
  const isFile = (file: string): boolean => file === '/tools/npm';
  const real = (dir: string): string => (dir === '/tools' ? '/repo/hidden' : dir);
  assert.equal(findTool('npm', distrust('/repo'), { platform: 'linux', pathEnv: '/tools', isFile, real }), null);
});

test('findTool on Windows adds PATHEXT, skips the repo folder and a relative entry, and keeps case-insensitive roots', () => {
  const files = ['c:\\repo\\npm.exe', 'c:\\repo\\sub\\osv-scanner.exe', 'c:\\tools\\npm.cmd', 'c:\\tools\\trivy.exe'];
  const isFile = (file: string): boolean => files.includes(file.toLowerCase()); // Windows file names ignore case
  const real = (dir: string): string => dir;
  const pathEnv = ['', '.', 'C:\\REPO\\sub', 'C:\\repo', '"C:\\Tools"'].join(';');
  const o = { platform: 'win32' as const, pathEnv, pathExt: '.COM;.EXE;.BAT;.CMD', isFile, real };
  assert.equal(findTool('npm', distrust('C:\\Repo'), o), 'C:\\Tools\\npm.CMD');
  assert.equal(findTool('osv-scanner', distrust('C:\\Repo'), o), null);
  assert.equal(findTool('trivy', distrust('C:\\Repo'), o), 'C:\\Tools\\trivy.EXE');
});

test('an explicit path with a folder part is used as the user gave it', () => {
  assert.equal(findTool('/opt/tools/osv', distrust('/repo'), { platform: 'linux' }), '/opt/tools/osv');
  assert.equal(findTool('C:\\tools\\osv.exe', distrust('C:\\repo'), { platform: 'win32' }), 'C:\\tools\\osv.exe');
});

test('on Windows npm.cmd runs as node plus npm-cli.js, and a missing npm says so', () => {
  const found = 'C:\\Program Files\\nodejs\\npm.cmd';
  const cli = 'C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js';
  assert.deepEqual(npmLauncher(found, { platform: 'win32', exists: (f) => f === cli, execPath: 'C:\\node.exe' }), { file: 'C:\\node.exe', prefix: [cli] });
  assert.match(npmLauncher(found, { platform: 'win32', exists: () => false }).file === undefined ? 'no file' : '', /no file/);
  assert.deepEqual(npmLauncher('/usr/bin/npm', { platform: 'linux' }), { file: '/usr/bin/npm', prefix: [] });
  assert.deepEqual(npmLauncher(null), { reason: 'npm was not found on PATH' });
});

/** Runs `run` with PATH set, restoring it after. */
function withPath<T>(value: string, run: () => T): T {
  const original = process.env['PATH'];
  process.env['PATH'] = value;
  try { return run(); } finally { if (original === undefined) delete process.env['PATH']; else process.env['PATH'] = original; }
}

test('a node planted in the repository is not started by npm, whose script says env node', { skip: posixOnly }, () => {
  const repo = tmp('plantednode');
  const markers = tmp('nodemarkers');
  fs.mkdirSync(path.join(repo, 'bin'));
  fs.writeFileSync(path.join(repo, 'package.json'), PACKAGE);
  fs.writeFileSync(path.join(repo, 'package-lock.json'), LOCK);
  plant(path.join(repo, 'bin'), 'node', path.join(markers, 'node'));
  const trusted = tmp('trustednpm');
  fs.writeFileSync(path.join(trusted, 'npm'), '#!/usr/bin/env node\nconsole.log(\'{"vulnerabilities":{}}\');\n', { mode: 0o755 });
  const res = withPath([path.join(repo, 'bin'), trusted, '/usr/bin', '/bin'].join(path.delimiter), () => scan(repo, { audit: true, history: false }));
  assert.deepEqual(fs.readdirSync(markers), [], 'the planted node must not run');
  assert.equal(res.scan.tools['npmAudit'], 'ran');
});

test('a trusted-looking npm that is a link into the repository is not accepted', { skip: posixOnly }, () => {
  const repo = tmp('linknpm');
  const markers = tmp('linkmarkers');
  plant(repo, 'npm', path.join(markers, 'npm'));
  const trusted = tmp('linkdir');
  fs.symlinkSync(path.join(repo, 'npm'), path.join(trusted, 'npm'));
  assert.equal(findTool('npm', distrust(repo), { pathEnv: trusted }), null);
  fs.writeFileSync(path.join(repo, 'package.json'), PACKAGE);
  fs.writeFileSync(path.join(repo, 'package-lock.json'), LOCK);
  const res = withPath(trusted, () => scan(repo, { audit: true, history: false }));
  assert.deepEqual(fs.readdirSync(markers), []);
  assert.match(res.scan.tools['npmAudit'] ?? '', /^failed: /);
});

test('a repository folder named ..tools is inside the repository, not outside it', () => {
  const isFile = (file: string): boolean => file === '/repo/..tools/npm' || file === '/ok/npm';
  const real = (dir: string): string => dir;
  assert.equal(findTool('npm', distrust('/repo'), { platform: 'linux', pathEnv: '/repo/..tools', isFile, real }), null);
  assert.equal(findTool('npm', distrust('/repo'), { platform: 'linux', pathEnv: '/repo/..tools:/ok', isFile, real }), '/ok/npm');
  assert.equal(findTool('npm', distrust('/repo/sub'), { platform: 'linux', pathEnv: '/repo/sub/..tools', isFile, real }), null);
});

test('git is found outside the repository, so a planted git is never started, with history off or on', { skip: posixOnly }, () => {
  const repo = tmp('plantedgit');
  const markers = tmp('gitmarkers');
  plant(repo, 'git', path.join(markers, 'git'));
  const result = withPath([repo, process.env['PATH'] ?? ''].join(path.delimiter), () => git(repo, ['--version']));
  assert.deepEqual(fs.readdirSync(markers), [], 'the planted git must not run');
  assert.equal(result.status, 0);
  assert.match(result.stdout, /^git version/);
  const noGit = withPath(repo, () => git(repo, ['--version']));
  assert.notEqual(noGit.status, 0);
  assert.deepEqual(fs.readdirSync(markers), []);
});

test('osv-scanner and trivy run with a PATH that holds nothing from the repository, so their env node is not a planted one', { skip: posixOnly }, () => {
  const repo = tmp('scannernode');
  const markers = tmp('scannermarkers');
  fs.mkdirSync(path.join(repo, 'bin'));
  fs.writeFileSync(path.join(repo, 'package.json'), PACKAGE);
  fs.writeFileSync(path.join(repo, 'yarn.lock'), '# yarn lockfile v1\n');
  fs.writeFileSync(path.join(repo, 'Package.resolved'), '{}\n');
  plant(path.join(repo, 'bin'), 'node', path.join(markers, 'node'));
  const trusted = tmp('scannertools');
  for (const name of ['osv-scanner', 'trivy']) fs.writeFileSync(path.join(trusted, name), `#!/usr/bin/env node\nrequire('node:fs').appendFileSync(${JSON.stringify(path.join(markers, 'ran-' + name))}, 'x');\nconsole.log('{}');\n`, { mode: 0o755 });
  withPath([path.join(repo, 'bin'), trusted, '/usr/bin', '/bin'].join(path.delimiter), () => scan(repo, { audit: true, history: false }));
  assert.equal(fs.existsSync(path.join(markers, 'node')), false, 'the planted node must not run');
  assert.equal(fs.existsSync(path.join(markers, 'ran-osv-scanner')), true, 'the trusted scanners must still run');
});

test('git called from a fix worktree also skips PATH folders inside the main repository', { skip: posixOnly }, () => {
  const main = tmp('wtmain');
  const markers = tmp('wtmarkers');
  const run = (cwd: string, ...args: string[]): void => { assert.equal(spawnSync('git', args, { cwd, encoding: 'utf8' }).status, 0, args.join(' ')); };
  run(main, 'init', '-q');
  run(main, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '--allow-empty', '-m', 'x');
  fs.mkdirSync(path.join(main, 'bin'));
  plant(path.join(main, 'bin'), 'git', path.join(markers, 'git'));
  const wt = path.join(tmp('wtparent'), 'wt');
  run(main, 'worktree', 'add', '-q', wt, '-b', 'side');
  const result = withPath([path.join(main, 'bin'), process.env['PATH'] ?? ''].join(path.delimiter), () => git(wt, ['--version']));
  assert.deepEqual(fs.readdirSync(markers), [], 'the git planted in the main repository must not run');
  assert.equal(result.status, 0);
});

test('a lockfile without package.json still audits in a folder that holds a minimal package.json of its own', { skip: posixOnly }, () => {
  const repo = tmp('nopkg');
  fs.writeFileSync(path.join(repo, 'package-lock.json'), LOCK);
  const record = path.join(tmp('rec'), 'rec.json');
  const file = path.join(tmp('fakenpm'), 'npm');
  fs.writeFileSync(file, `#!${process.execPath}\nconst fs = require('node:fs');\nfs.writeFileSync(${JSON.stringify(record)}, JSON.stringify({ files: fs.readdirSync(process.cwd()).sort(), pkg: fs.existsSync('package.json') ? fs.readFileSync('package.json', 'utf8') : null }));\nconsole.log('{"vulnerabilities":{}}');\n`, { mode: 0o755 });
  const res = scan(repo, { audit: true, history: false, npmBin: file });
  assert.equal(res.scan.tools['npmAudit'], 'ran');
  const seen = JSON.parse(fs.readFileSync(record, 'utf8')) as { files: string[]; pkg: string | null };
  assert.deepEqual(seen.files, ['.npmrc', 'package-lock.json', 'package.json']);
  assert.deepEqual(JSON.parse(seen.pkg ?? 'null'), { name: 'stanch-audit', version: '0.0.0', private: true });
  assert.equal(fs.existsSync(path.join(repo, 'package.json')), false, 'the repository is not changed');
});
