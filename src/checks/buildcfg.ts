import path from 'node:path';
import type { Ctx, Finding, SrcFile } from '../types.js';
import { isNonProductionPath, mk } from '../finding.js';
import { isPlaceholder } from '../secret.js';
import { matchLine } from './secrets.js';
import { DOCKERFILE, NEXT_CONFIG } from '../config.js';

import { readHostingHeaders } from './hosting.js';
import { ENV_FILE_ARGUMENT, REAL_SECRET_MIN_LENGTH, PUBLIC_ENV_NAME, CREDS_RE } from '../config.js';

const COMPOSE = /(^|\/)(?:docker-)?compose(?:\.[\w.-]+)?\.ya?ml$/i;

const HOSTING_CONFIG = /(^|\/)(?:vercel\.json|netlify\.toml)$/;

const SECURITY_HEADERS: ReadonlySet<string> = new Set(['x-frame-options', 'content-security-policy', 'strict-transport-security', 'x-content-type-options', 'referrer-policy', 'permissions-policy']);

const ALLOW_ORIGIN_HEADER = 'access-control-allow-origin';

const SHELL_COMMENT = /(^|\s)#.*$/;

const ENV_TEMPLATE_SUFFIX = /\.(example|sample|template)$/;

const COPY_ALL_SOURCES: readonly string[] = ['.', './', '*'];

const ROOT_USERS = /^(?:root|0)$/i;

const BUILDCFG_SECRET_NAME = /SECRET|PASSWORD|PASSWD|PRIVATE|SERVICE_?ROLE|API_?KEY|TOKEN|CREDENTIAL|_KEY$/i;

export const id = 'buildcfg';

/** Code lines with whole-line and trailing comments blanked. */
const withoutComments = (line: string): string => line.replace(/^\s*(?:\/\/|\*|\/\*).*$/, '').replace(/\s\/\/.*$/, '');

// A literal worth flagging: not empty, not a placeholder, not a reference to another variable.
function literalValue(value: string | undefined): string | null {
  const text = (value ?? '').trim().replace(/^['"]|['"]$/g, '');
  if (!text || isPlaceholder(text) || /^\$[{(]?\w/.test(text) || /^<.*>$/.test(text)) return null;
  return text;
}

function nextConfig(ctx: Ctx, file: SrcFile, out: Finding[]): void {
  file.lines.forEach((raw, index) => {
    const match = /\b(ignoreBuildErrors|ignoreDuringBuilds)\s*:\s*true\b/.exec(withoutComments(raw));
    if (!match) return;
    const isTypescript = match[1] === 'ignoreBuildErrors';
    out.push(mk(ctx, { check: 'config.next_ignore_errors', resource: `${isTypescript ? 'typescript' : 'eslint'}.${match[1] ?? ''}`, severity: 'medium', confidence: 'certain', file: file.rel, line: index + 1,
      title: isTypescript ? 'next.config tells the build to ignore TypeScript errors, so a broken build still ships' : 'next.config tells the build to skip lint errors, so lint failures still ship',
      evidence: raw, fix: isTypescript ? 'Remove ignoreBuildErrors and fix the type errors, so a failing type check stops the deploy.' : 'Remove ignoreDuringBuilds and fix the lint errors, or run lint as its own CI step that blocks the deploy.' }));
  });
}

// ---- Dockerfile

interface DockerState {
  stages: { line: number; user: string | null }[];
  stageNames: Set<string>;
  copyAllLine: number;
}

function imageFinding(ctx: Ctx, file: SrcFile, raw: string, index: number, image: string, tag: string | undefined): Finding {
  return mk(ctx, { check: 'config.docker_latest', resource: image, severity: 'low', confidence: 'certain', file: file.rel, line: index + 1,
    title: `Base image ${image} is not pinned to a version (${tag ? 'latest tag' : 'no tag'}), so a rebuild can pull a different image`, evidence: raw, fix: 'Pin the base image to a version tag, or better to a digest, and update it on purpose.' });
}

function fromInstruction(ctx: Ctx, file: SrcFile, state: DockerState, match: RegExpExecArray, raw: string, index: number, out: Finding[]): void {
  const image = match[1] ?? '';
  if (match[2]) state.stageNames.add(match[2].toLowerCase());
  state.stages.push({ line: index + 1, user: null });
  const at = image.indexOf('@');
  const tag = at < 0 ? /:([^/:]+)$/.exec(image)?.[1] : 'digest';
  const isPinned = image.toLowerCase() === 'scratch' || state.stageNames.has(image.toLowerCase()) || /\$\{?\w/.test(image) || at >= 0 || (tag && tag.toLowerCase() !== 'latest');
  if (!isPinned) out.push(imageFinding(ctx, file, raw, index, image, tag));
}

/** The NAME=value pairs an ARG or ENV instruction declares. */
function declaredPairs(keyword: string, rest: string): string[] {
  if (keyword === 'ARG') return [rest.trim()];
  if (!rest.includes('=')) return [rest.replace(/\s+/, '=')];
  return [...rest.matchAll(/(?<!\w)([A-Za-z_]\w*)=("[^"]*"|'[^']*'|\S*)/g)].map((pair) => `${pair[1] ?? ''}=${pair[2] ?? ''}`);
}

function bakedSecretFinding(ctx: Ctx, file: SrcFile, raw: string, index: number, keyword: string, name: string, literal: string | null): Finding {
  return mk(ctx, { check: 'config.docker_secret', resource: name, severity: 'high', confidence: literal ? 'certain' : 'likely', file: file.rel, line: index + 1,
    title: `Dockerfile ${keyword} ${name} bakes a secret into the image layers${literal ? ' with a literal value' : ' (build args stay in the image history)'}`, evidence: literal ? raw.replace(literal, '[value]') : raw,
    fix: 'Rotate the value if it was real. Pass secrets at run time from the platform, or use a BuildKit secret mount (RUN --mount=type=secret) so nothing is stored in a layer.' });
}

function argOrEnvInstruction(ctx: Ctx, file: SrcFile, match: RegExpExecArray, raw: string, index: number, out: Finding[]): void {
  const keyword = (match[1] ?? '').toUpperCase();
  for (const pair of declaredPairs(keyword, match[2] ?? '')) {
    const [name = '', ...valueParts] = pair.split('=');
    if (!BUILDCFG_SECRET_NAME.test(name) || PUBLIC_ENV_NAME.test(name)) continue;
    const literal = literalValue(valueParts.join('='));
    if (keyword === 'ENV' && !literal) continue;
    if (literal) {
      ctx.masker.register(literal, 'docker value');
      for (const hit of matchLine(literal)) ctx.masker.register(hit.value, hit.type);
    }
    out.push(bakedSecretFinding(ctx, file, raw, index, keyword, name, literal));
  }
}

function copyInstruction(ctx: Ctx, file: SrcFile, state: DockerState, match: RegExpExecArray, line: string, raw: string, index: number, out: Finding[]): void {
  const args = (match[1] ?? '').split(/\s+/);
  if (args.some((arg) => ENV_FILE_ARGUMENT.test(arg) && !ENV_TEMPLATE_SUFFIX.test(arg))) {
    out.push(mk(ctx, { check: 'config.docker_secret', resource: '.env', severity: 'high', confidence: 'certain', file: file.rel, line: index + 1,
      title: 'Dockerfile copies an .env file into the image, so its secrets ship in every layer', evidence: raw, fix: 'Do not copy .env files. Pass the values at run time and add .env to .dockerignore.' }));
  } else if (!/--from=/i.test(line) && args.length >= 2 && COPY_ALL_SOURCES.includes(args[0] ?? '') && state.copyAllLine < 0) state.copyAllLine = index;
}

function rootStageFinding(ctx: Ctx, file: SrcFile, stage: { line: number; user: string | null }): Finding {
  return mk(ctx, { check: 'config.docker_root', resource: file.rel, severity: 'medium', confidence: 'certain', file: file.rel, line: stage.line,
    title: `The final image stage runs as root${stage.user === null ? ' (no USER instruction)' : ''}, so a flaw in the app has full rights in the container`, evidence: file.lines[stage.line - 1] ?? '',
    fix: 'Add a USER instruction with a non-root user (for example USER node) before CMD.' });
}

function copyAllFinding(ctx: Ctx, file: SrcFile, copyAllLine: number): Finding | null {
  const dir = path.posix.dirname(file.rel);
  const ignoreFile = ctx.byRel.get(dir === '.' ? '.dockerignore' : `${dir}/.dockerignore`) ?? ctx.byRel.get('.dockerignore');
  const rules = (ignoreFile?.lines ?? []).map((line) => line.trim()).filter((line) => line && !line.startsWith('#'));
  const covers = (name: string): boolean => rules.some((rule) => {
    const target = rule.replace(/^\*\*\//, '').replace(/\/$/, '').replace(/\/\*\*$/, '');
    return target === name || (name === '.env' && /^\.env(\*|\.\*)$/.test(target));
  });
  const missing = ['.env', '.git'].filter((name) => !covers(name));
  if (!missing.length) return null;
  return mk(ctx, { check: 'config.docker_copy_all', resource: file.rel, severity: 'medium', confidence: 'certain', file: file.rel, line: copyAllLine + 1,
    title: `COPY . copies the whole build context and ${ignoreFile ? `.dockerignore does not exclude ${missing.join(' or ')}` : 'there is no .dockerignore'}, so secrets and history can end up in the image`, evidence: file.lines[copyAllLine] ?? '',
    fix: 'Add a .dockerignore that lists .env, .env.*, .git and node_modules, or copy only the folders the build needs.' });
}

function dockerfile(ctx: Ctx, file: SrcFile, out: Finding[]): void {
  const state: DockerState = { stages: [], stageNames: new Set(), copyAllLine: -1 };
  file.lines.forEach((raw, index) => {
    const line = raw.replace(SHELL_COMMENT, '').trim();
    if (!line) return;
    const from = /^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i.exec(line);
    if (from) { fromInstruction(ctx, file, state, from, raw, index, out); return; }
    const user = /^USER\s+(\S+)/i.exec(line);
    const stage = state.stages[state.stages.length - 1];
    if (user && stage) { stage.user = (user[1] ?? '').split(':')[0] ?? null; return; }
    const declaration = /^(ARG|ENV)\s+(.*)$/i.exec(line);
    if (declaration) { argOrEnvInstruction(ctx, file, declaration, raw, index, out); return; }
    const copy = /^(?:COPY|ADD)\s+(?:--\S+\s+)*(.+)$/i.exec(line);
    if (copy) copyInstruction(ctx, file, state, copy, line, raw, index, out);
  });
  const last = state.stages[state.stages.length - 1];
  if (last && (last.user === null || ROOT_USERS.test(last.user))) out.push(rootStageFinding(ctx, file, last));
  if (state.copyAllLine >= 0) {
    const finding = copyAllFinding(ctx, file, state.copyAllLine);
    if (finding) out.push(finding);
  }
}

// ---- compose

const DB_PASSWORD_NAME = /(?:POSTGRES|MYSQL|MARIADB|MONGO(?:DB)?|REDIS|MSSQL|DB|DATABASE)[A-Z0-9_]*(?:PASSWORD|PASSWD|PASS)\b/i;
const DB_PORTS: ReadonlySet<string> = new Set(['5432', '3306', '27017', '6379', '1433']);
const LOOPBACK_HOST = /^(?:127\.\d+\.\d+\.\d+|localhost|\[?::1\]?)$/i;

/** Whether a database port is published on every interface: a short mapping without a loopback host, or a long one without host_ip. */
function databasePublishedOnAllInterfaces(lines: readonly string[]): boolean {
  return lines.some((raw, i) => {
    const entry = /^\s*-\s*['"]?([\w.:[\]/]+)['"]?\s*(?:#.*)?$/.exec(raw)?.[1];
    if (entry !== undefined && ((/\d/.test(entry) && entry.includes(':')) || /^\d+(?:\/\w+)?$/.test(entry))) {
      const parts = entry.replace(/\/(?:tcp|udp)$/, '').split(':');
      const container = parts[parts.length - 1] ?? '';
      if (DB_PORTS.has(container) && !(parts.length === 3 && LOOPBACK_HOST.test(parts[0] ?? ''))) return true;
    }
    const target = /^\s*(?:-\s*)?target:\s*(\d+)/.exec(raw)?.[1];
    return target !== undefined && DB_PORTS.has(target) && !lines.slice(Math.max(0, i - 4), i + 5).some((l) => /host_ip:\s*['"]?(?:127\.|localhost|::1)/i.test(l));
  });
}

function compose(ctx: Ctx, file: SrcFile, out: Finding[]): void {
  file.lines.forEach((raw, index) => {
    const match = /^\s*(?:-\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|:\s)\s*(.*?)\s*$/.exec(raw.replace(SHELL_COMMENT, ''));
    if (!match) return;
    const name = match[1] ?? '';
    if (!BUILDCFG_SECRET_NAME.test(name) || PUBLIC_ENV_NAME.test(name)) return;
    const literal = literalValue(match[2]);
    if (!literal || /^(?:true|false|\d+)$/i.test(literal)) return;
    ctx.masker.register(literal, 'compose value');
    const looksReal = matchLine(literal).some((hit) => hit.kind !== 'test') || (literal.length >= REAL_SECRET_MIN_LENGTH && /\d/.test(literal) && /[A-Za-z]/.test(literal));
    // A weak default database password is at most low when the database port is bound to loopback or not published at all.
    const isLocalDatabase = !looksReal && DB_PASSWORD_NAME.test(name) && !databasePublishedOnAllInterfaces(file.lines);
    out.push(mk(ctx, { check: 'config.compose_secret', resource: name, severity: looksReal ? 'high' : isLocalDatabase || (isNonProductionPath(file.rel) && !DB_PASSWORD_NAME.test(name)) ? 'low' : 'medium', confidence: looksReal ? 'likely' : 'certain', file: file.rel, line: index + 1,
      title: `Compose file sets ${name} inline, so the secret sits in the repository`, evidence: raw.replace(literal, '[value]'),
      fix: 'Reference an environment variable (${NAME}) or an env_file that is not committed, and rotate the value if it was real.' }));
  });
}

// ---- hosting headers

type HeaderProblem = 'cors' | 'remove';

function headerFinding(ctx: Ctx, file: SrcFile, line: number, name: string, problem: HeaderProblem): Finding {
  return mk(ctx, { check: 'config.hosting_headers', resource: `${file.rel}:${name}`, severity: 'medium', confidence: 'certain', file: file.rel, line: line + 1,
    title: problem === 'cors' ? `${path.basename(file.rel)} sets Access-Control-Allow-Origin to *, so any site can call these routes from a browser` : `${path.basename(file.rel)} removes the ${name} security header`,
    evidence: file.lines[line] ?? '', fix: problem === 'cors' ? 'Allow a fixed list of trusted origins instead of *.' : `Set ${name} to a real value instead of emptying it.` });
}

function headerProblem(name: string, value: string): HeaderProblem | null {
  const lower = name.toLowerCase();
  const text = value.trim();
  if (lower === ALLOW_ORIGIN_HEADER && text === '*') return 'cors';
  return SECURITY_HEADERS.has(lower) && (text === '' || /^(?:none|off|unset)$/i.test(text)) ? 'remove' : null;
}

function vercelHeaders(ctx: Ctx, file: SrcFile): Finding[] {
  const out: Finding[] = [];
  for (const group of readHostingHeaders(file.text)) {
    for (const header of group.headers) {
      const problem = headerProblem(header.key, header.value);
      if (!problem) continue;
      const index = file.lines.findIndex((line) => line.includes(`"${header.key}"`));
      out.push(headerFinding(ctx, file, Math.max(index, 0), header.key, problem));
    }
  }
  return out;
}

function netlifyHeaders(ctx: Ctx, file: SrcFile): Finding[] {
  const out: Finding[] = [];
  let inValues = false;
  file.lines.forEach((raw, index) => {
    const line = raw.replace(SHELL_COMMENT, '').trim();
    if (line.startsWith('[')) { inValues = line.startsWith('[headers.values]'); return; }
    const header = inValues ? /^["']?([A-Za-z][\w-]*)["']?\s*=\s*(.*)$/.exec(line) : null;
    if (!header) return;
    const problem = headerProblem(header[1] ?? '', (header[2] ?? '').replace(/^["']|["']$/g, ''));
    if (problem) out.push(headerFinding(ctx, file, index, header[1] ?? '', problem));
  });
  return out;
}

export function run(ctx: Ctx): Finding[] {
  const out: Finding[] = [];
  for (const file of ctx.files) {
    if (NEXT_CONFIG.test(file.rel)) nextConfig(ctx, file, out);
    else if (DOCKERFILE.test(file.rel)) dockerfile(ctx, file, out);
    else if (COMPOSE.test(file.rel)) compose(ctx, file, out);
    else if (HOSTING_CONFIG.test(file.rel) && !CREDS_RE.some((pattern) => pattern.test(file.text))) out.push(...(file.rel.endsWith('vercel.json') ? vercelHeaders(ctx, file) : netlifyHeaders(ctx, file)));
  }
  return out;
}
