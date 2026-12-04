// What nginx configuration and the Dockerfiles that feed it expose: the served root, dotfiles, directory listings.
import type { Ctx, Finding, SrcFile } from '../types.js';
import { mk } from '../finding.js';
import { extOf } from '../context.js';
import { withoutCommentLine } from './hosting.js';
import { DOCKERFILE } from '../config.js';

const NGINX_EXTENSIONS = /^(?:|conf|template|nginx|vhost|site)$/;

const SERVER_BLOCK = /\bserver\s*\{/;

const SERVER_DIRECTIVES = /\b(?:listen|root|location|proxy_pass)\b/;

const LOCATION_LINE = /\blocation\s+((?:[~^=]\*?|\^~)\s+)?(\S+)\s*\{/;

const DOTFILE_LOCATION = [/^~\*?\s*\/?\\\./, /^~\*?\s*\/\\\./] as const;

const STAGE_START = /^[ \t]*FROM\s/im;

const WORKDIR_LINE = /^\s*WORKDIR\s+(\S+)/i;

const COPY_REPO_LINE = /^\s*(?:COPY|ADD)\s+(?:--\S+\s+)*\.\/?\s+(\S+)/i;

const ROOT_DIRECTIVE = /^(?:root|alias)\s+["']?([^"';\s]+)/i;

export const isNginx = (file: SrcFile): boolean => NGINX_EXTENSIONS.test(extOf(file.rel)) && SERVER_BLOCK.test(file.text) && SERVER_DIRECTIVES.test(file.text);

/** Directives with their enclosing location path (null at server level). */
export interface NginxBlock { path: string | null; directives: { text: string; line: number }[] }

export function nginxBlocks(file: SrcFile): NginxBlock[] {
  const top: NginxBlock = { path: null, directives: [] };
  const blocks: NginxBlock[] = [top];
  const open: (NginxBlock | null)[] = [];
  file.lines.forEach((raw, index) => {
    const line = withoutCommentLine(raw).replace(/#.*$/, '');
    const location = LOCATION_LINE.exec(line);
    if (location) {
      const block: NginxBlock = { path: `${(location[1] ?? '').trim()} ${location[2] ?? ''}`.trim(), directives: [] };
      blocks.push(block);
      open.push(block);
    } else if (line.includes('{')) open.push(null);
    const current = [...open].reverse().find((block) => block !== null) ?? top;
    for (const directive of line.replace(/[{}]/g, ';').split(';')) {
      if (directive.trim()) current.directives.push({ text: directive.trim(), line: index + 1 });
    }
    for (let closed = line.split('}').length - 1; closed > 0; closed--) open.pop();
  });
  return blocks;
}

const joinPath = (workdir: string, target: string): string => (target.startsWith('/') ? target : `${workdir.replace(/\/$/, '')}/${target}`);

/** Directories a final-stage Dockerfile fills with the whole repository (COPY . dest). */
function repoDirs(ctx: Ctx): Set<string> {
  const dirs = new Set<string>();
  for (const file of ctx.files) {
    if (!DOCKERFILE.test(file.rel)) continue;
    const stage = file.text.split(STAGE_START).pop() ?? '';
    let workdir = '/';
    for (const raw of stage.split('\n')) {
      const workdirLine = WORKDIR_LINE.exec(raw);
      if (workdirLine) workdir = joinPath(workdir, workdirLine[1] ?? '');
      const copy = COPY_REPO_LINE.exec(raw);
      if (!copy || /--from/i.test(raw)) continue;
      const target = copy[1] ?? '';
      const destination = target === '.' || target === './' ? workdir : joinPath(workdir, target);
      dirs.add(destination.replace(/\/+$/, '') || '/');
    }
  }
  return dirs;
}

interface NginxExposure {
  root: { line: number; path: string } | null;
  dotfiles: { line: number; why: string } | null;
  dotfilesDenied: boolean;
}

const isDotfileLocation = (path: string | null): boolean => path !== null && DOTFILE_LOCATION.some((pattern) => pattern.test(path));

function exposureOf(file: SrcFile, repo: ReadonlySet<string>): NginxExposure {
  const exposure: NginxExposure = { root: null, dotfiles: null, dotfilesDenied: false };
  for (const block of nginxBlocks(file)) {
    const isDotLocation = isDotfileLocation(block.path);
    for (const directive of block.directives) {
      const root = ROOT_DIRECTIVE.exec(directive.text);
      if (root) {
        const served = (root[1] ?? '').replace(/\/+$/, '') || '/';
        if (!exposure.root && (served === '/' || served === '.' || repo.has(served))) exposure.root = { line: directive.line, path: root[1] ?? '' };
      }
      if (/^autoindex\s+on\b/i.test(directive.text) && !exposure.dotfiles) {
        exposure.dotfiles = { line: directive.line, why: 'directory listing (autoindex on) shows every file in the folder, hidden ones included' };
      }
      if (isDotLocation && /^allow\s+all\b/i.test(directive.text) && !exposure.dotfiles) exposure.dotfiles = { line: directive.line, why: 'a location for dotfiles allows everyone' };
      if (isDotLocation && /^(?:deny\s+all|return\s+4\d\d)\b/i.test(directive.text)) exposure.dotfilesDenied = true;
    }
  }
  return exposure;
}

function rootFinding(ctx: Ctx, file: SrcFile, root: { line: number; path: string }, dotfilesDenied: boolean): Finding {
  const servesWholeRoot = root.path === '/' || root.path === '.';
  return mk(ctx, { check: 'deploy.nginx_root_repo', resource: file.rel, severity: 'high', confidence: 'likely', file: file.rel, line: root.line,
    title: `nginx serves ${servesWholeRoot ? 'the filesystem or project root' : `${root.path}, which the Dockerfile fills with the whole repository`}${dotfilesDenied ? '' : ' and nothing blocks dotfiles such as .env or .git'}`,
    evidence: file.lines[root.line - 1] ?? '',
    fix: 'Serve only the build output folder (for example dist), copy only that folder into the image, and deny requests to paths that start with a dot.' });
}

function dotfilesFinding(ctx: Ctx, file: SrcFile, dotfiles: { line: number; why: string }): Finding {
  return mk(ctx, { check: 'deploy.nginx_dotfiles', resource: file.rel, severity: 'medium', confidence: 'likely', file: file.rel, line: dotfiles.line,
    title: `nginx may expose hidden files: ${dotfiles.why}`, evidence: file.lines[dotfiles.line - 1] ?? '', fix: 'Turn autoindex off and add location ~ /\\. { deny all; } (allow only /.well-known).' });
}

export function nginxFindings(ctx: Ctx): Finding[] {
  const out: Finding[] = [];
  const repo = repoDirs(ctx);
  for (const file of ctx.files) {
    if (!isNginx(file)) continue;
    const exposure = exposureOf(file, repo);
    if (exposure.root) out.push(rootFinding(ctx, file, exposure.root, exposure.dotfilesDenied));
    if (exposure.dotfiles) out.push(dotfilesFinding(ctx, file, exposure.dotfiles));
  }
  return out;
}
