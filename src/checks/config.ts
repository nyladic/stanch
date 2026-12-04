import type { Ctx, Finding, SrcFile } from '../types.js';
import { mk, isTestPath, isExampleFile, lineOf } from '../finding.js';
import { isCode } from '../context.js';
import { advisories } from './deps.js';
import { corsAnyOrigin } from './cors.js';
import { supabaseAuth } from './config-supabase.js';
import { CREDS_RE } from '../config.js';
import { NEXT_CONFIG } from '../config.js';

const ANY_ORIGIN = [/Access-Control-Allow-Origin['"]?\s*[:,)]\s*['"]\*['"]/i, /Access-Control-Allow-Origin['"]\s*,\s*value\s*:\s*['"]\*['"]/i, /\borigin\s*:\s*(?:['"]\*['"]|true\b)/, /allow_origins\s*=\s*\[\s*['"]\*['"]/];

const REFLECT = [/Access-Control-Allow-Origin['"]?\s*[:,)]\s*(?!['"`])\S/i, /\borigin\s*:\s*true\b/, /allow_origin_regex/];

// an Allow-Origin set from a variable only counts as reflected when the file reads the request's Origin header
const READS_ORIGIN = /headers(?:\.get\(|\.|\[)\s*['"]?origin/i;

const USER_DATA = /getUser|getSession|getServerSession|\bauth\(|session|cookies\(|\.select\(/;

const CORS_CONFIG_FILE = /\.(json|ya?ml|conf|toml)$/;

const PACKAGE_MANIFEST = /package(-lock)?\.json$/;

const SERVERISH_PREFIX = /^(?:SUPABASE|STRIPE|DATABASE|DB|SECRET|PRIVATE|SERVICE|AWS|JWT|OPENAI|ANTHROPIC|SMTP|REDIS|POSTGRES|MONGO|TOKEN|KEY|PASS|AUTH)/i;

const PUBLIC_NAME = /NEXT_PUBLIC|PUBLISHABLE|ANON|^PUBLIC_|^VITE_/i;

const VITE_CONFIG = /(^|\/)vite\.config\.[cm]?[jt]s$/;

const SOURCE_MAP_CONFIG = /(^|\/)(?:(?:vite|next)\.config\.[cm]?[jt]s|sentry[\w.-]*\.[cm]?[jt]s)$/;

const SOURCE_MAP_DELETION = /filesToDeleteAfterUpload|deleteSourcemapsAfterUpload|deleteSourceMapsAfterUpload/;

const PAYMENT_SDK = /stripe|paypal|braintree|razorpay|adyen|paddle|lemonsqueezy|square|mollie/i;

const FORCED_NODE_ENV = [/\bprocess\.env\.NODE_ENV\s*=(?!=)\s*['"`]/, /\bNODE_ENV['"]?\s*:\s*(?:JSON\.stringify\(\s*)?['"]development['"]/] as const;

const PAYMENT_DEBUG = [/\bdebug\s*:\s*true\b/, /\b(?:sandbox|testMode|test_mode)\s*:\s*true\b/] as const;

const CONFIG_SECRET_NAME = /SECRET|PRIVATE|SERVICE_?ROLE|PASSWORD|PASSWD|TOKEN|API_?KEY|DATABASE_URL|DB_URL|CREDENTIAL|WEBHOOK|_KEY$/i;

export const id = 'config';

function cors(ctx: Ctx): Finding[] {
  const out: Finding[] = [];
  for (const file of ctx.files) {
    if ((!isCode(file.rel) && !CORS_CONFIG_FILE.test(file.rel)) || PACKAGE_MANIFEST.test(file.rel)) continue;
    if (!CREDS_RE.some((pattern) => pattern.test(file.text))) continue;
    const reflects = (line: string): boolean => REFLECT.some((pattern) => pattern.test(line)) && /origin/i.test(line) && (/origin\s*:\s*true|allow_origin_regex/.test(line) || READS_ORIGIN.test(file.text));
    const index = file.lines.findIndex((line) => ANY_ORIGIN.some((pattern) => pattern.test(line)) || reflects(line));
    if (index < 0) continue;
    const reflected = file.lines.some(reflects);
    const isHigh = reflected && USER_DATA.test(file.text);
    out.push(mk(ctx, { check: 'config.cors_credentials', resource: file.rel, severity: 'high', confidence: 'certain', file: file.rel, line: index + 1,
      title: reflected ? `CORS reflects any origin with credentials${isHigh ? ' on a route that returns user data' : ''}` : 'CORS allows any origin together with credentials',
      evidence: file.lines[index] ?? '', fix: 'Allow a fixed list of trusted origins when credentials are used.' }));
  }
  return out;
}

function envFinding(ctx: Ctx, file: SrcFile, offset: number, resource: string, title: string, fix: string): Finding {
  const line = lineOf(file.text, offset);
  return mk(ctx, { check: 'config.env_exposed', resource, severity: 'high', confidence: 'certain', file: file.rel, line, title, evidence: file.lines[line - 1] ?? '', fix });
}

function viteEnvFindings(ctx: Ctx, file: SrcFile): Finding[] {
  const out: Finding[] = [];
  const wholeEnv = /['"]process\.env['"]\s*:/.exec(file.text);
  if (wholeEnv) out.push(envFinding(ctx, file, wholeEnv.index, 'define:process.env', 'Vite define copies the whole process.env into the client bundle', 'Define only the specific public values the browser needs, for example "process.env.APP_VERSION".'));
  const metaEnv = /['"]import\.meta\.env['"]\s*:\s*(?:JSON\.stringify\(\s*)?(?:process\.env|env\b|loadEnv)/.exec(file.text);
  if (metaEnv) out.push(envFinding(ctx, file, metaEnv.index, 'define:import.meta.env', 'Vite define replaces import.meta.env with the whole environment, which ships it in the client bundle', 'Remove the define and keep the default VITE_ prefix so only public variables reach the browser.'));
  const prefix = /\benvPrefix\s*:\s*(\[[^\]]*\]|['"][^'"]*['"])/.exec(file.text);
  if (!prefix) return out;
  const prefixes = [...(prefix[1] ?? '').matchAll(/['"]([^'"]*)['"]/g)].map((match) => match[1] ?? '');
  const bad = prefixes.filter((value) => value === '' || SERVERISH_PREFIX.test(value));
  if (bad.length) {
    out.push(envFinding(ctx, file, prefix.index, 'envPrefix', `Vite envPrefix ${bad.includes('') ? 'is empty, so every variable' : `"${bad[0]}" covers server variables, which`} reach the client bundle`, 'Use a public prefix such as VITE_ only, and keep server variables out of the prefix.'));
  }
  return out;
}

/** The text of the `{ ... }` block that opens at `open`. */
function braceBlock(text: string, open: number): string {
  let depth = 0;
  let end = open;
  for (; end < text.length; end++) {
    if (text[end] === '{') depth++;
    else if (text[end] === '}' && --depth === 0) break;
  }
  return text.slice(open, end);
}

function nextEnvFindings(ctx: Ctx, file: SrcFile): Finding[] {
  const envOption = /\benv\s*:\s*(\{|process\.env\b)/.exec(file.text);
  if (!envOption) return [];
  if (envOption[1] !== '{') return [envFinding(ctx, file, envOption.index, 'env:process.env', 'next.config env copies the whole process.env into the client bundle', 'List only public values in env, or use NEXT_PUBLIC_ variables.')];
  const open = envOption.index + envOption[0].length - 1;
  const out: Finding[] = [];
  for (const key of braceBlock(file.text, open).matchAll(/(?:^|[,{\s])['"]?([A-Za-z][A-Za-z0-9_]*)['"]?\s*:/g)) {
    const name = key[1] ?? '';
    if (CONFIG_SECRET_NAME.test(name) && !PUBLIC_NAME.test(name)) {
      out.push(envFinding(ctx, file, open + key.index, name, `next.config env puts ${name} in the client bundle`, 'Remove it from env and read it only in server code. Next inlines everything under env into the browser bundle.'));
    }
  }
  return out;
}

function envExposed(ctx: Ctx): Finding[] {
  const out: Finding[] = [];
  for (const file of ctx.files) {
    if (VITE_CONFIG.test(file.rel)) out.push(...viteEnvFindings(ctx, file));
    if (NEXT_CONFIG.test(file.rel)) out.push(...nextEnvFindings(ctx, file));
  }
  return out;
}

function sourceMapFinding(ctx: Ctx, file: SrcFile, match: RegExpExecArray, title: string, fix: string): Finding {
  const line = lineOf(file.text, match.index);
  return mk(ctx, { check: 'config.source_maps', resource: file.rel, severity: 'medium', confidence: 'certain', file: file.rel, line, title, evidence: file.lines[line - 1] ?? '', fix });
}

function sourceMaps(ctx: Ctx): Finding[] {
  const out: Finding[] = [];
  const scripts = JSON.stringify(ctx.pkg?.scripts ?? {});
  const scriptsDeleteMaps = scripts.includes('.map') && /\b(rm|del|unlink|find)\b|delete/i.test(scripts);
  for (const file of ctx.files) {
    if (!SOURCE_MAP_CONFIG.test(file.rel)) continue;
    const deletes = scriptsDeleteMaps || SOURCE_MAP_DELETION.test(file.text);
    const nextMaps = /\bproductionBrowserSourceMaps\s*:\s*true/.exec(file.text);
    if (nextMaps) out.push(sourceMapFinding(ctx, file, nextMaps, 'Next serves production source maps to every visitor', 'Remove productionBrowserSourceMaps, or upload the maps to your error tracker and do not serve them.'));
    const viteMaps = VITE_CONFIG.test(file.rel) ? /\bsourcemap\s*:\s*true/.exec(file.text) : null;
    if (viteMaps && !deletes) out.push(sourceMapFinding(ctx, file, viteMaps, 'Vite builds public source maps and nothing deletes them after upload', 'Use sourcemap: "hidden" and delete the .map files after uploading them to your error tracker.'));
    const sentryMaps = /\bhideSourceMaps\s*:\s*false/.exec(file.text);
    if (sentryMaps) out.push(sourceMapFinding(ctx, file, sentryMaps, 'Sentry config keeps source maps public', 'Set hideSourceMaps to true, or delete the maps after upload.'));
  }
  return out;
}

function debugMode(ctx: Ctx): Finding[] {
  const out: Finding[] = [];
  for (const file of ctx.files) {
    if (!isCode(file.rel) || isTestPath(file.rel) || isExampleFile(file.rel)) continue;
    const usesPayments = PAYMENT_SDK.test(file.text);
    file.lines.forEach((line, index) => {
      const add = (title: string, fix: string): number => out.push(mk(ctx, { check: 'config.debug_mode', resource: file.rel, severity: 'medium', confidence: 'certain', file: file.rel, line: index + 1, title, evidence: line, fix }));
      if (FORCED_NODE_ENV.some((pattern) => pattern.test(line))) add('NODE_ENV is forced in code, which can switch a production build into another mode', 'Let the build tool and the host set NODE_ENV.');
      if (usesPayments && PAYMENT_DEBUG.some((pattern) => pattern.test(line))) add('A payment SDK is configured with debug or test mode turned on', 'Drive debug and test mode from an environment variable that is off in production.');
    });
  }
  return out;
}

export function run(ctx: Ctx): Finding[] {
  const credentialsRule = cors(ctx);
  return [...credentialsRule, ...corsAnyOrigin(ctx, new Set(credentialsRule.map((g) => g.file))), ...envExposed(ctx), ...supabaseAuth(ctx), ...sourceMaps(ctx), ...debugMode(ctx), ...advisories(ctx)];
}
