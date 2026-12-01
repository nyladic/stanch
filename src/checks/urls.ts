import type { Ctx, Finding, SrcFile } from '../types.js';
import { mk, isTestPath, isExampleFile } from '../finding.js';
import { isJs } from '../context.js';
import { identifierPattern } from '../text.js';
import { NEARBY_LINES_BEFORE, NEARBY_LINES_AFTER } from '../config.js';

const LOCAL_HOST_TEXT = /localhost|127\.0\.0\.1|0\.0\.0\.0/;

const LOCAL_FALLBACK = /(?:process\.env\.([A-Z_][A-Z0-9_]*)|import\.meta\.env\.([A-Z_][A-Z0-9_]*)|process\.env\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\])\s*(?:\|\||\?\?)\s*(['"`])(https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0)[^'"`]*)\4/g;

const URL_VARIABLE_NAME = /URL|ORIGIN|SITE|DOMAIN|HOST|BASE|CALLBACK|REDIRECT/i;

const DEV_ONLY_LINE = /NODE_ENV|development/;

const AUTH_OR_PAYMENT_USE = /success_url|cancel_url|return_url|redirectTo|redirect_to|redirect_uri|emailRedirectTo|signInWithOAuth|signUp\b|resetPasswordForEmail|signInWithOtp|checkout|stripe|billing|portal|callback|oauth/i;

const MAIL_OR_CORS_USE = /sendEmail|sendMail|send\s*\(|mail|html\s*:|href\s*=|verify|magic|invite|Access-Control|\bcors\b|allowedOrigins|\borigin\b/i;

const BOUND_NAME_BEFORE = /(?:const|let|var)\s+([\w$]+)\s*=\s*\(?\s*$/;

const FIX = 'Remove the localhost fallback in production code. Read the variable, and fail at startup when it is missing, or use the fallback only when NODE_ENV is development.';

export const id = 'urls';

/** The text that shows what a localhost fallback ends up feeding. */
function usageText(file: SrcFile, lineIndex: number, before: string): string {
  const bound = BOUND_NAME_BEFORE.exec(before)?.[1];
  if (bound === undefined) return file.lines.slice(Math.max(0, lineIndex - NEARBY_LINES_BEFORE), lineIndex + NEARBY_LINES_AFTER).join('\n');
  const reference = identifierPattern(bound);
  return file.lines.filter((line, j) => j !== lineIndex && reference.test(line)).join('\n');
}

function findFileFallbacks(ctx: Ctx, file: SrcFile): Finding[] {
  const out: Finding[] = [];
  file.lines.forEach((line, i) => {
    LOCAL_FALLBACK.lastIndex = 0;
    for (const match of line.matchAll(LOCAL_FALLBACK)) {
      const name = match[1] ?? match[2] ?? match[3] ?? '';
      if (!URL_VARIABLE_NAME.test(name) || DEV_ONLY_LINE.test(line)) continue;
      const use = usageText(file, i, line.slice(0, match.index));
      const isAuthOrPayment = AUTH_OR_PAYMENT_USE.test(use);
      if (!isAuthOrPayment && !MAIL_OR_CORS_USE.test(use)) continue;
      out.push(mk(ctx, { check: 'config.url_localhost_fallback', resource: name, severity: isAuthOrPayment ? 'high' : 'medium', confidence: 'likely', file: file.rel, line: i + 1,
        title: `${name} falls back to ${match[5]}, so a missing variable in production sends ${isAuthOrPayment ? 'login or payment redirects' : 'email links or CORS'} to localhost`, evidence: line, fix: FIX }));
    }
  });
  return out;
}

export function run(ctx: Ctx): Finding[] {
  const candidates = ctx.files.filter((f) => isJs(f.rel) && !isTestPath(f.rel) && !isExampleFile(f.rel) && LOCAL_HOST_TEXT.test(f.text));
  return candidates.flatMap((file) => findFileFallbacks(ctx, file));
}
