import type { Ctx, Finding, FindingClass, Severity, Confidence } from './types.js';
import { FINDING_EVIDENCE_MAX_LENGTH } from './config.js';

/** The class a check id belongs to, by the part before the first dot. A prefix not listed here is a config problem. */
const CLASS_BY_PREFIX = { secrets: 'secrets', db: 'database', auth: 'auth', flows: 'flows', config: 'config', claims: 'claims' } as const satisfies Record<string, FindingClass>;

export interface FindingInput { check: string; resource: string; severity: Severity; confidence: Confidence; file: string; line: number; title: string; evidence: string; fix: string }

function classOf(check: string): FindingClass {
  const prefix = check.split('.')[0];
  return Object.entries(CLASS_BY_PREFIX).find(([known]) => known === prefix)?.[1] ?? 'config';
}

/** Build a finding (id is assigned later by scan.ts). Text fields are masked here. */
export function mk(ctx: Ctx, input: FindingInput): Finding {
  const mask = (text: string): string => ctx.masker.text(text);
  return {
    id: '', check: input.check, resource: mask(input.resource), class: classOf(input.check), severity: input.severity, confidence: input.confidence,
    file: input.file, line: input.line, title: mask(input.title), evidence: mask(input.evidence.trim().replace(/\s+/g, ' ').slice(0, FINDING_EVIDENCE_MAX_LENGTH)), fix: input.fix, sources: [`scan:${input.check}`],
  };
}
export const isTestPath = (rel: string): boolean => /(^|\/)(tests?|__tests__|spec|specs|fixtures?|examples?|mocks?|e2e|__mocks__)\//i.test(rel) || /\.(test|spec)\.[a-z]+$/i.test(rel);
export const isExampleFile = (rel: string): boolean => /(^|\/)\.env\.[a-z.]*(example|sample|template)$|\.(example|sample|template)$/i.test(rel);
export const lineOf = (text: string, idx: number): number => text.slice(0, idx).split('\n').length;
