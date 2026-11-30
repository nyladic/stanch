import { FINDING_EVIDENCE_MAX_LENGTH } from './config.js';
/** The class a check id belongs to, by the part before the first dot. A prefix not listed here is a config problem. */
const CLASS_BY_PREFIX = { secrets: 'secrets', db: 'database', auth: 'auth', flows: 'flows', config: 'config', claims: 'claims' };
function classOf(check) {
    const prefix = check.split('.')[0];
    return Object.entries(CLASS_BY_PREFIX).find(([known]) => known === prefix)?.[1] ?? 'config';
}
/** Build a finding (id is assigned later by scan.ts). Text fields are masked here. */
export function mk(ctx, input) {
    const mask = (text) => ctx.masker.text(text);
    return {
        id: '', check: input.check, resource: mask(input.resource), class: classOf(input.check), severity: input.severity, confidence: input.confidence,
        file: input.file, line: input.line, title: mask(input.title), evidence: mask(input.evidence.trim().replace(/\s+/g, ' ').slice(0, FINDING_EVIDENCE_MAX_LENGTH)), fix: input.fix, sources: [`scan:${input.check}`],
    };
}
export const isTestPath = (rel) => /(^|\/)(tests?|__tests__|spec|specs|fixtures?|examples?|mocks?|e2e|__mocks__)\//i.test(rel) || /\.(test|spec)\.[a-z]+$/i.test(rel);
export const isExampleFile = (rel) => /(^|\/)\.env\.[a-z.]*(example|sample|template)$|\.(example|sample|template)$/i.test(rel);
export const lineOf = (text, idx) => text.slice(0, idx).split('\n').length;
