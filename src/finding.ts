import type { Ctx, Finding, FindingClass, Severity, Confidence } from './types.js';
import { FINDING_EVIDENCE_MAX_LENGTH } from './config.js';

/** The class a check id belongs to, by the part before the first dot. A prefix not listed here is a config problem. */
const CLASS_BY_PREFIX = { secrets: 'secrets', db: 'database', auth: 'auth', flows: 'flows', config: 'config', claims: 'claims' } as const satisfies Record<string, FindingClass>;

export interface FindingInput { check: string; resource: string; severity: Severity; confidence: Confidence; file: string; line: number; title: string; evidence: string; fix: string; evidenceMax?: number }

export function classOf(check: string): FindingClass {
  const prefix = check.split('.')[0];
  return Object.entries(CLASS_BY_PREFIX).find(([known]) => known === prefix)?.[1] ?? 'config';
}

/** Build a finding (id is assigned later by scan.ts). Text fields are masked here. */
export function mk(ctx: Ctx, input: FindingInput): Finding {
  const mask = (text: string): string => ctx.masker.text(text);
  return {
    id: '', check: input.check, resource: mask(input.resource), class: classOf(input.check), severity: input.severity, confidence: input.confidence,
    file: input.file, line: input.line, title: mask(input.title), evidence: mask(input.evidence.trim().replace(/\s+/g, ' ')).slice(0, input.evidenceMax ?? FINDING_EVIDENCE_MAX_LENGTH), fix: input.fix, sources: [`scan:${input.check}`],
  };
}
const TEST_DIR = /(^|\/)(tests?|__tests__|spec|specs|fixtures?|examples?|mocks?|e2e|__mocks__)\//i;
// Test file names in the other languages: Go and Python `_test`, Python `test_`, Ruby `_spec`, and the `Test` or `Tests` class suffix of Java, Kotlin, C# and Swift.
const TEST_FILE = /\.(test|spec)\.[a-z]+$/i;
const OTHER_TEST_FILE = /(?:_test\.(?:go|py|rb|exs|dart)|_spec\.rb)$|(?:^|\/)test_[^/]+\.py$|[a-z0-9]Tests?\.(?:java|kt|cs|swift)$/;
export const isTestPath = (rel: string): boolean => TEST_DIR.test(rel) || TEST_FILE.test(rel) || OTHER_TEST_FILE.test(rel);
/**
 * Files that exist for development and are not run in production: seeders and seed data, factories, demo data and local-only compose files.
 * Test and fixture paths come from isTestPath. Scanners scope the same way: gitleaks allowlists paths, semgrep skips test and fixture folders by default.
 * A compose file named for production (prod, production) is deploy config and stays in scope.
 */
const DEV_ONLY_DIR = /(^|\/)(seeds?|seeders?|factories|__fixtures__|\.devcontainer)\//i;
const DEV_ONLY_FILE = /(^|\/)(seeds?|seeders?)\.[a-z]+$|(^|\/)[A-Za-z]*Seeder\.[a-z]+$|(^|\/)(docker-)?compose[^/]*\.ya?ml$/i;
const PRODUCTION_NAME = /prod/i;
export const isNonProductionPath = (rel: string): boolean => isTestPath(rel) || ((DEV_ONLY_DIR.test(rel) || DEV_ONLY_FILE.test(rel)) && !PRODUCTION_NAME.test(rel.split('/').pop() ?? ''));
export const isExampleFile = (rel: string): boolean => /(^|\/)\.env\.[a-z.]*(example|sample|template|dist)$|\.(example|sample|template)$/i.test(rel);
export const lineOf = (text: string, idx: number): number => text.slice(0, idx).split('\n').length;
