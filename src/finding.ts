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
 * The production-path rule, one classifier for every caller. A path is non-production, and an AI finding there is capped at low, when it is in a test, spec, fixture or
 * mock folder or has a test-style file name, unless one of these keeps it in production: "prod" anywhere in it, or it is a seed, factory or compose file
 * (a seed can create an admin in production, a factory can be reused by one, and a compose file can be the deploy file). Backslashes are read as slashes,
 * so a Windows-style path is classified like its normalised form.
 * Precedence, on purpose: the keep-in-production names win over the test markers, so tests/seeds.test.rb stays in production and its findings are not capped
 * (a seed test can still run the real seeding code, and a false alarm there costs less than a hidden one). test/production-reach.test.ts holds that row. Scanners scope the same way: gitleaks allowlists paths, semgrep skips test and fixture folders by default.
 */
const CAPPED_DIR = /(^|\/)(tests?|__tests__|spec|specs|fixtures?|__fixtures__|mocks?|__mocks__)\//i;
const PRODUCTION_NAME = /prod/i;
// Seed: a seeds/ or seeders/ folder, or a file named seed, seeds, seeder or seeders (db/seeds.rb, prisma/seed.ts, DatabaseSeeder.php, seed.test.ts).
const SEED_PATH = /(^|\/)(seeds?|seeders?)\/|(^|\/)(?:[^/]*[._-])?seeds?(?:[._-][^/]*)?\.[a-z0-9]+$|seeders?\.[a-z0-9]+$/i;
// Factory: a factories/ folder, or a name ending in Factory or factory (UserFactory.php, user.factory.ts, user_factory.rb).
const FACTORY_PATH = /(^|\/)factor(?:y|ies)\/|(^|\/)factory\.[a-z0-9]+$|[a-z0-9._-]factory\.[a-z0-9]+$/i;
// Compose: compose.yaml, compose.<anything>.yml, docker-compose.yml and docker-compose.<anything>.yaml.
const COMPOSE_PATH = /(^|\/)(?:docker-)?compose(?:[._-][^/]*)?\.ya?ml$/i;
const slashed = (rel: string): string => rel.replace(/\\/g, '/');
const isKeptInProduction = (rel: string): boolean => PRODUCTION_NAME.test(rel) || SEED_PATH.test(rel) || FACTORY_PATH.test(rel) || COMPOSE_PATH.test(rel);
export function isNonProductionPath(rel: string): boolean {
  const path = slashed(rel);
  return (CAPPED_DIR.test(path) || TEST_FILE.test(path) || OTHER_TEST_FILE.test(path)) && !isKeptInProduction(path);
}
export const isExampleFile = (rel: string): boolean => /(^|\/)\.env\.[a-z.]*(example|sample|template|dist)$|\.(example|sample|template)$/i.test(rel);
export const lineOf = (text: string, idx: number): number => text.slice(0, idx).split('\n').length;
