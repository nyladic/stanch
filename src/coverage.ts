import path from 'node:path';
import type { Ctx, CoverageRow } from './types.js';
import { LANGUAGES, DEPENDENCY_LANGUAGES, languageOf } from './langs.js';
import { frameworksFor } from './entrypoints.js';
import { collectMobile } from './checks/mobile.js';
import { isMarkupPage } from './plan.js';
import { isTestPath } from './finding.js';
import { maskThenCut } from './secret.js';

const ADVISORY_CHECK = 'config.dependency_advisory';
const NO_LOCKFILE_CHECK = 'dependency_advisory_no_lockfile';

/** The language a dependency manifest belongs to, for the manifests whose lockfile is missing. */
const MANIFEST_LANGUAGES: Readonly<Record<string, readonly string[]>> = {
  'package.json': ['JavaScript/TypeScript'], 'pyproject.toml': ['Python'], 'setup.py': ['Python'], Pipfile: ['Python'], 'composer.json': ['PHP'], Gemfile: ['Ruby'], 'Cargo.toml': ['Rust'],
  'pubspec.yaml': ['Dart'], 'mix.exs': ['Elixir'], 'build.gradle': ['Java', 'Kotlin', 'Scala'], 'build.gradle.kts': ['Java', 'Kotlin', 'Scala'],
};
const REASON_MAX = 140;

const MOBILE_LANGUAGES: Readonly<Record<string, readonly string[]>> = {
  android: ['Kotlin', 'Java'], ios: ['Swift'], flutter: ['Dart'], expo: ['JavaScript/TypeScript'], 'react-native': ['JavaScript/TypeScript'],
};

/** What happened to one dependency file: it was asked of a scanner, or the reason it was not. */
function dependencyStatus(ctx: Ctx, rel: string): string {
  if (ctx.opts.audit === false) return `${rel}: not checked (advisory lookup disabled)`;
  const note = ctx.notRun.find((n) => n.check === ADVISORY_CHECK && n.why.startsWith(`${rel}: `));
  const byHand = (ctx.notApplicable ?? []).find((n) => n.check === 'dependency_advisory_by_hand' && n.why.startsWith(`${rel}: `));
  const noLockfile = (ctx.notApplicable ?? []).find((n) => n.check === 'dependency_advisory_no_lockfile' && n.why.startsWith(`${rel}: `));
  if (noLockfile && !note) return `${rel}: not checked (no lockfile${maskThenCut(noLockfile.why.slice(noLockfile.why.indexOf('there is no lockfile') + 'there is no lockfile'.length), REASON_MAX)})`;
  if (byHand && !note) return `${rel}: check by hand (run "cd android && ./gradlew dependencies --write-locks" and scan again)`;
  if (!note) return `${rel}: checked`;
  const reason = note.why.slice(rel.length + 2).replace(/^not checked: /, '');
  return `${rel}: not checked (${maskThenCut(reason, REASON_MAX)})`;
}

/**
 * What was read, by language, at three levels: rule-checked (secrets, dependencies, config, mobile source checks),
 * AI-reviewed (any file of a reviewable language), and deep (a framework whose route rules matched here).
 * `deepRules` lists the frameworks Stanch has rules for, so a missing match is visible and no coverage is implied.
 */
export function buildCoverage(ctx: Ctx, light = false): { languages: CoverageRow[] } {
  const counts = new Map<string, number>();
  for (const file of ctx.files) {
    const language = languageOf(file.rel);
    if (language) counts.set(language.name, (counts.get(language.name) ?? 0) + 1);
  }
  const mobileLanguages = new Set(collectMobile(ctx).platforms.flatMap((platform) => MOBILE_LANGUAGES[platform] ?? []));
  const unlockedManifestFiles = (ctx.notApplicable ?? []).filter((n) => n.check === NO_LOCKFILE_CHECK).map((n) => n.why.slice(0, n.why.indexOf(': ')));
  const dependencyFiles = ctx.allPaths.filter((rel) => Object.hasOwn(DEPENDENCY_LANGUAGES, path.posix.basename(rel)));
  // Markup pages are read by the flows pass only, which a light check skips; with no page holding a link or text, none is read.
  const markupReview: CoverageRow['aiReviewed'] = light ? 'no' : ctx.files.some((f) => !isTestPath(f.rel) && isMarkupPage(f)) ? 'flows only' : 'none qualified';
  const languages = LANGUAGES.filter((language) => counts.has(language.name)).map((language): CoverageRow => {
    const rules = [
      'secrets',
      ...dependencyFiles.filter((rel) => DEPENDENCY_LANGUAGES[path.posix.basename(rel)]?.includes(language.name)).map((rel) => dependencyStatus(ctx, rel)),
      ...unlockedManifestFiles.filter((rel) => MANIFEST_LANGUAGES[path.posix.basename(rel)]?.includes(language.name)).map((rel) => dependencyStatus(ctx, rel)),
      ...(mobileLanguages.has(language.name) ? ['mobile source checks'] : []),
    ];
    const known = frameworksFor(language.name);
    const matched = known.filter((framework) => ctx.entries.some((e) => e.language === language.name && e.framework === framework));
    const isJs = language.name === 'JavaScript/TypeScript';
    const stack = ctx.stack.supported ? [`${ctx.stack.framework === 'next' ? 'Next.js' : 'Vite'} + Supabase`] : [];
    return {
      language: language.name,
      files: counts.get(language.name) ?? 0,
      ruleChecked: rules,
      aiReviewed: language.reviewable ? 'yes' : language.exts.includes('html') ? markupReview : 'no',
      deep: isJs ? [...stack, ...matched] : matched,
      deepRules: isJs ? ['Next.js + Supabase', 'Vite + Supabase', ...known] : known,
    };
  });
  return { languages };
}
