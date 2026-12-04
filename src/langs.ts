import path from 'node:path';

/** One source language: the extensions it is read under and whether the AI passes may review it. */
export interface Language { name: string; exts: readonly string[]; reviewable: boolean }

/** The languages Stanch reads as code, in the order the report lists them. */
export const LANGUAGES: readonly Language[] = [
  { name: 'JavaScript/TypeScript', exts: ['js', 'jsx', 'ts', 'tsx', 'mjs', 'cjs', 'mts', 'cts', 'mdx'], reviewable: true },
  { name: 'Python', exts: ['py'], reviewable: true },
  { name: 'Go', exts: ['go'], reviewable: true },
  { name: 'Java', exts: ['java'], reviewable: true },
  { name: 'Kotlin', exts: ['kt', 'kts'], reviewable: true },
  { name: 'C#', exts: ['cs'], reviewable: true },
  { name: 'PHP', exts: ['php'], reviewable: true },
  { name: 'Ruby', exts: ['rb'], reviewable: true },
  { name: 'Rust', exts: ['rs'], reviewable: true },
  { name: 'Swift', exts: ['swift'], reviewable: true },
  { name: 'Dart', exts: ['dart'], reviewable: true },
  { name: 'Elixir', exts: ['ex', 'exs'], reviewable: true },
  { name: 'Scala', exts: ['scala', 'sc'], reviewable: true },
  { name: 'C/C++', exts: ['c', 'cc', 'cpp', 'cxx', 'h', 'hh', 'hpp'], reviewable: true },
  { name: 'SQL', exts: ['sql'], reviewable: true },
  { name: 'HTML, Vue and Svelte', exts: ['html', 'vue', 'svelte'], reviewable: false },
];

const BY_EXT = new Map<string, Language>(LANGUAGES.flatMap((language) => language.exts.map((ext): [string, Language] => [ext, language])));

export const CODE_EXTENSIONS: ReadonlySet<string> = new Set(BY_EXT.keys());

const extOf = (rel: string): string => path.extname(rel).slice(1).toLowerCase();

/** The language of a path by its extension, or undefined for a file that is not source code. */
export const languageOf = (rel: string): Language | undefined => BY_EXT.get(extOf(rel));

/** A source file an AI pass may review: any language except templates, plus SQL. */
export const isReviewable = (rel: string): boolean => languageOf(rel)?.reviewable === true;

/** Firebase rules files: access control written as code, always read by the access pass. */
export const isRulesFile = (rel: string): boolean => /(?:^|\/)(?:firestore\.rules|storage\.rules|database\.rules\.json)$/.test(rel);

/** Dependency manifests osv-scanner or Trivy read, and the languages each belongs to. */
export const DEPENDENCY_LANGUAGES: Readonly<Record<string, readonly string[]>> = {
  'package-lock.json': ['JavaScript/TypeScript'], 'yarn.lock': ['JavaScript/TypeScript'], 'pnpm-lock.yaml': ['JavaScript/TypeScript'], 'bun.lockb': ['JavaScript/TypeScript'], 'bun.lock': ['JavaScript/TypeScript'],
  'requirements.txt': ['Python'], 'poetry.lock': ['Python'], 'Pipfile.lock': ['Python'], 'pdm.lock': ['Python'], 'pylock.toml': ['Python'], 'uv.lock': ['Python'],
  'go.mod': ['Go'], 'Cargo.lock': ['Rust'], 'Gemfile.lock': ['Ruby'], 'composer.lock': ['PHP'],
  'pom.xml': ['Java', 'Kotlin', 'Scala'], 'gradle.lockfile': ['Java', 'Kotlin', 'Scala'],
  'packages.lock.json': ['C#'], 'packages.config': ['C#'], 'pubspec.lock': ['Dart'], 'mix.lock': ['Elixir'], 'conan.lock': ['C/C++'],
  'Package.resolved': ['Swift'], 'Podfile.lock': ['Swift'],
};
