# TypeScript style

The bar is clean code that reads as written by hand by a senior engineer. Every change follows this.

## Types

1. No `any`. Unknown data enters as `unknown` and is parsed once at the boundary into a real type, in `src/parse.ts`. An `any` is allowed only where a platform type forces it, with a one-line why.
2. No type assertions except `as const`. No non-null assertions. Narrow with guards, `in`, discriminants or early returns instead.
3. Model states as discriminated unions and literal unions, so impossible states do not compile. Use an exhaustive `switch` with a `never` check.
4. Use the modern features where they make code clearer. `satisfies` for tables and maps whose shape it checks, `as const` objects instead of enums, `import type` and `export type`, template literal types for ids such as `S-001`, `readonly` arrays and `Readonly` for data that is not mutated, `const` type parameters and `NoInfer` where a generic needs them.
5. Compiler settings are `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `noImplicitOverride`, `noPropertyAccessFromIndexSignature`, `verbatimModuleSyntax`, `erasableSyntaxOnly`, `noUnusedLocals` and `noUnusedParameters`. The target is Node 20 or newer (ES2023).
6. The eslint `dot-notation` rule is off, because `noPropertyAccessFromIndexSignature` requires `value['key']` on index signatures and the rule would turn it back into a dot.
7. In `test/` only, the `no-unsafe-*`, `no-explicit-any`, non-null, type-assertion and floating-promise rules are off. Tests feed deliberately malformed input typed `Raw` to the parsers and call `node:test` at the top level. The same rules stay on for `src/` and `bin/`.

## Names

1. Functions are verbs (`loadState`, `renderReport`). Data is nouns (`finding`, `openFindings`). Booleans read as questions (`isOpen`, `hasSecret`).
2. No abbreviations except id, url, sha, json, html, ai. No single-letter names outside tiny lambdas.
3. File names match their main export in kebab-case.

## Errors

1. One error type, `StanchError` in `src/errors.ts`, with a code, a plain message and an optional hint.
2. A message says what happened and what to do, in one or two plain sentences. Example, "State file .stanch/state.json is not valid JSON. Delete it and run /stanch:check again."
3. Library code throws. Only `bin/` turns errors into exit codes and printed text.
4. Never swallow an error silently. Never print a stack trace to users.

## Config

1. `src/config.ts` holds only real configuration: file names and paths, size and time limits, thresholds a person might tune, exit codes and environment variable names.
2. A pattern, regex or lookup table used by one module stays at the top of that module as a named const, next to the code that reads it.
3. A value used by two or more modules goes to the module they already share.
4. Use `satisfies` for tables and maps whose shape it checks. Never put `satisfies` on a plain number, string or regex literal.
5. Environment variables are read in one place.

## Comments

1. Comment only why. A rule from the spec, a platform quirk, a security reason.
2. No comments that restate the code, no banners, no commented-out code, no TODO without a linked item.
3. Exported functions get a one-line doc comment only when the name is not enough.

## Shape

1. Small pure functions. File system, git and processes stay in a few edge modules.
2. No classes unless state and behaviour truly belong together. No factories or option objects with one option.
3. A function over about 40 lines is split along real steps.
4. Prefer early returns over nested ifs. Prefer `map`, `filter` and plain loops over clever `reduce`.

## Proof

1. All existing test assertions pass unchanged.
2. Scan and report output stay byte-identical on all fixtures, timestamps masked.
3. `npm run lint`, `npm run check` and `npm test` are green.
