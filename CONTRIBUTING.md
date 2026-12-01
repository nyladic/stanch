# Contributing

How to run the tests and send a change. Issues, fixes and ideas are welcome. Not sure where to start? Open an issue and ask.

## Setup and tests

```sh
git clone https://github.com/nyladic/stanch && cd stanch
npm ci
npm test
```

Stanch is written in TypeScript. The source is in `src/` and `bin/`, and `tsc` compiles it to `dist/`. `dist/` is committed, so people who install the plugin need Node 20 or newer and never build. After you change any `.ts` file, run `npm run build` and commit the changed `dist/` files with it. CI fails when `dist/` is stale. `npm test` builds, compiles the tests to `dist-test/` (not committed) and runs them. `npm run check` type-checks the source and the tests without writing files. There are no runtime dependencies. The dev dependencies are `typescript`, `eslint`, `typescript-eslint` and the `@types/node` type definitions. CI runs the tests on Node 20, 22 and 24 on Linux, macOS and Windows. A few tests need Unix file modes or symlinks and are skipped on Windows with a reason shown in the test.

Before a release, run `scripts/release-check.sh`.

## Style

Code follows [docs/style.md](docs/style.md). `npm run lint` runs typescript-eslint in strict mode over `src`, `bin` and `test`, and must pass with no warnings. To lint only the files you changed, run `npm run lint:file -- src/report/merge.ts`. [REVIEW.md](REVIEW.md) says what reviewers look for.

## Checks

CI also runs the type check, a check that `dist/` is up to date, gitleaks and CodeQL. You can run the type check yourself.

```sh
npm run check
```

## Commits and pull requests

PR titles use Conventional Commits, and CI checks the title. A PR is squash merged and the title becomes the commit subject.

```text
<type>(<scope>)?: <subject>
```

- Types are `feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `perf`, `ci`, `build`, `style`, `revert`.
- Scope is lowercase letters, digits, `.`, `_`, `/` or `-`.
- Title at most 72 characters, no trailing period or space.
- One change per PR.
- Add a line to `CHANGELOG.md` for anything a user would notice.

## A change to output needs a test

Anything a user reads, such as the report, the status lines, a finding title or a check result, is covered by a test. Write the test first and watch it fail, then make the change. A new check needs a case that fires and a case that stays quiet.

## Your data in issues and tests

Reports and fixtures can hold real code and keys, so keep them out of the repo.

- Tests use synthetic projects and fake keys. Never add a real app, a real key or a real path as a fixture.
- Redact before reporting. Cut a report down and replace names, paths and keys first.
- Do not name private projects or products in code, docs or tests.
- Security problems go privately, as [SECURITY.md](SECURITY.md) describes.

## Docs

Product text uses plain sentences. Update `docs/reference.md` in the same PR as any change to a command, a file Stanch writes or a limit. `test/doc-facts.test.ts` checks that the commands the docs name exist.

## Licence of contributions

Stanch is under the Apache License 2.0. By sending a pull request you agree that your contribution is licensed under it too. You keep your copyright.
