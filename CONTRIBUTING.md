# Contributing

How to run the tests and send a change. Issues, fixes and ideas are welcome. Not sure where to start? Open an issue and ask.

## Setup and tests

```sh
git clone https://github.com/nyladic/stanch && cd stanch
npm ci
npm test
npm run test:timing   # growth and hang tests, one file at a time; npm test does not run them
```

Stanch is written in TypeScript. The source is in `src/` and `bin/`, and `tsc` compiles it to `dist/`. `dist/` is committed, so people who install the plugin need Node 20 or newer and never build. After you change any `.ts` file, run `npm run build` and commit the changed `dist/` files with it. CI fails when `dist/` is stale. `npm test` builds, compiles the tests to `dist-test/` (not committed) and runs them. `npm run check` type-checks the source and the tests without writing files. There are no runtime dependencies. The dev dependencies are `typescript`, `eslint`, `typescript-eslint` and the `@types/node` type definitions. CI runs the tests on Node 20, 22 and 24 on Linux, macOS and Windows. A few tests need Unix file modes or symlinks and are skipped on Windows with a reason shown in the test.

## Releasing

Releases are automatic after a push to main. The version is never chosen or edited by hand.

1. Write what changed and why under `## [Unreleased]` in `CHANGELOG.md` as part of each change.
2. A push to main runs `.github/workflows/release.yml`. It computes the next version from the commit titles since the last `v*` tag with `scripts/release.mjs`. While the version is 0.x, a `feat` or a breaking change (`!` or a `BREAKING CHANGE:` footer) bumps the minor, and `fix`, `perf` and `refactor` bump the patch. After 1.0 a breaking change bumps the major. `docs`, `test`, `ci`, `chore`, `style` and `build` alone make no release. A `Release-As: X.Y.Z` footer in a commit body raises the version to X.Y.Z when it is higher than the computed one.
3. If a release is due, the workflow opens or updates one pull request, `chore(release): X.Y.Z`, from the branch `release/next`. It moves `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`, opens a new empty Unreleased, writes the version into `.claude-plugin/plugin.json`, `package-lock.json` and the README badge with `scripts/sync-version.mjs`, and rebuilds `dist/`. A release with an empty Unreleased section fails the workflow.
4. Merge that pull request. That is the only human step. The tag job runs only when a closed pull request was merged, came from `release/next` in this repository and targets main, so a commit whose title starts with `chore(release):` never tags anything. The workflow then tags `vX.Y.Z`, creates the GitHub release with that CHANGELOG section as the notes, and runs the full tests on the tag. If they fail, the release is marked as a failed pre-release with a link to the run.
5. One-time setup: allow GitHub Actions to create pull requests (Settings, Actions, General), and add a repository secret `RELEASE_TOKEN` (a token that can write contents and pull requests). Without it the release pull request opens, but GitHub does not run the test and lint checks on a pull request that the default token opened.

`package.json` is the source of truth for the version. `npm test` fails when `plugin.json`, the lock file or the README badge disagrees, or when CHANGELOG has no dated heading for it. `node scripts/sync-version.mjs` fixes the first three. To see what the next release would contain, run `node scripts/release.mjs plan`. Run `scripts/release-check.sh` before the first release and after any change to the release scripts.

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
