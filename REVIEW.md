# Reviewing a Stanch change

This file tells reviewers, human or AI, what matters in Stanch and what to skip. It sits beside [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/style.md](docs/style.md).

## What counts as a real bug

Report these at any size. Each one hurts a user who trusts the report.

1. **A wrong result.** A problem shown as fixed or verified when it is not, a check that misses the case it exists for, or a count that differs between the report and the status.
2. **A secret that escapes.** Any part of a key, token or password reaching the report, the status, the store, a commit message, an error or a log, instead of its masked form.
3. **Changes outside the fix branch.** A check that writes anywhere in the user's project except `.stanch/`, or a fix that touches the working tree, another branch or files outside its worktree.
4. **Data leaving the machine.** Any network call to a host missing from `network.hosts` in `.claude-plugin/plugin.json`, or anything sent beyond package names and versions.
5. **A false alarm at high or critical.** Safe code marked high or critical. Users stop trusting a tool that cries wolf.
6. **Docs that lie.** `docs/reference.md`, the README or a skill describing a command, file or limit that works differently.
7. **A stale build.** A `.ts` change without the matching `dist/` change.

## What to skip

1. Style that lint and the type checker already enforce.
2. Naming and wording preferences, unless the text is wrong or unclear to a user.
3. `dist/`, `package-lock.json` and `assets/`, which are generated or binary.
4. Insecure code inside `test/fixtures/`, which is there on purpose.

## Paths that always get a careful human read

`.github/`, `scripts/`, `hooks/`, `src/hooks/`, `src/fix/`, `src/git.ts`, `src/secret.ts`, `src/redact.ts`, `src/mask.ts`, `agents/`, `skills/` and `.claude-plugin/`. They run git, guard what Claude may edit, mask secrets, steer the AI passes or ship the plugin. [CODEOWNERS](.github/CODEOWNERS) requests review on them.

## How to write findings

1. Give the file and line for each finding. Never guess a file name.
2. Name the class of bug, so the author fixes every case, not one line.
3. Mark each finding as important, nit or pre-existing. Pre-existing bugs do not block the PR.
4. Start with a one-line summary that gives the count, or says plainly that there are no issues.

## Keeping review short

1. After three rounds on one PR, stop and rethink the approach instead of a fourth round.
2. After the first round, review only the new diff.
3. Never report a finding again once it is fixed or answered.
4. A finding left over at the cap goes to the next release list in an issue, never dropped.
