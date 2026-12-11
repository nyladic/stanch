---
name: fix
description: Fix one Stanch finding on its own branch in an isolated worktree, then check it. Usage /stanch:fix S-003
argument-hint: <finding id, for example S-003, lowercase works>
disable-model-invocation: true
allowed-tools: Bash(node --version) Bash(node ${CLAUDE_PLUGIN_ROOT}/dist/bin/stanch.js fix-*) Read Grep Glob
---

FIRST, before anything else, run `node --version`. If the command fails or the version is below 20, stop here and tell the user exactly this, then do nothing more: "Stanch needs Node 20 or newer. Install it from nodejs.org, then run /stanch:check again."

Fix exactly one finding: `$ARGUMENTS`. The id is not case sensitive, so `s-003`, `S-003` and `s003` all mean S-003, and Stanch resolves it itself. If no id was given, ask for one and stop. Never merge, push, or touch the user's working tree.

1. Run `node ${CLAUDE_PLUGIN_ROOT}/dist/bin/stanch.js fix-prepare . $ARGUMENTS`.
   - If it refuses (a secret, uncommitted changes in the finding's file, a protected file), show its message to the user as written and stop. A secret is never fixed by Stanch; the user rotates it.
   - Otherwise note the printed `worktree` path, `branch` and `allowed` list.
2. Launch ONE `stanch:fixer` subagent. Give it only: the finding (id, check, file, line, title, evidence, fix, why from `.stanch/` or the store), and the absolute worktree path with the instruction "work only inside this directory and use absolute paths under it; your working directory for this task is this worktree". A guard hook denies any write outside the allowed set, and a denied write means the fixer stops and reports.
3. Run `node ${CLAUDE_PLUGIN_ROOT}/dist/bin/stanch.js fix-finish <worktree> $ARGUMENTS`.
   - If it does not end with the rows `status` (`awaiting re-check`), `commit`, `check` and `run`, show its message (out of scope, check still present, new serious finding, or no change), tell the user the item is not verified, and go to step 6.
4. Launch ONE fresh `stanch:` pass subagent, chosen by the finding's class: database or secrets goes to `stanch:money-data`, auth to `stanch:access`, flows to `stanch:flows`, claims to `stanch:claims`, logic to `stanch:logic`, anything else to `stanch:general`. Give it only the worktree path, the commit sha, check id and `run` token that fix-finish printed, the files changed by the commit (take them from the fixer's one-line reply and the finish output) plus their callers, and ask only: "is <finding title> still present in these files?" Do not show it the fixer's reasoning. It must write exactly one file, the project's `.stanch/verify-$ARGUMENTS.json` (in the project directory, not the worktree), as this envelope: `{"stanch":"0.1","kind":"verify","run":"<run token>","id":"$ARGUMENTS","commit":"<sha>","check":"<check id>","result":"absent|present","evidence":"one line"}`.
5. Run `node ${CLAUDE_PLUGIN_ROOT}/dist/bin/stanch.js fix-verify <worktree> $ARGUMENTS`. Do not pass a verdict or a note: fix-verify reads the subagent's file and marks the finding verified only when it exists, names this commit and this check, and says `absent`. A missing, stale or partial file means unverified. If the subagent gave no file, run it anyway and report unverified.
6. Tell the user, in plain words: the result (verified or unverified and why), the branch `stanch/fix-<id>` and the worktree path, and how to review and merge it themselves:
   - `git diff main...stanch/fix-<id>` (use their default branch name),
   - then merge it, or delete it with `git worktree remove <worktree>` and `git branch -D stanch/fix-<id>`.
   Do not run any of these for them.
