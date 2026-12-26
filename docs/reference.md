# Reference

Everything Stanch does, what it writes, and where it stops. For the design behind it, see [architecture.md](architecture.md). For a short start, see the [README](../README.md).

## Commands

Four commands run inside Claude Code. The rest are terminal commands that those commands call, and you can run them yourself too. From the plugin folder, run them as `node dist/bin/stanch.js <command>`.

| Command | What it does |
| --- | --- |
| `/stanch:check` | Runs a light check by default. It tells you what leaves your computer, runs the full free scan, launches at most 3 AI subagents as foreground subagents, checks that every shard finished, writes the report and shows the verdict. See [Light and full modes](#light-and-full-modes). |
| `/stanch:check full` | Plans a full audit and warns that it uses much more of your plan. See [Light and full modes](#light-and-full-modes). |
| `/stanch:check full yes` | The same full audit, started at once. The word `yes` says you already agree to the plan use, so it does not wait for an answer. Use it in `claude -p`, scripts and CI, where nobody is there to answer the warning. |
| `/stanch:check recheck` | Plans a recheck against an earlier full check when possible. See [Re-check, estimate and progress](#re-check-estimate-and-progress). |
| `/stanch:status` | Runs `node dist/bin/stanch.js status .` and shows the counts and the next open problem. |
| `/stanch:report` | Rebuilds the report from the stored state and shows the verdict and the report path. |
| `/stanch:fix S-001` | Attempts to fix one eligible finding in a separate worktree, then checks the result. See [The fix flow](#the-fix-flow). Only you can run it. Claude never starts it alone. |
| `node dist/bin/stanch.js scan [dir] [--light] [--recheck] [--model=NAME] [--no-audit] [--no-history] [--audit-snapshot=FILE]` | The deterministic stage. Reads the project, runs every check, and writes `.stanch/scan.json` and `.stanch/map.json`. `--light` makes the shard plan a light plan (see below). `--recheck` plans the AI passes over what changed since the last complete full check. A full or re-check scan prints an `estimate` row. `--no-audit` skips the dependency advisory lookup, `--no-history` skips the git history scan for keys, and `--audit-snapshot` reads advisories from a saved file so a run can be repeated offline. |
| `node dist/bin/stanch.js report [dir] [--client=NAME] [--objective=TEXT] [--code-deleted-on=DATE]` | Merges the scan and the AI pass files, decides the verdict, syncs the findings memory, and writes `.stanch/report.md` and `.stanch/report.html`. It prints the verdict and up to five blockers. |
| `node dist/bin/stanch.js status [dir]` | Prints how many findings are in each status and the next open one. It only reads the memory. |
| `node dist/bin/stanch.js shards [dir]` | Lists planned AI shard files that are missing. It exits 0 when all are present and 1 when some are not. |
| `node dist/bin/stanch.js help [command]` | Prints every command, or one command's options and exit codes. `<command> --help` does the same. `--version` prints the version. With no command at all, Stanch shows the status. |
| `node dist/bin/stanch.js progress [dir] started|done N` | Prints one line for review batch N from the shard files already written. |
| `node dist/bin/stanch.js checklist [dir] --pass=NAME --shard=N` | Prints the re-check checklist for one shard, to put in that subagent's prompt. |
| `node dist/bin/stanch.js reported [dir] --pass=NAME --shard=N` | Prints the "already reported" list for one shard: the scan findings in its files and, for a second-round pass, the first round's AI findings in its files. Built from files already written, never by the model. |
| `node dist/bin/stanch.js fix-prepare <dir> <id>` | Makes the fix worktree and branch for one finding and records the allowed paths. It refuses secrets, dirty files and protected files. |
| `node dist/bin/stanch.js fix-finish <dir> <id>` | Checks the diff against the allowed paths, commits it, scans again, and compares with the scan taken before. |
| `node dist/bin/stanch.js fix-verify <dir> <id>` | Reads the fresh-context check file and marks the finding verified only if that file proves it. |
| `node dist/bin/stanch.js gate <dir> --policy FILE` | Runs your own release checks on the commit that is checked out. The only command that runs your project's code. See [The release gate](#the-release-gate). |

`dir` defaults to the current folder. `fix-finish` and `fix-verify` accept the project folder or the fix worktree.

## Light and full modes

A light check is the default, so a run stays small on your Claude plan. The scan is free in both modes, because it is plain code and uses none of your plan. Only the AI passes cost anything.

| | Light (`/stanch:check`) | Full (`/stanch:check full`) |
| --- | --- | --- |
| Scan | All of it | All of it |
| AI subagents | At most 3 | Every pass, split into shards of 25 files |
| Passes | `access`, `money-data` and `general` | All six |
| Files | Up to 25 per shard, the riskiest first | Every planned file |
| Cost | A few minutes and a small part of a Pro plan | Much more, and on a large app a big share of a Pro plan's limit |
| Verdict | `not yet` or `inconclusive`, never `go` | `go`, `not yet` or `inconclusive` |

The `access` shard takes the first 25 files of the access plan, which is ordered by risk (API routes, then server functions, then SQL, then browser files that touch the database). The `money-data` shard takes the first 25 files that mention payments, webhooks, cookies, uploads or account deletion. The `general` shard takes up to 25 files, first those the scan flagged (worst severity first) and then routes, migrations and payment code, each group ordered by risk and then by name.

Light mode is a declared scope. `map.json` carries `scopePlan.mode` as `light` and marks the skipped passes (`flows`, `claims` and `logic`) as skipped. The report treats a skipped pass as not run by choice and not as a failure, so it does not turn the verdict into a false inconclusive for that reason. It still lists them under not checked, and says at the top "Light check. It looked at the riskiest files only. Run /stanch:check full for everything." A light run never marks a stored finding as gone, because it did not read every file. A pass that light mode did run and that fails to finish still makes the verdict inconclusive.

To compute a light plan yourself, run `node dist/bin/stanch.js scan . --light`.

## Re-check, estimate and progress

1. An active `/stanch:check recheck` reviews changed files and selected files that import them. The free scan still runs in full. The AI passes read the planned files whose bytes changed (a hash of the file, so an edit you have not committed counts), new files, and the files that import a changed file. Unchanged files keep the full check's review, and the report says which, with that check's date. Every finding in an unchanged file stays open under its original id with no AI read, scan findings included. A file is not read again only because a finding names it, because an unchanged file cannot have been fixed. It needs an earlier complete full check. Without one it says so and runs a full check.
2. Importing files are found by the changed file's name or path in import lines. That is a heuristic. It can miss an import written another way, and the report says so.
3. When more than a third of the planned files changed, or the scan plan itself changed (new passes or new entry points), a re-check says a full check is needed, plans no AI pass and tells you to run `/stanch:check full`. A third is a judgement, not a measurement.
4. The AI passes run in two rounds (the first half of the planned shards, then the rest, each in messages of at most 6). Every pass gets the scan findings in its files as an "already reported" list, and a second-round pass also gets the first round's findings in its files. A pass that sees the same problem sets `same_as` to the listed id, which binds only when the file is the same; an id from another file is not honoured and the finding is kept. A related but different problem is still raised. The About section counts "Repeats: N raised with same_as, M slipped through and were merged", so the effect can be measured.
4a. A pass that raises a finding which is the same problem as a checklist item sets `same_as` to that item's id. The report binds it to the old finding, and so to the old id, when the file is the same, and rejects it, making the run inconclusive, when the id belongs to a finding in another file. Nothing is matched by similarity. The About section counts the re-raises with and without `same_as`. Promise findings (claims) are named by the promise's own words, so a different note on the same promise does not change their id. Each scan removes the shard files an earlier run left, and a report built again on the same scan gives the same result, because the scan keeps the earlier baseline in `.stanch/earlier.json`.
4b. The general pass is also shown an "Owned by another pass" list in `stanch reported`: for each file of its shard that a specialist pass reads, the classes that pass owns (access: auth and database, flows: flows, logic: logic, claims: claims; `PASS_OWNS` in `src/config.ts`). It does not raise those classes in those files. A file no specialist reads is not listed, so the general pass raises anything there. Only the general pass is shown the list. The list comes from the plan, never from a model's wording.
5. A full check after an earlier run gets the same checklist, and a finding the checklist confirmed keeps its id even when the pass re-raises it in other words. In a full check a finding is marked gone only when a pass answered it `fixed` with a code line, or its file no longer exists. One that no pass answered or raised stays open, is listed again under its id and the report says it was not confirmed this run. The first ever full check has no checklist. Each pass in a re-check gets the last run's open findings for its files as a checklist (id, file, line, cause, fix) and must answer each one `still_open` or `fixed` with the code line that shows it, before it looks for new problems. The prompt says a listed finding may be wrong and is judged from the code. An answer with no code line is rejected, and the pass counts as unfinished. A finding you left as `wont_fix` is passed as "do not raise again unless the code changed there": the lines around it are compared with the full check's. Stanch has no separate "not a problem" status, so `wont_fix` is the one used.
5. A re-check can give a go only when the earlier full check was complete, every carried file still has the hash it had then, and every pass that ran finished. A finding is marked gone (fixed) only when its file changed and the checklist answer is `fixed` with a code line, or, for a scan finding, when the scan of the changed file no longer reports it. A carried finding keeps its original id and is marked with the full check's date.
6. Before the AI passes of a full check or a re-check, `scan` prints one `estimate` row with files, AI subagents, minutes and a cost range at Anthropic API list prices for the model (`--model=sonnet` or `--model=haiku` prices those). The range is fitted to measured runs, the line names how many and when, and it never gives one number or a percentage of a plan, because plan limits are not published. The report's About section shows the estimate next to the files, subagents and minutes the run used. Stanch cannot see the cost itself.
7. `stanch progress` (run as `node dist/bin/stanch.js progress . started N` and `done N`) prints one line per review batch, such as "Review batch 2 of 3 done, 14 findings so far." The count comes from the shard files already written.

## The report

The verdict is one of three words.

| Verdict | Meaning |
| --- | --- |
| `go` | Every step finished, and nothing at the blocking level was found. |
| `not yet` | At least one blocker was found. |
| `inconclusive` | No blocker was found, but a step did not finish or a serious promise could not be judged. |

How it is decided, in order.

1. A blocker is a critical or high finding that is not marked as development only. Any blocker gives `not yet`, even when other steps did not finish.
2. Without a blocker, an unfinished step gives `inconclusive`. A step is unfinished when its file is missing, is not valid JSON, is stale (its fingerprint differs from the current files), has status failed or partial, or did not read every planned file (a file a shard only excluded counts as not read). An unsupported stack is only a note ("only generic checks ran") and no longer counts: the verdict rests on what was covered, so a Go, Python, PHP or Rust app whose checks all completed can get a `go`. Any deterministic check the scan skipped (`scan.json` `notRun`, each with a reason): dependency advisories without a lockfile, with an unsupported lockfile (`bun.lockb`), with `--no-audit` or after an audit failure, and git history in a folder that is not a git repository, is a subdirectory of one, or was scanned with `--no-history`. A project with no `package.json` has no dependencies to audit. That is listed in `notApplicable` and is not unfinished. The broken-link check (`flows.link_unresolved`) has route rules only for Next.js and Vite. On any other stack it is listed in `notApplicable` with the reason "no route rules for this stack, so the AI flows pass reviews links", and it is not unfinished. A Next.js or Vite app with no routes found still lists it as not run. A run is also unfinished without a valid `map.json` whose scope plan carries the scan's fingerprint.

The fingerprint hashes every file a scan may read. These are tracked files and untracked files that are not ignored (never `.stanch`, `.git` or `node_modules`). `stanch report` recomputes it and compares it with the scan, the plan and every AI envelope, so an edit or a new file after the scan makes the run unfinished and nothing is marked `gone`.
3. Without a blocker, a critical but only likely finding about a promise the claims pass could not judge also gives `inconclusive`.
4. Otherwise the verdict is `go`.

Promises and findings. The claims pass cannot see what the other passes find, so after the merge the report links a README promise judged kept or cannot_tell to a medium or higher finding of another pass when both name the same subject (password hashing, rate limiting, encryption in transit, row-level security, admin-only access, secrets kept out of code, webhook verification). The promise is then shown as broken in the claims list, with the existing finding cited. The link never creates a finding, never changes a severity or the verdict, and skips a claim that is only a tagline or headline (no verb or never, always, only, all). This link is a heuristic on words, not a parser, and a subject outside that list is left to the claims pass.

A missing or broken step never counts as zero findings. A `go` means no blocker was found and the required coverage finished. It is not a promise that the app is safe.

The markdown report starts with the verdict and one sentence of why, then "Fix these first": at most five critical or high problems, most urgent first, one line each with the plain title, the file and the first action (the HTML report has the same list above its groups; with no critical or high problem both say so in one sentence), then "The most urgent problems in detail" with at most five items, then findings grouped by cause, what was checked, what could not run, and a "Need a hand?" section. `report.html` is a simpler page for a person to read. It has no script and no network calls, uses native folds, follows the light or dark setting, and opens every fold when printed. In order it shows a small table (Client, Repository and commit, Checked on with the check type, Objective, Code copy), the verdict with one sentence on what is open today and the counts, then the problems in four groups by urgency (Do today, Before launch, Soon, When you can), then "About this check". Each problem shows its title, a "Do this" first step and one grey line with severity, first place (and N more), effort and id. Why it matters, who fixes it, the steps, every place and what Stanch saw are folded in Details.

The Client and Code copy rows appear only when given. `--client=NAME` adds the client, `--code-deleted-on=YYYY-MM-DD` adds "Deleted from our machine on YYYY-MM-DD" (a real calendar date such as `2026-12-08`; anything else stops the command), and `--objective=TEXT` replaces the default objective ("Find what must be fixed before real customers use the app"). A run for your own app needs none of them. An unknown `--` option stops the command, so a typo never drops a row silently.

Some AI findings are capped. A finding that says a route lacks authentication and is rated high or critical needs a reason the route should not be public, or it is capped at medium. A logic finding needs a concrete failing scenario, or it is capped at medium and marked likely. The logic pass prompt also carries a fixed checklist of three questions asked of every file it reads, with no extra AI call: validated once, used twice (a value checked, then re-read or used again unchecked), an empty filter means all (an empty or missing filter widening to every row), and read then write (state read, then written on a stale value). Each has its own `ai.logic.*` slug and still needs a file, a line and a concrete scenario.

## The findings memory

Findings are remembered between runs in `.stanch/state.json`, with every change appended to `.stanch/events.jsonl`. The commit id stored there, and the base commit in a fix scope, can come from the scanned repository, so Stanch hands either to git only when it is a full commit id of 40 or 64 hex characters. Anything else is ignored for rename tracking and refused in a fix scope. This stops a stored value such as `--output=<path>` from being read by git as an option. Stanch does not pass `--end-of-options`, because it needs git 2.24 and Stanch states no minimum git version.

Ids look like `S-001` and are never reused. A finding keeps its id when its key matches. The key is built from the check id, the check version, the resource, a hash of the matched text and an occurrence number. The file path is not part of the key, so a finding follows a file that is renamed in git or whose old path no longer exists. When Stanch cannot tell, it makes a new id and flags the old one as possibly moved. A finding found only by an AI pass has no stable matched text, so a model that quotes different lines on a rerun can produce a new id.

Statuses.

| Status | Meaning |
| --- | --- |
| `open` | Seen and not handled. |
| `in_progress` | A fix is being made. |
| `fixed` | A fix is committed and waits for the fresh re-check. |
| `verified` | The fresh re-check said the problem is absent. |
| `unverified` | A fix was made but proof is missing or negative. |
| `failed` | A fix attempt changed nothing, went out of scope, or added a serious finding. |
| `wont_fix` | You decided to leave it. |
| `rotated_by_user` | You rotated a leaked secret. Only secrets may use it. |
| `gone` | No longer found. |

A finding is marked `gone` only when the run was complete and read the finding's file. An inconclusive run marks nothing gone, and `stanch status` says so. A gone finding that comes back is reopened. Illegal moves, such as `verified` to `failed`, are refused.

## The fix flow

1. `fix-prepare` refuses a secret and prints the rotation steps instead. It also refuses when the file has uncommitted changes, when the file is protected, or when the branch or worktree already exists.
2. It makes a worktree beside the project, in `.stanch-worktrees/<project>-<id>`, on a new branch `stanch/fix-<id>` from the current commit. Your working folder is not touched. It also takes a baseline scan.
3. One fixer subagent works inside the worktree. A guard hook runs before every Edit, Write, MultiEdit and NotebookEdit there. It is active only for a valid `.stanch-fix/scope.json` in the folder `fix-prepare` made, while that finding is `in_progress` in the store. Any other folder, even under `.stanch-worktrees`, is left alone. When active it denies a write outside the finding's file, outside new files in its folder, through a symlink, or to a protected path.
4. Protected paths are always denied. They are tests and specs, `.stanch` folders, `.git`, env files, lockfiles, CI files, Docker files, migrations (except new migration files for database findings), and Stanch's own plugin files.
5. `fix-finish` checks the diff again and inspects the staged diff for credentials (the secret formats Stanch knows, passwords in URLs, hardcoded password and token values). If it finds one it refuses, commits nothing and gives `failed`. Otherwise it commits with `fix(stanch): <id> <title>` and scans the worktree. New critical or high findings give `failed`. A check that still reports the finding gives `unverified`. The finding's check must also have completed in both the baseline and the post-fix scan (scan status `done`, and the check not in `notRun`). A crashed or skipped check gives `unverified`, never `fixed`. Otherwise the status is `fixed`.
6. A fresh subagent, with no view of the fixer's reasoning, answers one question and writes `.stanch/verify-<id>.json`. `fix-verify` marks the finding `verified` only when the post-fix check was complete (`checkComplete` in `result.json`) and that file carries the `run` token `fix-finish` printed, names this commit and this check and says `absent`. `fix-finish` and `fix-verify` take the scope and the result only from the state folder. A missing, stale or partial file means unverified.
7. You review the branch with `git diff main...stanch/fix-<id>` and merge it yourself, or remove it with `git worktree remove` and `git branch -D`. Stanch never merges and never pushes.

## Versions and updates

`package.json` holds the one version. `.claude-plugin/plugin.json`, `package-lock.json` and the README badge are written from it by `scripts/sync-version.mjs`, and a test fails when one disagrees. Claude Code updates the plugin when `plugin.json`'s version changes. To update, turn on auto-update for the `stanch` marketplace in `/plugin` (Marketplaces tab) or run `claude plugin update stanch@stanch`. The report's About this run section starts with "Stanch version X.Y.Z ran this check", read from `package.json` when the report is built. The release steps are in [CONTRIBUTING.md](../CONTRIBUTING.md).

## Files Stanch writes

| File | Written by | Contents |
| --- | --- | --- |
| `.stanch/scan.json` | scan | Checks, findings, scope, tool versions and the project fingerprint. |
| `.stanch/map.json` | scan | Routes, claims, the scope plan with its shards and the files it did not read (`scopePlan.notRead`), the route and handler entry points of any language (`entryPoints`), the mobile hand-offs (`mobile`) and the coverage table (`coverage`). |
| state folder `baseline.json` | report | Left by a complete full check: the date, commit, file hashes and AI findings a re-check compares with. |
| `carried.json`, `checklist.json`, `earlier.json` (state folder) | scan --recheck | The earlier review a re-check keeps, and the checklist the passes answer. Removed by every other scan. |
| `.stanch/ai-<pass>.json` or `ai-<pass>-<n>.json` | AI passes | One envelope for each shard. The report reads it only when its `fingerprint` and its `run` token match the scan's. |
| `.stanch/report.md` and `.stanch/report.html` | report | The report, mode 0600. |
| state folder `state.json` | report and fix | The findings memory. |
| state folder `events.jsonl` | report and fix | The append-only change log. |
| state folder `state.lock` | any writer | Held while a process writes, removed after. |
| `.stanch/verify-<id>.json` | the fresh check | Proof for one fix. It must carry the `run` token `fix-finish` printed. |
| `fix-<hash>.json` (state folder) | fix-prepare, fix-finish | The fix's scope, the rescan result and the run token. `fix-verify` reads these, never the files in the worktree. |
| `.stanch-worktrees/<project>-<id>/` | fix-prepare | The fix worktree, next to the project folder. Inside it `.stanch-fix/` holds `scope.json`, `baseline.json` and `result.json`. |
| branch `stanch/fix-<id>` | fix-prepare, fix-finish | The fix commit. |

The state folder is `$STANCH_STATE_DIR/<hash of the project path>`, by default `$XDG_STATE_HOME/stanch/<hash>` (`~/.local/state/stanch/<hash>`), mode 0700. Stanch reads `scan.json`, `map.json`, `checklist.json`, `carried.json`, `earlier.json`, `baseline.json` and the findings memory (`state.json`, `events.jsonl`) only from there, never from the project's `.stanch` folder, which a repository can ship with any content. Scan and map are also copied to `.stanch/` for the AI passes and for you. It is refused when it is or resolves inside the project, when a link (not owned by root) is on its path, or when it is not owned by you or others can write to it. Inside a sandbox that cannot map a folder's owner, a sticky world-writable folder above it counts as safe only when it is the top-level `/tmp` or `/var/tmp`. Nothing in it is committed or shared, so a re-check on another machine or in CI has no earlier full check and runs a full check.

The `.stanch` folder is mode 0700 and its files 0600 (also `.stanch-fix` in a fix worktree). Stanch creates them that way and corrects older ones on every run. On Windows modes do not apply. Add `.stanch/` to your `.gitignore`.

A scanned repository can commit anything, including `.stanch` as a link. Every command checks `.stanch` first and stops with a plain message when `.stanch`, or anything inside it, is a link, has more than one hard link, or is not a plain folder or file. Stanch creates its files without following links, so nothing is read, rewritten or created through a link. The check covers `.stanch-fix` in a fix worktree the same way. Delete the link and run the command again.

Every read of a file of the scanned repository, by the scan, the fingerprint, the lockfile step and the re-check, goes through one function. It refuses an absolute path, a `..`, a link anywhere on the path and anything that is not a plain file, so a tracked link to a file outside the repository is skipped and never read. A fix worktree's `scope.json` is repository data too: `fix-finish` and `fix-verify` use its `projectDir` only when it is the folder you started the command for, and stop otherwise.

Threat model: the scanned repository is hostile, the local user is not. Stanch checks each path part with lstat and opens with O_NOFOLLOW and fstat on the open descriptor, but the check and the open are separate steps. A second local user who swaps a checked parent folder for a link in between is out of scope. Node cannot open relative to a folder descriptor, so this window stays. Keep your project folders private to your own account.

Stanch masks known secret formats and credential-shaped values in its scan, map, state, event and report output. Masking is pattern-based and can miss other secrets. That covers `scan.json`, `map.json` (claims included), `state.json`, `events.jsonl`, `report.md`, `report.html` and what the commands print. Masking covers the known key formats, `password`, `token` and `secret` assignments of any length (under a key that is a file name, such as `auth.json`, `auth.sh` or `secret.env.local`, only a line reference is left alone: digits, optionally `:digits`, then at most the punctuation a diagnostic prints after a location, as in `AuthController.php:47: error`, `auth.ts:47:3: message` or `auth.ts:47!`. A file name has a dot and a known code or config extension, or a known extension followed by one environment or backup suffix such as `.local` or `.production`. Any other value is masked), and the whole user part of a URL (`scheme://user:password@host`, except a bare `git@`). Only Stanch's own tokens, such as `[credential secret, 12 chars]` or `sk_l[masked]`, count as already masked. `...` inside a value does not. AI agents write their envelopes themselves, so the report masks every string of every envelope and verify file on read, before using or storing it.

Paths in a fix scope are compared as the file system does. They are case-sensitive on Linux, so allowing `src/foo.ts` does not allow a tracked `src/FOO.ts`. On macOS and Windows a path is first mapped to the spelling git tracks.

## The release gate

`stanch gate <dir> --policy FILE` says whether one exact commit passes the checks you asked for. It is early, works on Linux only, and calls no model. Passed means those checks passed on that commit. It does not say that the app works.

1. **It runs your project's code.** Nothing else in Stanch does. Your policy file chooses the commands, and it must sit outside the project, so a project can never choose what runs on your machine.
2. **It checks a clean copy.** The folder must be the top of a git repository with everything committed. The commit is copied to a private temporary folder, and each check starts from its own copy. Submodules, Git LFS files and links that lead out of the project are refused. Ignored files are not copied.
3. **A check is not locked in.** It gets an empty home folder, its own temporary folder and a short environment, so ordinary writes stay in the copy. It still runs as you, with your access to files and the network, so use test data and test services. Never put a password in a command.
4. **A check must prove it can fail.** It names a patch that plants a fault. The gate runs the check again on a copy with that fault, and a check that does not notice counts as not checked.
5. **What it keeps.** Each run writes a record and its logs to a private folder under Stanch's state folder. Known kinds of keys and passwords are masked first, which cannot cover every secret, and files that a check writes itself are not touched.
6. **What it cannot stop.** A program that leaves its process group, or a container it starts, can outlive the check, so do not list such a check. If the gate itself is killed, its temporary folder can stay behind.

The policy file is JSON.

```json
{
  "version": 1,
  "project": "shop",
  "env": { "GOCACHE": "/home/me/.cache/go-build" },
  "prepare": [{ "run": ["npm", "ci"], "timeoutSeconds": 600 }],
  "checks": [
    {
      "id": "tests",
      "areas": ["runtime", "business-logic"],
      "method": "runtime",
      "run": ["node", "--test", "--test-reporter=tap"],
      "toolVersion": ["node", "--version"],
      "timeoutSeconds": 600,
      "mustMatch": "^# fail 0$",
      "tests": "^# pass (\\d+)$",
      "limits": "Only what the tests cover.",
      "canary": { "patch": "canaries/price.patch", "expect": "not ok .* price" }
    }
  ],
  "notApplicable": [{ "area": "database", "reason": "It keeps none." }],
  "accepted": [{ "area": "release-gate", "reason": "I read the review myself.", "until": "2027-01-15" }]
}
```

| Field | Meaning |
| --- | --- |
| `areas` | What the check covers. Required areas are `wiring`, `contracts`, `errors`, `business-logic`, `database`, `concurrency`, `runtime`, `test-quality`, `regressions`, `security`, `build`, `configuration` and `done-check`. The others are `simplicity`, `performance`, `rechecks`, `after-release` and `self-check`. |
| `method` | `static` or `runtime`. A runtime check also needs `mustMatch` and `tests`. |
| `run` | The program and its arguments, started without a shell. |
| `mustMatch` | Must appear in the output, so a run that ended early does not pass. |
| `tests` | Counts the tests that ran, one for each match, or adds up the numbers it captures. Zero fails the check. |
| `canary` | The patch, next to the policy file, and the message the check prints when it notices the fault. |
| `accepted` | An area you release without checking, until the end of that day in UTC. It never excuses a failure. |

The gate decides two more required areas itself. `evidence` passes when the record was written. `release-gate` is not checked yet, so a run passes only when you accept that.

It exits 0 when it passed, 1 when a required area failed, 2 when a required area was not checked, and 3 when the folder or the policy was refused.

## Language coverage

Stanch never says "supports every language". It says what it did, per language, at three levels, in [languages.md](languages.md) and in `map.json` `coverage.languages`. Reports show it when coverage data is available.

1. Rule-checked. Plain code rules, no AI: secrets in any text file, settings files, the dependency files below, and the mobile source checks below.
2. AI-reviewed. An AI pass may read the file. This covers JavaScript and TypeScript, Python, Go, Java, Kotlin, C#, PHP, Ruby, Rust, Swift, Dart, Elixir, Scala, C and C++, and SQL. There is no parser behind it, so quality varies with the language. In a full check, eligible non-test HTML, Vue and Svelte pages can be planned for the flows pass. Landing-page promises can also be planned for the claims pass. The full or light plan records source files excluded from its AI review and their reasons.
3. Deep. Route and sign-in rules for a named framework: Next.js or Vite with Supabase, Express, FastAPI, Flask, Django, Go net/http, gin, echo, chi, Rails, Laravel, Spring, Ktor, ASP.NET, axum, actix, Phoenix and Vapor.

Stanch excludes recognized vendored, generated and build output: the folders `vendor`, `Pods`, `.gradle`, `.dart_tool`, `_build`, `DerivedData` and `.build`, and `target`, `deps`, `obj` and `bin` when a `Cargo.toml`, `pom.xml`, `mix.exs` or `.csproj` beside them shows they are build output, and generated names such as `*.pb.go`, `*_pb2.py`, `*.g.dart`, `*.freezed.dart` and `*.Designer.cs`. The report summarizes what it detected.

### Ranking files for the AI passes

`map.json` `entryPoints` lists the routes and handlers a small pattern table finds, each with its framework, file, line and `guard`. `guard` is `seen` when an auth marker (a decorator, attribute, middleware or filter name) sits near the route and `none-seen` when it does not. It is a heuristic and a lead for the AI pass, never a verdict. Each pass uses its own selection and ordering rules. See [Light and full modes](#light-and-full-modes). In a full or light plan, `scopePlan.notRead` lists source files excluded from the AI plan and their reasons (`test file`, `no entry point or risk word matched`, `below the light-check cut`). When coverage is available, the report shows up to 40 paths and counts the rest.

### Dependency advisories

Stanch finds `npm`, `osv-scanner` and `trivy` on your PATH and starts each by its full path. A PATH entry that is empty, relative or inside the scanned project is skipped, so a program committed to the project is never started. On Windows npm is started as `node` with npm's own `npm-cli.js`, because Node cannot start a `.cmd` file without a shell. The same holds for a worktree's main checkout and a submodule's owner. A tool path with a folder part, given in the scan options, is used as given. npm audit, osv-scanner and trivy each run in a temporary folder that holds only a copy of the file they read, never in the project folder. osv-scanner and trivy are given empty configuration files by flag, so a project's `osv-scanner.toml`, `trivy.yaml`, `.trivyignore` or `.npmrc` cannot hide an advisory or send a token. A lockfile that is a link, or cannot be copied, is reported as not checked. When both `npm-shrinkwrap.json` and `package-lock.json` exist, npm reads the shrinkwrap, so that is the file Stanch audits and records as `npmAuditLockfile` in the scan tools, and the `package-lock.json` it ignores goes to osv-scanner. Lockfiles and source files a project's `.gitignore` names are still scanned.

With advisory checks enabled, Stanch uses npm audit for the root `package-lock.json` and may call osv-scanner for other supported files. If the root npm audit succeeds, Stanch skips osv-scanner findings for the root `package-lock.json` only, so it is not reported twice. Findings from any nested `package-lock.json` (for example `web/package-lock.json`) are kept, because npm audit never read those files. Supported files include package-lock.json, yarn.lock, pnpm-lock.yaml, bun.lock, go.mod, requirements.txt, poetry.lock, Pipfile.lock, pdm.lock, pylock.toml, uv.lock, Cargo.lock, Gemfile.lock, composer.lock, pom.xml, gradle.lockfile, packages.lock.json, packages.config, pubspec.lock, mix.lock and conan.lock. Go is read from `go.mod`, because osv-scanner does not read `go.sum`. `requirements.txt` and `pom.xml` are manifests, so their versions are best effort. A Gradle build with no `gradle.lockfile` gives nothing to check.

A dependency manifest with no lockfile in its own folder or a parent folder is reported as not checked, which makes the verdict inconclusive, never go. The line says plainly which manifest and why, for example "pyproject.toml: advisories were not checked because there is no lockfile (poetry.lock, uv.lock, pdm.lock, pylock.toml or requirements.txt)", and the report never says everything ran. That covers `package.json`, `composer.json`, `Gemfile`, `Cargo.toml`, `pubspec.yaml`, `pyproject.toml` and `setup.py` (a `requirements.txt` counts), `Pipfile`, `mix.exs`, `build.gradle` and `build.gradle.kts`. A manifest that lists packages gets a medium finding `config.no_lockfile` as well, so the gap is counted and not only noted. Commit the lockfile, or for Gradle turn on dependency locking (`./gradlew dependencies --write-locks`), and scan again. One exception: in a Flutter, React Native or Expo app (the platform detection of the mobile checks), the Android wrapper files `android/build.gradle` and `android/app/build.gradle` (and `.kts`) beside the app's `pubspec.yaml` or `package.json` are not blockers. They are listed in `scan.json` `notApplicable` and in the report's "Check by hand" section (after "Not checked", left out when empty, never part of the verdict) with the command `cd android && ./gradlew dependencies --write-locks`, because the app's real dependencies are in `pubspec.lock` or the JS lockfile, which are covered only if those files were scanned (the note says so and does not claim they were). A plain Java or Kotlin app, or a Gradle file anywhere else, stays not checked. The note is recorded on every path, with `--no-audit`, with no scanner installed and with an audit snapshot too, and a missing lockfile keeps the verdict inconclusive whatever the snapshot says. A manifest counts as listing packages by its own ecosystem's rules: `package.json` (dependencies, devDependencies, optionalDependencies, peerDependencies; a package named `php` or `ext-json` is an ordinary npm package), `composer.json` (require and require-dev, minus Composer's platform packages `php`, `hhvm`, `ext-*`, `lib-*` and `composer-*-api`, for Composer only), `Gemfile` (`gem 'x'`, `gem("x")` and `gemspec`), `Cargo.toml` (`[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`, `[workspace.dependencies]`, `[target.<cfg>.dependencies]`, `[dependencies.<name>]`, quoted names and inline tables), `pyproject.toml` (PEP 621 dependencies and optional-dependencies, PEP 735 dependency groups, Poetry and PDM or uv dev dependencies; a tool-only file lists none) and `setup.py` (`install_requires`, `extras_require`, `setup_requires`, `tests_require`; none means none), and `Pipfile` (`[packages]`, `[dev-packages]`). A manifest that cannot be parsed, or builds its list at run time, counts as listing packages. The other manifests always count. `npm-shrinkwrap.json` is a recognised npm lockfile. The finding's fix names the lockfile of the detected manager: `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` or `bun.lock` from the `packageManager` field of `package.json` (npm by default), `poetry.lock`, `pdm.lock` or `uv.lock` from the `[tool.*]` table of `pyproject.toml` (otherwise `requirements.txt`, the same as for `setup.py`, because setuptools has no lockfile), and `composer.lock`, `Gemfile.lock`, `Cargo.lock` and so on. The report has one display label for this check ("Dependency lockfiles") and another for the advisory check ("Known holes in dependencies"); a check that did not run is never listed under "What passed".

osv-scanner cannot read `Package.resolved` (Swift) or `Podfile.lock` (CocoaPods). When Trivy is installed, Stanch runs `trivy fs --scanners vuln --format json --quiet <file>` on them. Otherwise each file is reported as "not checked: osv-scanner cannot read it and Trivy is not installed", which makes the verdict inconclusive until it is checked. `bun.lockb` stays unread.

Each dependency finding lists its advisories in the evidence with every alias osv-scanner gives, for example `GHSA-xxxx (CVE-2024-0001, PYSEC-2024-1)`, so a CVE search finds it. Up to five advisories are shown per package, with a count of the rest. Trivy names each vulnerability once, so that one id is printed. npm audit findings keep the GHSA id npm gives.

### How a key is judged

A key-shaped string is first a candidate (the format table in `src/config.ts`), then Stanch checks its key structure in `src/key-structure.ts`, the way gitleaks and trufflehog do: the provider's own prefix, alphabet and minimum length (AWS ids use only A to Z and 2 to 7), and words or runs only a made-up value has (a placeholder word, one repeated character, an alphabet run of 24 or more). Entropy is not a test: a key with a known provider prefix, length and alphabet keeps its severity whatever its entropy. None of the matched providers publishes a checksum, so none is checked. A match with an invalid structure stays in the report as low, likely, and its title says "invalid key structure" and why. A key of valid structure keeps its full severity wherever it sits, because a real key pasted into a test is still leaked. (AI findings are different: one in a test, spec, fixture or mock path is capped at low, unless "prod" is in the path or the file is a seed, a factory or a compose file, which keep their severity, so a path that is both, such as `tests/seeds.test.rb`, is not capped. Backslashes are read as slashes. The cap runs once, on the merged list, so carried, restored, checklist and claim findings get it too. Scan findings, compose findings included, are never changed by it.) In a test or fixture file, an example file or a documentation file its title only gains the note "found in a test or fixture file" (or example, or documentation file). The same rules apply to keys found in git history, where a key in a test, example or documentation file is likely rather than certain. An invalid-structure finding has its own headline ("Something shaped like a secret key is written in your code, but it is not a valid key") and no rotate advice: it says to check whether it is real and to replace it with a placeholder if not. A private key block is judged as a whole: the BEGIN line, a body that is one valid base64 string (RFC 4648: the 64-character alphabet, a length that is a multiple of 4 and `=` padding only at the very end) of at least 64 characters, and an END line with the same label (encrypted-block header lines such as `Proc-Type` and the escaped newlines and quotes of a source string are ignored). A body that is too short, has no matching END line, or is not valid base64 is an invalid structure and goes to low, each block on its own even when several share a line, so a test string such as a cut paste after a BEGIN line is not called a leaked key. The minimum follows the gitleaks private-key rule (https://github.com/gitleaks/gitleaks/blob/master/cmd/generate/config/rules/privatekey.go). Stanch never calls the provider to check a key is live. A file with more than 200 BEGIN lines is judged for the first 200 only, is listed as not fully checked, and the rest keep their severity. What this does not do: a block found in git history is judged by its BEGIN line only, so it keeps its severity.

### Mobile source checks

These checks read source and config files in the scan scope, including eligible uncommitted files: Android (`AndroidManifest.xml`, `res/xml` network configs, `res/values` strings, `build.gradle` and `build.gradle.kts`), iOS (`Info.plist`), Expo (`app.json`, `app.config.*`, `.env` files), Flutter and native source, and Firebase rules. They skip test paths and Android `src/debug`. They never read a built app.

| Check id | Finds |
| --- | --- |
| `secrets.mobile_bundled_key` | An `EXPO_PUBLIC_` variable named like a secret (not publishable or anon), a secret-named `String.fromEnvironment` or `--dart-define`, and a secret-named Info.plist key or Android string with a value. A Dart or native constant with a secret name and a literal is caught by `secrets.hardcoded_credential`. |
| `config.mobile_token_storage` | A token, session, password or refresh value saved with AsyncStorage, SharedPreferences or UserDefaults. SecureStore, flutter_secure_storage, EncryptedSharedPreferences and Keychain are fine. |
| `config.android_cleartext` | `usesCleartextTraffic` true, or a network security config that allows cleartext for every address or for a domain other than localhost. |
| `config.ios_ats_exception` | `NSAllowsArbitraryLoads` true, or an insecure-http exception for a domain other than localhost. |
| `config.tls_bypass` | An SSL error handler that continues, an always-true host name verifier, an empty trust manager, a Dart `badCertificateCallback` that returns true, and a Swift `URLCredential(trust:)` in a challenge handler (likely, not certain). |
| `config.android_debuggable` | `android:debuggable="true"` in the main manifest, or `debuggable true` in a release build type. |
| `db.firebase_rules_open` | Firestore or Storage rules with `allow ...: if true`, test-mode rules open until a date, Realtime Database `.read` or `.write` true, and a sign-in-only rule on a wildcard path. |
| `config.firebase_public_key` | A Google API key (`AIza...`) that is the Firebase key field (`apiKey`, `API_KEY`, `current_key`) of one of three named client config files: `firebase_options.dart`, `google-services.json`, `GoogleService-Info.plist`. Low, never a blocker: these keys ship in every client by design. Advice is to restrict the key and rely on Firebase rules. Each key is judged by its own field, so `geminiApiKey` or `serverApiKey` in those files is still reported. A Firebase marker or `firebaseConfig` in any other file proves nothing: the same key shape anywhere else, a web `firebaseConfig` included, is reported as a hardcoded credential. In a `.env` file only the exact name `FIREBASE_API_KEY` (optionally prefixed `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_` or `PUBLIC_`) is read as the public key. | low likely |

Two things need judgement, so Stanch hands them to the AI passes through `map.json` `mobile` and does not decide them itself. `mobile.premiumHints` lists places where the app decides premium or purchase state on the device, and the money-data pass checks whether the server or a database rule enforces it (`ai.money-data.client_only_premium`). `mobile.deepLinks` lists declared deep links with their `autoVerify` state, and the access pass checks whether the handler skips sign-in or trusts the link's parameters (`ai.access.mobile_deeplink_no_auth`).

## What leaves the computer

1. The code Claude reads goes to Anthropic under your own Claude terms, as in any Claude Code session.
2. `npm audit` sends package names and versions to your npm registry, which is `registry.npmjs.org` by default and is read from your own npm settings (your home `.npmrc` and your environment). Stanch runs npm in a fresh temporary folder that holds only copies of `package.json` and the lockfile and an empty `.npmrc`, so a `.npmrc` in the scanned project can neither choose the registry nor receive a token from your environment. The folder is removed afterwards.
3. `osv-scanner`, when installed, sends package names and versions to `api.osv.dev`.
4. `trivy`, when installed, downloads its vulnerability database from `ghcr.io` and `mirror.gcr.io`. It sends no package names. All four hosts are declared in `plugin.json` under `network.hosts`.
5. Nothing goes to Nyladic. Stanch has no server and no account.

## Limits

1. Stanch reads project files and git history. It cannot inspect dashboards, hosting settings or runtime environment values. Findings that depend on unseen information can remain uncertain.
2. It does not attack your app, and it runs your project's code only when you type `stanch gate`.
3. AI passes can miss things and can be wrong. Likely findings are a prompt to look.
4. A pass file list is at most 25 files for each shard, ordered by risk.
5. Stanch never edits a secret. You rotate it.
6. A fix touches one finding in one file. A change that needs several files needs a person.
7. The findings memory keeps the last 50 runs.
8. Node 20 or later is needed, and a fix needs a git repository with at least one commit.

## Supported stacks

Next.js or Vite with Supabase gets the deepest stack-specific checks. Other stacks get the applicable generic checks and language-specific rules. The verdict depends on coverage and findings, not the stack name. A complete full run on another stack can receive `go`.

## Ids and help

Ids are shown as S-001. Lowercase works, and leading zeros are optional, so `s-001`, `S-001`, `s001` and ` S-1 ` all mean S-001, in `/stanch:fix` and in `fix-prepare`, `fix-finish` and `fix-verify`. An id that does not exist prints the closest open ids.

Every slash command first runs `node --version` and stops with a plain message when Node is missing or older than 20.

Stanch is free and runs on your own Claude. Most of this you can fix yourself, and /stanch:fix helps.

Stuck on anything, a key to rotate, a dashboard setting, a fix that will not pass? Write to hello@nyladic.com. A person reads every message and replies within two days.

Built your app with an AI app builder and cannot run plugins? Send us the repository link and we will run the check for you.

## Noted, not counted

Some scan results are explained but never counted, so they cannot change a verdict: a test-mode payment key (a `sk_test_` style key) in a test path, a Firebase client key (public by design, with a pointer to the Firebase rules finding when there is one; only the key field of a named client config file; a web `firebaseConfig` in a source file is reported). They appear in the report under "Noted, not counted". A downgrade needs the value's kind and its location to agree, never the location alone: a live key in a test folder keeps its full severity and only gets the note "found in a test or fixture file", a test key outside tests stays low, a weak default database password in a compose file is at most low only when the database port is bound to loopback or not published. Server keys (service role, live payment, AI provider keys), real credentials in git history, signing secrets, auth library keys and peppers, and default passwords on a production path stay at their full severity.
