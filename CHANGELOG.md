# Changelog

## [Unreleased]

1. `report.html` is a simpler page. It has a small table, the verdict, the problems in four groups by urgency (Do today, Before launch, Soon, When you can) each with a "Do this" step, and an "About this check" section. Details are folded and it needs no script.
2. `stanch report` takes `--client=NAME`, `--objective=TEXT` and `--code-deleted-on=DATE` for the optional table rows.
3. The page no longer carries the embedded JSON, the filters or the two-pane layout, and the glossary is folded under About this check. The plain text report and the JSON files are unchanged.
4. The HTML report lists unresolved failed or unverified fixes again, under About this check, so a fix a partial scan did not rediscover is no longer missing from the page. It matches the Markdown report.
5. `--code-deleted-on` must be a real date written YYYY-MM-DD. An impossible date such as 2026-02-31 or text that is not a date stops the command with a clear error, so a wrong date never appears as fact in the report.

## 0.2.1 (2026-12-01)

1. A file built to make a pattern backtrack can no longer slow the scan. The 'use client' check is a plain scan now, and the policy role pattern is flat.
2. Every pattern built from a name found in your code escapes that name in full, through one shared helper.
3. The plugin file carries the fields the Claude plugin directory asks for, and the README says how to update.

## 0.2.0 (2026-12-01)

1. The source is TypeScript in `src/` and `bin/`, compiled to a committed `dist/`. Behaviour is unchanged, and nothing changes for users, who now need Node 20 or newer.

2. Stable finding ids (S-001 and so on) kept across runs in a local store under `.stanch/`, with a status for each problem.
3. Four commands, `/stanch:check` (and `/stanch:check full`), `/stanch:status`, `/stanch:report` and `/stanch:fix S-001`. `/stanch:fix S-001` fixes one problem in a separate git worktree on its own branch, with a guard on which files can change, a full re-check and a fresh-context check. The user merges.
4. `stanch status` shows counts and the next open problem.
5. A readable report with the verdict first, at most five things to fix first, one item per root cause, and a self-contained report.html.
6. A "Need a hand?" section at the end of the report, listing items that need a person and how to write to us.
7. Six AI passes (access, money and data, flows, claims, logic, general) run in foreground shards, with a completeness check.
8. More deterministic checks, including deploy settings, and less noise.
9. Marketplace file so the plugin installs from the GitHub repo.
10. Ids are not case sensitive (`s-001`, `s001` and ` S-1 ` mean S-001), and an unknown id lists the closest open ids.
11. Every command first checks for Node 20 or newer and stops with a plain message.
12. Release fixes from review.
    1. Passwords in URLs, short passwords and any supported secret form are masked before they reach `map.json` claims, `scan.json`, the store, the report or stdout. The report masks every AI envelope and verify file string on read.
    2. `...` in a value is no longer taken as already masked. Only Stanch's exact redaction tokens are.
    3. `fix-finish` inspects the staged diff for credentials and refuses before committing.
    4. A skipped deterministic check (advisories without a lockfile, `--no-audit`, an audit failure, git history skipped) makes the run unfinished and marks nothing gone. A project with no `package.json` is not applicable.
    5. A valid map with a fingerprint-bound plan is required. The fingerprint covers untracked files, and the report recomputes it, so stale scans and AI results are unfinished.
    6. A fix is `fixed` or `verified` only when its check completed in the baseline and the post-fix scan.
    7. Fix scope paths are case-sensitive on Linux.
    8. The fix guard activates only for a real in-progress Stanch fix, not any folder under `.stanch-worktrees`.
    9. `.stanch` is created 0700 and its files 0600, and older ones are corrected.
    10. Tests run as `node --test dist-test/test/*.test.js`, so fixture files are never run as tests.
13. Second review fixes.
    1. Every read of an AI or verify envelope first rewrites the file masked, atomically at 0600. `.stanch/.gitignore` holds `*`, so `git add -A` never stages anything in it.
    2. One shared secret matcher serves the scan sweep, the report masker and the staged check: key and value pairs in every common syntax (JSON, YAML, .env, quoted or bare, escaped), credential-named keys by whole word part, values of any length, URL userinfo. Only exact placeholders are allowed (`changeme`, `your-...-here`, `xxx...`, `<...>`, `${...}`, `example`, empty).
    3. A scope plan must name every required pass with shard file lists that cover its files, and a missing claims list with claim files is unfinished.
    4. The scan fingerprints before reading files and again after the checks. A difference makes the scan partial ("files changed during the scan").
    5. A fix's check must be in the `checked` list of both scans. An AI-only check stays unverified until a valid fresh verify file says it is absent.
14. Reference and architecture docs, a contributing guide, CI (tests on three Node versions and three systems, syntax and PR title checks, gitleaks, CodeQL, dependabot), issue and PR templates, and declared network hosts in plugin.json.
15. report.md and report.html agree on the problem count. The markdown headline had counted only critical and high problems, while the page counted all of them. Both now read one list, built in `src/report/problems.ts`.
16. The TypeScript clean pass changes output only on malformed or unusual input.
    1. A `package.json` with one wrong-typed field is no longer dropped whole. Each field is read on its own, the good ones are kept so dependency checks still run, and the bad field is reported in the scan errors.
    2. A `vercel.json` header group with no `source` now names the resource `vercel.json` instead of `vercel.json undefined`.
    3. A non-numeric shard `n` in a plan falls back to the shard's position, a non-string claim text falls back to the map text, and a null `excluded` entry no longer throws.
    4. `stanch report` prints the plain error text for anything thrown that is not an `Error`.
    5. The fix guard refuses a write whose `file_path` is present but not text, and never falls back to `notebook_path` for it. A wrong-typed `cwd` is ignored, and the denial text for unreadable input is plainer.
    6. A verify envelope with a wrong-typed field is read field by field, so the answer is judged on what it says rather than refused whole.
    7. Compiler and lint settings are stricter, and the committed `dist/` is rebuilt from them.

Windows and git identity, from the first public CI run.

1. `/stanch:fix` works on Windows. Git and Node spell the same folder differently there, and every fix was refused before.
2. Files with Windows line endings are read the same as Unix ones, so checks see the same text on every system.
3. When git has no name or email set, `/stanch:fix` says so and shows how to set them, instead of a bare commit failure.

Known limits in 0.2.0.

1. Fix scope infers case sensitivity from the operating system, which can be wrong on a volume with different rules. The finish check still rejects a tracked out-of-scope change.
2. The fingerprint reads whole untracked files into memory, including large assets the scan excludes.
3. On Windows, the edit guard may refuse a file whose path is written in the old short form, such as `RUNNER~1`. It refuses, so it never allows a wrong edit.

## 0.1.0

1. First audit engine. A deterministic scan, four AI passes and a verdict of go, not yet or inconclusive.
