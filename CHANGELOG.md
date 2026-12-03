# Changelog

## [0.4.0] - Unreleased

1. `/stanch:check recheck` reviews only what changed since the last complete full check. The scan runs in full; the AI passes read the planned files whose bytes changed, new files, the files an earlier open finding names, and the files that import a changed file. Why: a second full run costs as much as the first, and most files have not changed.
2. A complete full run leaves `.stanch/baseline.json` and stores a sha256 of every planned file in `map.json` (`scopePlan.fileHashes`). Why: the hashes are of the file bytes, not of git, so an edit you have not committed still counts as a change.
3. Unchanged files keep the full run's findings with their original ids, marked `carried` with the full run's date, and the report's first lines say how many files changed, how many kept their review, and which files were reviewed again and why. Why: a re-check must never claim more than it read.
4. Files that import a changed file are found by its name or path in import lines. It is a heuristic, labelled in code and report. Why: a changed function can break a caller that did not change, and no parser covers every language.
5. A re-check says a full check is needed, and plans no AI pass, when more than a third of the planned files changed or the scan plan changed. Without a complete full run it says so and runs a full check. Why: a re-check of most of the app is a full check with less proof. The third is a judgement.
6. A re-check can give a go only when the earlier full run was complete, every carried file still has its hash, and every pass that ran finished. Why: a carried review of a file that changed since is not a review.
7. Each re-check pass gets the last run's open findings for its files as a checklist and must answer `still_open` or `fixed` with a code line before looking for new problems. The report rejects an answer with no code line. A finding the user left as `wont_fix` is not raised again unless the lines around it changed. The prompt says a listed finding may be wrong. Why: confirming known findings costs fewer tokens than rediscovering them and keeps their ids stable, and the code, not the old report, decides. Stanch has no "not a problem" status, so `wont_fix` is used.
8. `stanch scan` prints one `estimate:` line before the AI passes of a full check or a re-check: files, subagents, minutes and a cost range at API list prices, from 26 measured runs of 1 and 3 December 2026 (`--model=` prices Sonnet and Haiku). The report's About section shows it beside what the run used. Why: users should know what a run costs before it starts. It is always a range and never a percentage of a plan, because plan limits are not published.
9. `stanch progress` prints one line per review batch, such as "Review batch 2 of 3 done, 14 findings so far.", counted from the shard files already written, and the check skill prints it between batches. Why: a full run takes minutes in silence, and a count of files on disk is a fact where a model's own message is not.
10. A full check now runs the scan first and gives the estimate and the plan warning after it. Why: the estimate needs the plan.
11. Fix: file hashes are stored as a list of `{path, hash}` records (`scopePlan.fileHashes`, `baseline.json`, `scopePlan.recheck.carriedFiles`), not as an object keyed by path. Why: the secret masker reads a key such as `internal/auth/jwt.go` as a credential name and masked its hash, so a re-check counted unchanged auth and token files as changed (found on a Go app). Records keep the masker exactly as strong, since no rule had to be loosened, and a test now fails if any JSON Stanch writes has an object key containing a slash.
12. A re-check asks with its own sentence: "A re-check will review N files and is much cheaper than a full run." `/stanch:check recheck yes` skips the question. Why: it showed the full run's sentence about using much more of your plan, which is the opposite of true for a re-check.

## [Unreleased]

1. `report.html` is a simpler page. It has a small table, the verdict, the problems in four groups by urgency (Do today, Before launch, Soon, When you can) each with a "Do this" step, and an "About this check" section. Details are folded and it needs no script.
2. `stanch report` takes `--client=NAME`, `--objective=TEXT` and `--code-deleted-on=DATE` for the optional table rows.
3. The page no longer carries the embedded JSON, the filters or the two-pane layout, and the glossary is folded under About this check. The plain text report and the JSON files are unchanged.
4. The HTML report lists unresolved failed or unverified fixes again, under About this check, so a fix a partial scan did not rediscover is no longer missing from the page. It matches the Markdown report.
5. `--code-deleted-on` must be a real date written YYYY-MM-DD. An impossible date such as 2026-02-31 or text that is not a date stops the command with a clear error, so a wrong date never appears as fact in the report.

6. Stanch reads and AI-reviews the common languages: Python, Go, Java, Kotlin, C#, PHP, Ruby, Rust, Swift, Dart, Elixir, Scala and C/C++, as well as JavaScript and TypeScript. Why: the scan skipped most of them and the AI passes only took JavaScript, TypeScript, SQL and Python, so a Go or Rails app got almost no review. Vendored, generated and build output stays excluded and is listed.
7. Files are ranked for the AI passes in any language. A small table finds routes and handlers for FastAPI, Flask, Django, Go net/http, gin, echo, chi, Rails, Laravel, Spring, Ktor, ASP.NET, axum, actix, Phoenix, Vapor and Express, notes whether an auth marker sits nearby (a lead, not a verdict), and falls back to sign-in, secret, SQL, command and money words. Why: ranking only knew Next.js routes.
8. Files no AI pass reads are listed, never dropped. `map.json` gets `scopePlan.notRead`, `entryPoints`, `mobile` and `coverage`, and the report prints the files not read. Why: a quiet skip looks like a clean file.
9. The report and README show a three-level table per language (rule-checked, AI-reviewed, deep framework rules). Why: "all languages" would overclaim, and Stanch has not been scored outside JavaScript and TypeScript.
10. Dependency advisories go through osv-scanner for go.mod, requirements.txt, poetry.lock, Pipfile.lock, pdm.lock, pylock.toml, uv.lock, Cargo.lock, Gemfile.lock, composer.lock, pom.xml, gradle.lockfile, packages.lock.json, packages.config, pubspec.lock, mix.lock, conan.lock and bun.lock. Fix: Go was passed as go.sum, which osv-scanner does not read, so Go dependencies were never checked.
11. `Package.resolved` and `Podfile.lock` are checked with Trivy when it is installed, and reported as not checked when it is not. Trivy downloads its database from `ghcr.io` and `mirror.gcr.io` and sends no package names, so both hosts are declared in `plugin.json`. The Trivy flags were written from its documentation and are covered by a fake binary in tests, not yet run against the real tool.
12. New mobile source checks, with no build needed: secrets bundled into the app (`secrets.mobile_bundled_key`), tokens in plain storage (`config.mobile_token_storage`), Android cleartext traffic, iOS App Transport Security exceptions, TLS bypass, debuggable release builds, and open Firebase rules. Client-only premium checks and deep links that skip sign-in are handed to the AI passes with clear instructions. Why: AI-built mobile apps ship these mistakes inside the app, where anyone can read them.
13. The AI pass prompts speak of any language and framework, not Next.js only, and tell each pass to treat `guard: none-seen` as a lead.
14. Fix: test files of Go (`_test.go`), Python (`test_*.py`, `*_test.py`), Ruby (`_spec.rb`), Java, Kotlin, C# and Swift (`*Test.*`, `*Tests.*`) are now treated as tests. Before, only JavaScript test names and test folders were.
15. The verdict no longer depends on the stack. A stack outside Next.js or Vite with Supabase used to be `inconclusive` unless a blocker was found. Now it is a note, and the verdict rests on what was covered: every scan check completed, every planned file read, no unchecked lockfile. A full run outside those stacks plans every reviewable source file for the general pass. Why: a Go, Python, PHP or Rust app whose checks all completed could never get a go.
16. The environment-variable map reads the standard readers of every language Stanch reads (Go `os.Getenv`, Ruby `ENV`, PHP `getenv` and `$_ENV`, Java and Kotlin `System.getenv`, Scala `sys.env`, C# `Environment.GetEnvironmentVariable`, Rust `env::var`, Swift `ProcessInfo`, Dart `Platform.environment` and `dotenv`, Elixir `System.get_env`, C and C++ `getenv`, Deno and Bun), not only JavaScript and Python.
17. osv-scanner 2.7.1 was run for real on go.mod, Cargo.lock, pubspec.lock, composer.lock, Gemfile.lock and requirements.txt. The flags and the JSON output format Stanch uses work as written. Fix: a package with one advisory read "1 known advisories".
18. `/stanch:check full yes` starts a full run at once. Why: a full run waits for an answer to its plan-use warning, so in `claude -p`, scripts and CI it ended before the scan began and wrote no report. The word `yes` is the answer given up front.
19. A finding whose class is the pass name `access` is read as `auth` and the report notes it. Why: the logic pass wrote `access` for 11 real findings across 8 bench apps, so each was dropped and the pass counted as unfinished, which made a go impossible. The logic prompt now names the exact class values.
20. A dependency manifest with no lockfile, such as `composer.json` without `composer.lock` or `build.gradle` without `gradle.lockfile`, is reported as not checked. Why: a PHP app with only `composer.json` was treated as having no dependencies, so its versions went unchecked and the report said nothing.
21. The report groups only findings that are the same problem. Two different checks on one table, route or file are two entries, each with its own heading, why and fix. A rule check and an AI finding of one class at one place, an explicit `same_as`, and secrets in one env file still group. Why: a bench run showed a second and third problem on one resource losing their title, why and fix under one "Found in N places" entry.
22. A committed then removed env file (such as `.env`) now names every credential in it under "Keys to rotate", not only the ones in a known vendor format. Database URLs with a password and signing secrets count, using the same live-value rule as the tracked-file check (a heuristic on the key name and value shape, as there). Why: only the first known-format key was named, so the user rotated one and missed the rest.
28. Git history: example and template env files (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`, `*.example`) never raise a leaked secret for placeholder values (empty, changeme, your-..., xxx, <...>, example, dummy, test, or the variable's own name). A real-looking value in one is low, with "replace with a placeholder". "No longer in the tree" is now checked against the current tree, and a file that is still there says so. Why: a committed `.env.example` was reported as a high leaked secret in a file that was not removed. Every credential of a removed real env file is still named.
29. No finding disappears in the report. A finding folded into another is kept whole and listed under "Found in N places" with its own file, line and title, so a constraint finding, a second CORS finding, a debug profile or a resource leak is never silently dropped. Findings next to each other are merged only when they share a cause (same check and resource, an explicit same_as, or a shared word beside the shared place), not because they sit on the same table or a few lines apart. A "What passed" line is removed when any finding of that check's class, including an AI finding, contradicts it. Why: grouping and merging lost distinct problems, and one report listed CORS as passed next to an AI CORS finding.
30. Promise links only cite and mark. A README promise that another pass's finding contradicts is shown as broken in the claims list with that finding cited, but the link never creates a finding, never changes a severity or the verdict, and ignores a claim that is only a tagline or headline. Why: a marketing headline read as a promise raised a wrong high finding. A claim the claims pass itself judged broken still gets its own finding.
31. In a Flutter, React Native or Expo app, an Android wrapper Gradle file (`android/build.gradle`, `android/app/build.gradle`, and `.kts`) without a `gradle.lockfile` is now a "check by hand" note in `scan.json` `notApplicable`, with the command `cd android && ./gradlew dependencies --write-locks`, and no longer blocks a go. The app is found with the mobile platform detection that already exists. Every other Gradle file without a lock (a plain Java or Kotlin app, or a file outside the app's `android/` folder) is still not checked and blocks. A Flutter app with no `pubspec.lock` still blocks. Why: the app's real dependencies are in `pubspec.lock` or the JS lockfile, which are checked, and almost no such app locks Gradle, so every mobile app was inconclusive.
32. The report (`report.md` and `report.html`) has a short "Check by hand" section after "Not checked", listing each scan note marked by-hand (today the Android wrapper Gradle files of item 31) with its file, the reason and the exact command. It is left out when there are none, and it never changes the verdict. Why: a note only in `scan.json` never reached the user.
23. A Google API key (`AIza...`) in a Firebase client config (`firebase_options.dart`, `google-services.json`, `GoogleService-Info.plist`, a web Firebase config, or `FIREBASE_API_KEY` in an env file) is reported as `config.firebase_public_key`, low and never a blocker, with the advice to restrict the key and rely on Firebase rules. A real secret next to it still fires, and the same key shape in a server file is still a hardcoded credential. Why: these keys are public by design, and Stanch reported them as high leaked secrets, so a normal Firebase app could not get a go. The file test is a heuristic on the file name and Firebase markers.
24. The access, money and data, flows, logic and general pass prompts say that code which checks the environment and refuses or does nothing in production (a seed or demo script that exits in production) is not a production risk, at most low and only when the guard itself is wrong. Code with no guard is still a finding. Why: the passes flagged guarded seed scripts as production risks. A prompt test requires the sentence in every one of the five passes.
25. A README promise that another pass's finding contradicts is now shown as broken, with the finding cited. Example: "passwords are hashed with bcrypt" next to a weak password hash finding. It covers password hashing, rate limiting, encryption in transit, row-level security, admin-only access, secrets kept out of code and webhook verification, and needs a medium or higher finding. The claims prompt says the same. Why: the claims pass runs beside the other passes and cannot see their findings, so the promise stayed unchecked while the code broke it. The link is a word heuristic, said so in the docs.
26. Dependency findings from osv-scanner print every alias of each advisory (CVE, GHSA, RUSTSEC, PYSEC) in the evidence, for up to five advisories per package and a count of the rest. Trivy findings print the id Trivy gives. Why: only the database id was printed, so a user searching a CVE could not find the finding. Also: two non-null assertions in `deps.ts` that lint rejected are gone.
27. The broken-link check (`flows.link_unresolved`) is recorded as not applicable, not as not run, on a stack where Stanch has no route rules (everything except Next.js and Vite). The reason reads "no route rules for this stack, so the AI flows pass reviews links". Next.js and Vite behave as before. Why: on every other stack the scan counted the check as unfinished, which blocked a go for good, although the AI flows pass reviews links on all stacks.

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
