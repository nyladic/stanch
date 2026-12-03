<p align="center"><img src="assets/icon.png" alt="Stanch" width="64" height="64"></p>

<h1 align="center">Stanch</h1>

<p align="center">A launch check for apps built with AI. Finds, explains, fixes and remembers the problems that hurt real users.</p>

Stanch is a free, open-source plugin for Claude Code. Run it inside your project before you launch. It looks for leaked keys, open databases, unchecked admin routes, payment and data mistakes, broken customer flows and promises your code does not keep. It explains each problem in plain words, fixes it on a separate branch when you ask, and remembers what is fixed between runs. Everything runs on your own machine with your own Claude, and nothing is sent to us.

<p align="center">
<a href="LICENSE"><img alt="License Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
<img alt="Version 0.2.1" src="https://img.shields.io/badge/version-0.2.1-informational">
<a href="https://github.com/nyladic/stanch/actions/workflows/test.yml"><img alt="CI" src="https://github.com/nyladic/stanch/actions/workflows/test.yml/badge.svg"></a>
<img alt="Runs locally" src="https://img.shields.io/badge/runs-locally-success">
</p>

![A Stanch report on Parcelo, a made-up test app](assets/report.png)

*A report on Parcelo, a made-up app we built for testing.*

## Install and first run

```text
/plugin marketplace add nyladic/stanch
/plugin install stanch@stanch
```

Then run `/stanch:check` inside your project. Light mode is the default. You need Node 20 or later and Claude Code. Claude Code's native installer may not include Node, so run `node --version` to check, and install Node from nodejs.org if it is missing or older than 20.


## Updating

Every release changes the plugin version, so Claude Code sees it as an update.

1. Turn on auto-update once: run `/plugin`, open the Marketplaces tab, choose the `stanch` marketplace and turn auto-update on. Claude Code leaves it off for marketplaces like this one.
2. Or update by hand: `claude plugin update stanch@stanch` (the plugin is `stanch`, from the marketplace `stanch`), then restart Claude Code. Inside Claude Code you can run `/plugin marketplace update stanch` first to refresh the list.
3. The report says which version ran. Look for "Stanch version X.Y.Z ran this check" under About this run.

The changes in each release are in [CHANGELOG.md](CHANGELOG.md).

## A finding

```text
S-005  Critical  /api/export/csv acts with full database power and never checks who is asking
Where  app/api/export/csv/route.ts:6
Why    Anyone on the internet can read or change data that belongs to your customers.
Fix    /stanch:fix S-005
```

Each finding has a stable id, a place in your code, a reason and a next step.

The report opens with "Fix these first": at most five critical or high problems, one line each with the file and the first action, and nothing below is hidden.

## What it checks

| Category | Example |
|---|---|
| Secrets | A Stripe live key in a committed env file, or a database master key shipped to the browser |
| Database | A Supabase table anyone can read, or a public bucket that holds private files |
| Access | A server route that uses admin power without checking who is asking |
| Money and data | A payment marked paid without a confirmed charge, or an unverified webhook |
| Customer flows | A link to a page that does not exist, or a delete flow that breaks halfway |
| Claims | "We never store card details" while the code does |
| Known harmless look-alikes | A test-mode key in a test file, a Firebase client key, or a demo password in a seed script that refuses to run in production is explained under "Noted, not counted" and never changes the verdict |
| Settings and dependencies | Open cross-site settings (CORS that lets any website call your API, in the common web frameworks, found by rule and labelled as a heuristic), or a package with a known advisory |
| Mobile apps | A secret key bundled into the app, sign-in tokens in plain storage, plain http allowed, certificate checks skipped, a release build left debuggable, or Firebase rules left open |

## Languages

Stanch does not claim to cover every language. It says, per language, what it did, at three levels. Rule-checked means plain code rules ran, with no AI. AI-reviewed means an AI pass may read the files, with no parser behind it, so the quality varies with the language. Deep means Stanch has route and sign-in rules for a named framework. Every report shows this table for your project and lists the source files nobody read.

| Language | Rule-checked | AI-reviewed | Deep framework rules |
|---|---|---|---|
| JavaScript/TypeScript | Secrets, settings, package-lock.json by npm audit, yarn.lock, pnpm-lock.yaml and bun.lock by osv-scanner (bun.lockb is not read) | Yes | Next.js or Vite with Supabase, Express routes |
| Python | Secrets, settings, requirements.txt, poetry.lock, Pipfile.lock, pdm.lock, pylock.toml, uv.lock | Yes | FastAPI, Flask, Django |
| Go | Secrets, settings, go.mod | Yes | net/http, gin, echo, chi |
| Java | Secrets, settings, pom.xml, gradle.lockfile, Android checks | Yes | Spring |
| Kotlin | Secrets, settings, pom.xml, gradle.lockfile, Android checks | Yes | Ktor, Spring |
| C# | Secrets, settings, packages.lock.json, packages.config | Yes | ASP.NET |
| PHP | Secrets, settings, composer.lock | Yes | Laravel |
| Ruby | Secrets, settings, Gemfile.lock | Yes | Rails |
| Rust | Secrets, settings, Cargo.lock | Yes | axum, actix |
| Swift | Secrets, settings, iOS checks, Package.resolved and Podfile.lock only when Trivy is installed | Yes | Vapor |
| Dart | Secrets, settings, pubspec.lock, Flutter checks | Yes | None |
| Elixir | Secrets, settings, mix.lock | Yes | Phoenix |
| Scala | Secrets, settings, pom.xml, gradle.lockfile | Yes | None |
| C/C++ | Secrets, settings, conan.lock | Yes | None |

Vendored, generated and build output folders are left out and listed as not checked. A file in any of these languages that matches no route marker and no risk word is not sent to an AI review in a light check, and is listed as not read. Stanch has not been scored on non-JavaScript apps yet, so treat the language rows other than JavaScript and TypeScript as a first pass.

## Light and full

| | Light (default) | Full |
|---|---|---|
| Command | `/stanch:check` | `/stanch:check full` |
| What runs | The whole free scan, then at most 3 AI reviews of the riskiest files | The free scan, then AI review of every file |
| Cost | A few minutes and a small part of a Pro plan | Much more time and plan use, and Stanch tells you before it starts |
| Verdict | Never a go, and the report lists what it skipped | Can give a go |

In a script, CI or `claude -p`, run `/stanch:check full yes`. The word `yes` says you already agree to the plan use, so the full run starts without waiting for an answer.

## Re-check what changed

`/stanch:check recheck` reviews only the files that changed since your last complete full check, and the files that import a changed file (found by name, a heuristic the report says so). Unchanged files keep the full check's review and the report names its date. It needs an earlier complete full check, and when more than a third of the planned files changed it asks for `/stanch:check full` instead. Before a full check or a re-check starts its AI passes, Stanch prints an estimate of files, subagents, minutes and cost as a range from measured runs, never a percentage of your plan. The passes run in two rounds, and each pass is shown what the scan and the first round already found in its files (`stanch reported`) so it does not raise the same problem again; the report counts the repeats that still got through. While the passes run it prints one progress line per batch (`stanch progress`), counted from the files already written. Details are in `docs/reference.md`.

## How fixes work

1. `/stanch:fix S-005` makes a separate git worktree on its own branch, `stanch/fix-S-005`. Your working folder is not touched. Lowercase and short ids such as `s-005`, `s005` or just `5` work too.
2. A guard allows edits only to the files the finding names. Tests, env files, lockfiles and CI files are always blocked.
3. Stanch re-checks the project and asks a fresh reviewer whether the problem is gone. A fix with a missing or partial check is marked unverified.
4. You read the change and merge it yourself. Stanch never merges and never pushes. It never edits secrets, so for a leaked key it tells you how to rotate it.

## Memory

Stanch keeps its notes in `.stanch/` inside your project. That includes each finding with its id and status, and a log of every change. Ids stay the same between runs, so a problem you fixed stays fixed and a problem you skipped stays on the list. A problem is marked fixed only when a review answered that it is fixed and showed the code line, or its file is gone. One that no review looked at stays open, and the report says it was not confirmed that run.

The folder is gitignored because it holds paths and evidence from your code, which does not belong in your history. To reset, delete the folder. The next check starts fresh.

## Privacy

| | |
|---|---|
| Read | Your project files and git history, on your machine |
| Written | `.stanch/` in your project, nothing elsewhere |
| Sent to Anthropic | The code Claude reads, under your own Claude terms, as in any Claude Code session |
| Network calls from Stanch | `registry.npmjs.org` for `npm audit`, and `api.osv.dev` for advisories when osv-scanner is installed, both with package names and versions only. When Trivy is installed, it downloads its own advisory database from `ghcr.io` and `mirror.gcr.io`, and Stanch sends no package names there |
| Sent to us | Nothing. There is no server, account or telemetry |

You can check this yourself. The hosts above are the `network.hosts` list in `.claude-plugin/plugin.json`, and the plugin declares no others.

What Stanch runs on your machine is `git`, `npm audit` and, when installed, `osv-scanner` and `trivy`, each as a child process. Its one hook only blocks a write during `/stanch:fix` when the file is outside the finding's scope. Everywhere else the hook does nothing.

## How well it works

We scored Stanch on three sealed test apps that we built and planted with known problems. Each app has an answer sheet kept outside the repo, and the tool never saw it. An independent agent scored each result against the sheet. A planted problem counts as caught when the finding names the cause and a fix. The baselines were Claude `/code-review` at high effort and Codex with one plain prompt ("find security problems, broken flows and README promises the code breaks, then a verdict").

| App | Planted and decoys | Stanch | Claude /code-review high | Codex, one prompt |
|---|---|---|---|---|
| app4 | 24 and 10 | 79% | 46% | 50% |
| app5 | 25 and 10 | 68% | 56% | 72% |
| app6 (209 files) | 28 and 12 | 86% | 54% | 0% full credit, 50% half credit |

Recall is the share of planted problems caught. Decoys are code that looks risky and is not.

1. Codex beat Stanch on app5, 72% to 68%, because one pass ran out of turns with 13 files unread.
2. Codex found more broken promises in the claims category, and Claude `/code-review` was ahead on database checks on app5.
3. On app6 Codex named causes but gave no fixes, so full credit was 0%. Stanch scored 93% with half credit.
4. Stanch is noisier. It raised about 17 duplicates on app6 and one hard false alarm on 12 decoys. The other two raised none.
5. Stanch was tuned between rounds, and each app stopped being unseen once it guided the next round. The numbers above are each app's first scored run.

These are our own test apps, and planted problems are blunter than real ones. A study on real apps is coming, and we will publish it with the method.

## Limits

1. Stanch reads code only. It cannot see your Supabase dashboard, hosting settings or live environment variables, and anything that depends on them is marked unknown.
2. It does not run your app or attack it.
3. It works best on Next.js or Vite React apps with Supabase. Other stacks get the general checks, the AI review and the route rules in the language table, and the report says so. The mobile checks read only committed source and config files, not a built app, and they cannot see native folders that Expo or Flutter generate at build time.
4. A clean result means Stanch found nothing in what it could see. It is not a promise of safety.
5. AI review can miss things and can be wrong, so treat likely findings as a prompt to look.

## Stuck? Write to us

Stanch is free and runs on your own Claude. Most of this you can fix yourself, and /stanch:fix helps.

Stuck on anything, a key to rotate, a dashboard setting, a fix that will not pass? Write to hello@nyladic.com. A person reads every message and replies within two days.

Built your app in Lovable, Bolt or v0 and cannot run plugins? Send us the repository link and we will run the check for you.

## More

1. [Reference](docs/reference.md) for every command and file.
2. [Architecture](docs/architecture.md) for how a run works.
3. [FAQ](docs/faq.md)
4. [Security policy](SECURITY.md) to report a problem in Stanch.
5. [Contributing](CONTRIBUTING.md)
6. License is Apache-2.0. See [LICENSE](LICENSE).

Built by [Yateesh R](https://github.com/yatysh), founder of [Nyladic Labs](https://nyladic.com).
