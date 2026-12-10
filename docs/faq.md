# FAQ

## What does it cost?

Stanch is free and has no account. It runs on your own Claude subscription. A light check takes a few minutes and uses a small part of a Pro plan. A full check uses much more, and Stanch tells you before it starts.

## How much will a full check cost, and can I see it first?

Before the AI passes of a full check or a re-check start, Stanch prints an estimate: files to review, AI subagents, minutes and a cost range at Anthropic API list prices. The range comes from measured runs and the line says how many. It is a range, never one number, and Stanch never states a share of your plan, because plan limits are not published. After the run the report shows the estimate next to what the run used.

## What is a re-check, and when do I need a full check?

`/stanch:check recheck` reviews only what changed since your last complete full check, plus the files that import a changed file (a heuristic, said in the report). Unchanged files keep the full check's review, with its date. If more than a third of the files changed, or you have no complete full check yet, it asks for `/stanch:check full`. A third is a judgement, not a measurement.

## What leaves my computer?

The code Claude reads goes to Anthropic under your own Claude terms, as in any Claude Code session. `npm audit` sends package names and versions to the npm registry, and osv-scanner, if installed, sends them to api.osv.dev. Nothing goes to us. The allowed hosts are listed under `network.hosts` in `.claude-plugin/plugin.json`.

## Why not just run /code-review?

You can, and it is good at what it does. In our sealed test apps it caught a share of the planted problems and had no duplicates. Stanch runs free scanners first, then focused AI passes per category, then merges everything into one verdict with stable ids. It also remembers findings between runs and fixes one on its own branch. On one of our three apps a plain Codex prompt scored higher, and [results.md](results.md) says so.

## Which stacks are supported?

Stanch works best on Next.js and Vite React apps that use Supabase. Other stacks get the general checks, such as secrets, dependencies and customer flows. The report says which checks did not apply.

## What does GO mean?

GO means a full check looked at everything it planned to and found no blocking problem and nothing left in doubt. NOT YET means at least one blocking problem is open, which is any critical or high finding. CANNOT SAY YET means the run was light, was incomplete, or left a doubtful finding. A light check never gives a GO because it looked at the riskiest files only.

## Does a GO mean my app is safe?

No. Stanch reads code only. It cannot see your dashboards, hosting settings or live environment values, and it does not attack your app. A GO means it found nothing in what it could see.

## Will it change my code on its own?

No. `/stanch:fix` works on a separate branch in a separate worktree, only you can start it, and you merge the result yourself. Stanch never pushes and never edits secrets.

## How do I reset what Stanch remembers?

Delete the `.stanch/` folder in your project and the project's folder under `~/.local/state/stanch/`. Neither is committed, so nothing else changes. The next check starts with new ids.
