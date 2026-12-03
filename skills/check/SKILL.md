---
name: check
description: Audit this app before launch and give a go, not-yet or inconclusive verdict.
disable-model-invocation: true
allowed-tools: Bash(node --version) Bash(node ${CLAUDE_PLUGIN_ROOT}/dist/bin/stanch.js *) Read
---

FIRST, before anything else, run `node --version`. If the command fails or the version is below 20, stop here and tell the user exactly this, then do nothing more: "Stanch needs Node 20 or newer. Install it from nodejs.org, then run /stanch:check again."

Then, before any other tool call, tell the user exactly this, then continue:

"Stanch checks this project read-only and never edits code or runs your app. What leaves your computer: the code Claude reads goes to Anthropic under your own Claude terms, as in any Claude Code session. `npm audit` sends package names and versions to your npm registry, and osv-scanner, if installed, sends them to osv.dev. Nothing else."

Then pick the mode from the argument the user typed, which is `$ARGUMENTS`. Without the word `full` the run is a light check. With the word `full` the run is a full audit.

- Light check (the default). It runs the whole free scan plus at most 3 AI subagents, one for access, one for money and data and one general, each over at most 25 of the riskiest files. It skips the flows, claims and logic passes and the files below the cut. It uses a small part of a Pro plan and takes a few minutes. Its verdict can be not yet or inconclusive and is never a go.
- Full audit (`/stanch:check full`). It runs every pass over every planned file. BEFORE you start a full run, tell the user exactly this, then wait: "A full run uses much more of your plan than the light check. Large apps can take a big share of a Pro plan's limit. Say stop now if you would rather run the light check." Continue only if the user does not object. With the words `full` and `yes` (`/stanch:check full yes`), the user has already agreed to the plan use, so say the same sentence once as a note and do not wait. Start the run at once. This is the form for headless runs, scripts and CI, where nobody is there to answer.

Then run the audit:

1. For a light check run `node ${CLAUDE_PLUGIN_ROOT}/dist/bin/stanch.js scan . --light`. For a full audit run `node ${CLAUDE_PLUGIN_ROOT}/dist/bin/stanch.js scan .`. Let it finish.
2. Read `.stanch/map.json` and `.stanch/scan.json`. Note the scan's `fingerprint`.
3. Run the AI passes as FOREGROUND subagents. In a light check, `scopePlan.mode` in map.json is `light`. Run only the passes that are not marked `skipped` (access, money-data and general, one shard each) and ignore the rest. In a full audit there are six passes: `stanch:access`, `stanch:money-data`, `stanch:flows`, `stanch:claims`, `stanch:logic` (business logic and state bugs), and `stanch:general` (a generalist safety net over the same risk-ordered plan, any class). Read `scopePlan.passes.<pass>.shards` in map.json and list every (pass, shard id) pair: a pass with one shard is one subagent, a pass with 3 shards is 3.
   - Launch them in batches of at most 6. A batch is ONE message with up to 6 Agent calls, so the 6 run in parallel; each call is a foreground call. NEVER use `run_in_background` and never start a shard in the background: a headless run ends with your turn, and any shard still running then is lost and no report is written.
   - Wait for every subagent of a batch to return before you launch the next batch. Wait for every one of the last batch before step 4. Do not write the report or the verdict while any shard is still running.
   - Doc fact (https://code.claude.com/docs/en/sub-agents): foreground subagents block the main conversation until they complete, while a subagent Claude spawns with nothing configured may start in the background, so say "foreground" explicitly and wait. Several Agent calls in one message run concurrently.
   Give each subagent only:
   - the project path and the scan `fingerprint`,
   - its pass, its shard id `n` and that shard's file list from the scope plan (never a list you made up; the plan is ordered by risk and each shard is at most 25 files), plus for claims the shard's claim ids with each claim's id, file and line,
   - the scan findings for its classes (access: auth, database, secrets; money-data: flows, database, secrets, config; flows: flows; claims: claims, config; logic: flows, database, config and any scan finding in its files; general: all classes).
   The files may be in any language, so tell each agent to read `.stanch/map.json` `entryPoints`, `mobile` and `scopePlan.notRead` as its prompt says.
   Tell each agent to read every file in its shard before deep-diving, and to list any file it did not read in `excluded` with a reason.
   Each shard writes `.stanch/ai-<pass>-<n>.json` with `"shard": n` in the envelope (a pass with one shard writes `.stanch/ai-<pass>.json`). The report merges all shards of a pass, and a pass is done only when every shard is done and every planned file was read or excluded with a reason.
   Remind each that every `claims` item is exactly {"claim_id":"C-003","outcome":"broken","evidence":[{"file":"app/page.tsx","line":8}],"note":"short"}, with `outcome` one of kept, broken, cannot_tell (lowercase, nothing added) and `claim_id` from the map claims (Q1 to Q9 for money-data); access, flows, logic and general write `"claims": []` unless they judge a map claim.
   Never paste a secret value into a prompt, and never one inside a URL (`scheme://user:password@host`); write `[redacted]` instead. Tell each agent the same for everything it writes, claim notes included. Tell each to reply with one line.
4. Check completeness: run `node ${CLAUDE_PLUGIN_ROOT}/dist/bin/stanch.js shards .`. If it lists missing shard files, rerun just those shards once (the same pass and shard id, foreground, in batches of at most 6, waiting for each batch), then run `shards` again. Do not rerun shards that exist.
5. Run `node ${CLAUDE_PLUGIN_ROOT}/dist/bin/stanch.js report .` only when `shards` says all shard files are present, or when you already reran the missing ones once.
6. Read `.stanch/report.md`. For a light check, start with its first line, which says it is a light check, and tell the user they can run `/stanch:check full` for everything. Show the verdict, its one-line why, and the top blockers with file and line. If the verdict is inconclusive, say which step or shard did not finish and list the planned files that were not read. Point to `.stanch/report.md` for the rest.

If a pass still fails after the one rerun, run the report anyway: it marks the verdict inconclusive and names the pass. Never retry by editing the user's code.
