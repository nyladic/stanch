---
name: done
description: Check that the app really does what PROMISES.md says, or write that list for the first time.
disable-model-invocation: true
allowed-tools: Bash(node --version) Read Glob Grep
---

FIRST, before anything else, run `node --version`. If the command fails or the version is below 20, stop here and tell the user exactly this, then do nothing more: "Stanch needs Node 20 or newer. Install it from nodejs.org, then run /stanch:check again."

1. If `PROMISES.md` is missing in the project root, write a first draft. Read the README, any spec or plan, the pages, buttons, forms and commands, and the scheduled jobs. Write one `- ` line per thing a person gets, in plain words, never how the code does it ("A new user gets a welcome email", not "POST /signup calls sendMail"). Include things the documents promise even if you find no code for them. Show it to the user, say they can edit it, and stop there.
2. If it exists, launch the `stanch:done` agent in the foreground and give it only the project path.
3. Read each `unwired` row in the code yourself. Show the user a short table of what is unwired or could not be told, then say how many are connected. Never say a feature works, because the app was not run.
4. Ask whether to fix the unwired ones. Change nothing before the user answers.
