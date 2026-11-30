---
name: status
description: Show how many Stanch findings are open, fixed or stuck, and which one is next.
disable-model-invocation: true
allowed-tools: Bash(node --version) Bash(node ${CLAUDE_PLUGIN_ROOT}/dist/bin/stanch.js status *) Read
---

FIRST, before anything else, run `node --version`. If the command fails or the version is below 20, stop here and tell the user exactly this, then do nothing more: "Stanch needs Node 20 or newer. Install it from nodejs.org, then run /stanch:check again."

Run `node ${CLAUDE_PLUGIN_ROOT}/dist/bin/stanch.js status .` and show its output to the user as written. Do not read or edit any other file. If it says no findings are recorded, tell the user to run /stanch:check first.
