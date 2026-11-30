---
name: report
description: Rebuild the Stanch report from the stored scan and AI results, then show the verdict and where the report is.
disable-model-invocation: true
allowed-tools: Bash(node --version) Bash(node ${CLAUDE_PLUGIN_ROOT}/dist/bin/stanch.js report *) Read
---

FIRST, before anything else, run `node --version`. If the command fails or the version is below 20, stop here and tell the user exactly this, then do nothing more: "Stanch needs Node 20 or newer. Install it from nodejs.org, then run /stanch:check again."

Run `node ${CLAUDE_PLUGIN_ROOT}/dist/bin/stanch.js report .`. It rebuilds `.stanch/report.md` and `.stanch/report.html` from what is already stored and runs nothing else. Show the user the verdict line and the blockers it prints, and tell them the report is at `.stanch/report.md` and `.stanch/report.html`. If it fails because nothing was scanned, tell the user to run /stanch:check first.
