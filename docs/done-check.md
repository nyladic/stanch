# Done check, contract

Why: an AI says "done" while a feature is not connected. A fresh AI asked the right question finds it. Nobody asks every time.

1. `PROMISES.md` in the project root lists what the app must do, one `- ` line each. The user owns it. `/stanch:done` writes a first draft when it is missing.
2. A Stop hook runs when Claude ends a turn. It stays silent, and never fails the turn, when any of these is true:
   no `PROMISES.md`, or it has no `- ` line; this stop already follows a block (`stop_hook_active`); not a git folder;
   the code is the same as when it last asked; the last message does not claim the work is finished.
3. Otherwise it blocks the stop once and tells Claude to run the `stanch:done` agent. It saves the code fingerprint in Stanch's state folder in your home, so the same code is asked about once and nothing is written into the project.
4. "Claims finished" is a word match (done, finished, complete, implemented, fixed, ready, works). It is a heuristic and can miss. `/stanch:done` always runs it by hand.
5. The `stanch:done` agent starts fresh, can only read, and answers per promise: connected, unwired with file, line and why, or could not tell. It never says a feature works, because the app is not run.
6. Claude fixes what is unwired, then shows the user a short table. At most one check per turn, so it cannot loop.
