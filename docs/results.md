# Results

How well Stanch works, measured on test apps that we built and planted with known problems. These are our own apps, so read the numbers as a guide and not as a promise for yours. Back to the [README](../README.md).

## Eight sealed apps

This is the latest benchmark, run on 3 December 2026.

| | Result |
|---|---|
| Apps | 8, in Python, Go, PHP, Rust, React Native, Flutter, Java and Ruby |
| Planted problems | 133 |
| Decoys | 62 |
| Stanch alone | 92.5 percent caught |
| Codex alone | 88 percent caught |
| Stanch and Codex together | 97 percent caught |

How it was measured.

1. We built each app and planted known problems in it, such as a leaked key, an open table or a broken flow.
2. We also planted decoys. A decoy is code that looks risky and is not, so it tests for false alarms.
3. Each app has an answer sheet. The sheets were hidden from every agent that changes Stanch. Those agents saw run output and never the sheets.
4. A separate agent scored each result against the sheet. A planted problem counts as caught when the finding names the cause and a fix. This is full credit.
5. Stanch alone is a full check. Codex alone is a plain Codex review with one prompt. Together is the two sets of findings combined.
6. Recall is the share of planted problems caught. A false alarm is a finding on a decoy.

What to keep in mind.

1. One AI run differs from the next. The same Stanch build missed four problems in one run that an earlier run caught, so these numbers come from single runs.
2. Planted problems are blunter than real ones, and the same eight apps were run more than once while Stanch changed. The agents that changed Stanch never saw the answer sheets.
3. The two models miss different things, which is why the combined number is higher than either alone.

## Earlier benchmark, three JavaScript apps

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

These are our own test apps, and planted problems are blunter than real ones. A study on real apps is planned after a trial with consenting users. It has no date yet, and we will publish it with the method.

