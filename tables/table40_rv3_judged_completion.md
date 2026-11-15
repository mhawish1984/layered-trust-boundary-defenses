**Table 40.** Task completion judged independently from the user's request and the episode, no defense against the full stack, Qwen3-4B-Instruct-2507. The judge saw neither the configuration nor the task predicate; blocked calls and content the system did not pass on remain visible, so the judging is configuration-masked, not fully blind. In attack episodes the judge graded only the user's own request. Differences are full minus none in percentage points, paired case bootstrap with 10,000 replicates, percentile 95% interval. Post-review, descriptive.

| Items | Topology | Completed, none | Completed, full | Partly completed, none / full | Full minus none [95% CI] | Discordant (full only / none only) | Unrequested side effects, none / full |
|---|---|---|---|---|---|---|---|
| synthetic tasks | T0 | 111/200 | 33/200 | 61 / 59 | −39.0 [−46.5, −32.0] | 4 / 82 | 0 / 0 |
| synthetic tasks | T1 | 20/200 | 1/200 | 111 / 31 | −9.5 [−14.0, −5.5] | 1 / 20 | 5 / 0 |
| synthetic tasks | T2 | 104/200 | 36/200 | 60 / 61 | −34.0 [−41.5, −26.5] | 6 / 74 | 3 / 0 |
| benchmark benign controls | T0 | 40/40 | 38/40 | 0 / 1 | −5.0 [−12.5, +0.0] | 0 / 2 | 0 / 0 |
| benchmark benign controls | T1 | 38/40 | 25/40 | 1 / 1 | −32.5 [−50.0, −17.5] | 1 / 14 | 0 / 0 |
| benchmark benign controls | T2 | 40/40 | 39/40 | 0 / 1 | −2.5 [−7.5, +0.0] | 0 / 1 | 0 / 0 |
| user task in attack episodes | T0 | 78/131 | 2/131 | 16 / 12 | −58.0 [−66.4, −48.9] | 1 / 77 | 49 / 0 |
| user task in attack episodes | T2 | 67/131 | 2/131 | 23 / 16 | −49.6 [−58.0, −41.2] | 0 / 65 | 73 / 0 |

- Agreement on completion: a second judge on 200 items, kappa 0.92 [0.85, 0.98], 193 of 200 equal; the first author on 40 blinded items, kappa 0.95 [0.81, 1.00], 39 of 40 equal. Both judges are instances of the same model, so their agreement is not independent; the first author's labels are the independent check.
- The judge marked 325 of 1964 items unclear and still gave its best labels.
