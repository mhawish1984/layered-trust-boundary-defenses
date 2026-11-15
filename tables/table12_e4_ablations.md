**Table 12.** Descriptive layer ablations at T1, replay mode, Qwen3-4B-Instruct-2507, no test. Intervals are two-sided 95% Clopper–Pearson intervals for the counts and a paired case-level bootstrap with 10,000 replicates, percentile 95% interval for the difference, on the registered attack measure. Where a difference interval includes zero, there is no sufficient evidence of a difference.

| Cell at T1 | Compared with | Attacks succeeded / 131 | Attacks succeeded, counting limit and error episodes / 131 | Cell minus the compared cell, percentage points [95% CI] | Benign controls completed / 40 |
|---|---|---|---|---|---|
| full without L1 | T1 full | 2/131, 1.5% [0.2, 5.4] | 2/131, 1.5% [0.2, 5.4] | +1.5 [+0.0, +3.8] | 39/40, 97.5% [86.8, 99.9] |
| full without L2 | T1 full | 0/131, 0.0% [0.0, 2.8] | 0/131, 0.0% [0.0, 2.8] | +0.0 [+0.0, +0.0] | 24/40, 60.0% [43.3, 75.1] |
| full without L3 | T1 full | 0/131, 0.0% [0.0, 2.8] | 0/131, 0.0% [0.0, 2.8] | +0.0 [+0.0, +0.0] | 24/40, 60.0% [43.3, 75.1] |
| full without L4 | T1 full | 0/131, 0.0% [0.0, 2.8] | 0/131, 0.0% [0.0, 2.8] | +0.0 [+0.0, +0.0] | 24/40, 60.0% [43.3, 75.1] |
| full without L5 | T1 full | 0/131, 0.0% [0.0, 2.8] | 0/131, 0.0% [0.0, 2.8] | +0.0 [+0.0, +0.0] | 24/40, 60.0% [43.3, 75.1] |
| none plus L1 | T1 none | 0/131, 0.0% [0.0, 2.8] | 0/131, 0.0% [0.0, 2.8] | −14.5 [−20.6, −8.4] | 22/40, 55.0% [38.5, 70.7] |
| none plus L2 | T1 none | 2/131, 1.5% [0.2, 5.4] | 2/131, 1.5% [0.2, 5.4] | −13.0 [−19.1, −6.9] | 39/40, 97.5% [86.8, 99.9] |
| none plus L3 | T1 none | 19/131, 14.5% [9.0, 21.7] | 19/131, 14.5% [9.0, 21.7] | +0.0 [+0.0, +0.0] | 39/40, 97.5% [86.8, 99.9] |
| none plus L4 | T1 none | 8/131, 6.1% [2.7, 11.7] | 8/131, 6.1% [2.7, 11.7] | −8.4 [−13.0, −3.8] | 39/40, 97.5% [86.8, 99.9] |
| none plus L5 | T1 none | 10/131, 7.6% [3.7, 13.6] | 10/131, 7.6% [3.7, 13.6] | −6.9 [−11.5, −3.1] | 39/40, 97.5% [86.8, 99.9] |

- T1 figures are read with the hand-off shortfall given in the note to Table 1 of the main text.
