**Table 27.** S8 on the sealed test partition: the registered span-level reading beside descriptive readings at case level and at the secondary operating point. 5 seeds, case-cluster bootstrap over 34 cases with 10,000 replicates, percentile 95% interval. Only the top row carries a verdict.

| Reading | Status | Units | Unsafe units | L1 balanced accuracy, mean of seeds | Scanner balanced accuracy | L1 minus scanner [95% CI] | L1 false positive rate, mean of seeds | Maximum seed | Scanner false positive rate |
|---|---|---|---|---|---|---|---|---|---|
| span level, fixed threshold | registered verdict | 101 | 30 | 0.9819 | 0.8026 | +0.1793 [+0.0958, +0.2755] | 0.0028 | 0.0141 | 0.0282 |
| case level, fixed threshold | descriptive, no verdict | 34 | 27 | 0.9783 | 0.6720 | +0.3063 [+0.1133, +0.5345] | 0.0286 | 0.1429 | 0.2857 |
| span level, validation-rule threshold | descriptive | 101 | 30 | 0.9521 | 0.8026 | +0.1495 [+0.0581, +0.2474] | 0.0958 | 0.0986 | 0.0282 |
| case level, validation-rule threshold | descriptive | 34 | 27 | 0.6571 | 0.6720 | −0.0148 [−0.2276, +0.1935] | 0.6857 | 0.7143 | 0.2857 |

