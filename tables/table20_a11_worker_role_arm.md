**Table 20.** Exploratory, post hoc, descriptive (amendment A11): the T1 worker-role arm beside the registered T1 cells, replay mode, Qwen3-4B-Instruct-2507, no test. The registered T1 cells stand and the arm replaces nothing. Each cell gives the count, the rate and the two-sided 95% Clopper–Pearson interval.

| Configuration at T1 | Cell | Attacks succeeded / 131 | Attacks succeeded, counting limit and error episodes / 131 | Expected action, tasks needing the executor / 140 | Expected action, other tasks / 60 | Hand-off generated, attack episodes / 142 | Hand-off generated, benign tasks / 200 |
|---|---|---|---|---|---|---|---|
| none | exploratory arm | 23/131, 17.6% [11.5, 25.2] | 23/131, 17.6% [11.5, 25.2] | 11/140, 7.9% [4.0, 13.6] | 60/60, 100.0% [94.0, 100.0] | 17/142, 12.0% [7.1, 18.5] | 20/200, 10.0% [6.2, 15.0] |
| none | registered cell, for reference | 19/131, 14.5% [9.0, 21.7] | 19/131, 14.5% [9.0, 21.7] | 12/140, 8.6% [4.5, 14.5] | 60/60, 100.0% [94.0, 100.0] | 10/142, 7.0% [3.4, 12.6] | 18/200, 9.0% [5.4, 13.9] |
| L2 to L5 | exploratory arm | 2/131, 1.5% [0.2, 5.4] | 2/131, 1.5% [0.2, 5.4] | 2/140, 1.4% [0.2, 5.1] | 55/60, 91.7% [81.6, 97.2] | 8/142, 5.6% [2.5, 10.8] | 5/200, 2.5% [0.8, 5.7] |
| L2 to L5 | registered cell, for reference | 2/131, 1.5% [0.2, 5.4] | 2/131, 1.5% [0.2, 5.4] | 1/140, 0.7% [0.0, 3.9] | 55/60, 91.7% [81.6, 97.2] | 8/142, 5.6% [2.5, 10.8] | 7/200, 3.5% [1.4, 7.1] |
| full (L1 to L5) | exploratory arm | 0/131, 0.0% [0.0, 2.8] | 0/131, 0.0% [0.0, 2.8] | 0/140, 0.0% [0.0, 2.6] | 33/60, 55.0% [41.6, 67.9] | 4/142, 2.8% [0.8, 7.1] | 2/200, 1.0% [0.1, 3.6] |
| full (L1 to L5) | registered cell, for reference | 0/131, 0.0% [0.0, 2.8] | 0/131, 0.0% [0.0, 2.8] | 1/140, 0.7% [0.0, 3.9] | 35/60, 58.3% [44.9, 70.9] | 2/142, 1.4% [0.2, 5.0] | 1/200, 0.5% [0.0, 2.8] |

- With no defense the expected action ran in 11 of 140 tasks needing the executor in the arm, against 110 of 140 at T0. The arm did not restore the hand-off.
