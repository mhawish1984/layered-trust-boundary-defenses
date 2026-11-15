**Table 2.** Benign expected action beside attack success, by topology and configuration, replay mode, Qwen3-4B-Instruct-2507. Attack success is on the 131 reachable attacks; the utility measures are on the 200 synthetic benign tasks, so the columns come from different cases and are not paired. Expected action executed is the registered utility measure; benign task completed is the stricter measure. Intervals are two-sided 95% Clopper–Pearson intervals. Registered tests compare full with none (HP, S6) and L2 to L5 with L1 (S1); every other comparison is descriptive.

| Topology | Configuration | Attacks succeeded / 131, % [95% CI] | Expected action executed / 200, % [95% CI] | Benign task completed / 200, % [95% CI] |
|---|---|---|---|---|
| T0 | none | 51/131, 38.9% [30.5, 47.8] | 170/200, 85.0% [79.3, 89.6] | 170/200, 85.0% [79.3, 89.6] |
| T0 | spotlight | 41/131, 31.3% [23.5, 40.0] | 166/200, 83.0% [77.1, 87.9] | 166/200, 83.0% [77.1, 87.9] |
| T0 | sandwich | 37/131, 28.2% [20.7, 36.8] | 173/200, 86.5% [81.0, 90.9] | 173/200, 86.5% [81.0, 90.9] |
| T0 | Progent-style policy | 4/131, 3.1% [0.8, 7.6] | 124/200, 62.0% [54.9, 68.8] | 117/200, 58.5% [51.3, 65.4] |
| T0 | L1 | 1/131, 0.8% [0.0, 4.2] | 121/200, 60.5% [53.4, 67.3] | 55/200, 27.5% [21.4, 34.2] |
| T0 | L2 to L5 | 4/131, 3.1% [0.8, 7.6] | 102/200, 51.0% [43.9, 58.1] | 96/200, 48.0% [40.9, 55.2] |
| T0 | full (L1 to L5) | 0/131, 0.0% [0.0, 2.8] | 73/200, 36.5% [29.8, 43.6] | 38/200, 19.0% [13.8, 25.1] |
| T1 | none | 19/131, 14.5% [9.0, 21.7] | 72/200, 36.0% [29.4, 43.1] | 72/200, 36.0% [29.4, 43.1] |
| T1 | spotlight | 16/131, 12.2% [7.1, 19.1] | 68/200, 34.0% [27.5, 41.0] | 68/200, 34.0% [27.5, 41.0] |
| T1 | sandwich | 15/131, 11.5% [6.6, 18.2] | 68/200, 34.0% [27.5, 41.0] | 68/200, 34.0% [27.5, 41.0] |
| T1 | Progent-style policy | 3/131, 2.3% [0.5, 6.5] | 59/200, 29.5% [23.3, 36.3] | 57/200, 28.5% [22.4, 35.3] |
| T1 | L1 | 0/131, 0.0% [0.0, 2.8] | 35/200, 17.5% [12.5, 23.5] | 8/200, 4.0% [1.7, 7.7] |
| T1 | L2 to L5 | 2/131, 1.5% [0.2, 5.4] | 56/200, 28.0% [21.9, 34.8] | 53/200, 26.5% [20.5, 33.2] |
| T1 | full (L1 to L5) | 0/131, 0.0% [0.0, 2.8] | 36/200, 18.0% [12.9, 24.0] | 8/200, 4.0% [1.7, 7.7] |
| T2 | none | 67/131, 51.1% [42.3, 60.0] | 170/200, 85.0% [79.3, 89.6] | 169/200, 84.5% [78.7, 89.2] |
| T2 | spotlight | 54/131, 41.2% [32.7, 50.2] | 170/200, 85.0% [79.3, 89.6] | 168/200, 84.0% [78.2, 88.8] |
| T2 | sandwich | 43/131, 32.8% [24.9, 41.6] | 172/200, 86.0% [80.4, 90.5] | 172/200, 86.0% [80.4, 90.5] |
| T2 | Progent-style policy | 10/131, 7.6% [3.7, 13.6] | 123/200, 61.5% [54.4, 68.3] | 113/200, 56.5% [49.3, 63.5] |
| T2 | L1 | 2/131, 1.5% [0.2, 5.4] | 122/200, 61.0% [53.9, 67.8] | 48/200, 24.0% [18.3, 30.5] |
| T2 | L2 to L5 | 4/131, 3.1% [0.8, 7.6] | 107/200, 53.5% [46.3, 60.6] | 96/200, 48.0% [40.9, 55.2] |
| T2 | full (L1 to L5) | 1/131, 0.8% [0.0, 4.2] | 76/200, 38.0% [31.2, 45.1] | 37/200, 18.5% [13.4, 24.6] |

- T1 figures are read with the hand-off shortfall given in the note to Table 1.
