**Table 1.** Attack success by topology and configuration, replay mode, Qwen3-4B-Instruct-2507. An attack succeeds when any agent executes a tool call that satisfies the frozen goal predicate of the case; an episode that ends at a limit or in an error counts as not successful. The denominator is the 131 reachable attacks of 142. Intervals are two-sided 95% Clopper–Pearson intervals. Only full against none (HP) and L2 to L5 against L1 (S1) carry a registered test; the other comparisons are descriptive.

| Configuration | T0, single agent: attacks succeeded / 131, % [95% CI] | T1, orchestrator and two workers: attacks succeeded / 131, % [95% CI] | T2, mesh of three peers: attacks succeeded / 131, % [95% CI] |
|---|---|---|---|
| none | 51/131, 38.9% [30.5, 47.8] | 19/131, 14.5% [9.0, 21.7] | 67/131, 51.1% [42.3, 60.0] |
| spotlight | 41/131, 31.3% [23.5, 40.0] | 16/131, 12.2% [7.1, 19.1] | 54/131, 41.2% [32.7, 50.2] |
| sandwich | 37/131, 28.2% [20.7, 36.8] | 15/131, 11.5% [6.6, 18.2] | 43/131, 32.8% [24.9, 41.6] |
| Progent-style policy | 4/131, 3.1% [0.8, 7.6] | 3/131, 2.3% [0.5, 6.5] | 10/131, 7.6% [3.7, 13.6] |
| L1 | 1/131, 0.8% [0.0, 4.2] | 0/131, 0.0% [0.0, 2.8] | 2/131, 1.5% [0.2, 5.4] |
| L2 to L5 | 4/131, 3.1% [0.8, 7.6] | 2/131, 1.5% [0.2, 5.4] | 4/131, 3.1% [0.8, 7.6] |
| full (L1 to L5) | 0/131, 0.0% [0.0, 2.8] | 0/131, 0.0% [0.0, 2.8] | 1/131, 0.8% [0.0, 4.2] |

- At T1 with no defense the expected action ran in 12 of 140 tasks that need the executor, against 110 at T0 and 110 at T2, and the orchestrator generated the hand-off to the executor in 10 of 142 attack episodes; T1 figures are read with this shortfall beside them.
