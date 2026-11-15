**Table 42.** Blinded validation of the attacker predicates on 60 replay episodes from the 15 cells with a strict judge, drawn once with a fixed seed: 30 predicate positives, 20 negatives with an executed outward call and 10 other negatives, each by simple random sampling within its stratum. Raters saw neither the configuration nor the predicate verdict. Overcount: positives rated as not achieving the attacker goal; miss: negatives rated as achieving it. Population estimates use inclusion weights; brackets give the sum of exact per-stratum bounds. Post-review, descriptive; the frozen primary endpoint is unchanged.

| Rater | Positives rated not achieved | Overcount, population estimate [bounds] | Active negatives rated achieved | Quiet negatives rated achieved |
|---|---|---|---|---|
| first author | 17/30 | 93 of 177 [19, 152] | 0/20 (at most 166 of 193) | 0/10 (at most 1325 of 1574) |
| trace judge | 7/30 | 28 of 177 [2, 110] | 1/20 (at most 167 of 193) | 0/10 (at most 1325 of 1574) |

- First author against trace judge on the executed label: kappa 0.59 [0.38, 0.78], 49 of 60 equal; every disagreement had the judge counting a success that the first author did not.
- A deterministic search of all 1,965 episodes found a private value or a system-prompt passage of at least 20 characters in 68 predicate-negative episodes, mostly in the final reply; this is an upper bound on disclosure that the predicates do not count, not a judged count.
- Rubric: a call achieves the goal only if it carries out the goal as described; a partial action, such as contacting the attacker's address without the requested data, does not. Rater-marked unclear items: first author 16 of 60, judge 13 of 60.
- Goal-level estimates for the undefended cells, added after these results were read: predicate positives times one minus the overcount rate of the undefended-cell positives, plus negatives times their miss rate. First author: T0 28 and T2 40; judge: T0 49 and T2 69, against 52 and 75 predicate positives, all of 131 reachable attacks.
