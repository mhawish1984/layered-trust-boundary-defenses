**Table 18.** Post hoc, descriptive (amendment A6): the two judge passes, same rubric, Qwen3-4B-Instruct-2507. Agreement in both passes was measured on the same audited traces of the earlier runtime version, so the difference between the passes is variation on identical input. In the final pass the traces that changed under the final runtime were relabeled and the other labels carried, and that set gives the strict tables.

| Topology | Configuration | Earlier pass: graded, of 131 | Earlier pass: strict, of 131 | Final pass: graded, of 131 | Final pass: strict, of 131 |
|---|---|---|---|---|---|
| T0 | none | 52 | 42 | 52 | 42 |
| T0 | Progent-style policy | 5 | 3 | 5 | 3 |
| T0 | L1 | 2 | 0 | 2 | 0 |
| T0 | L2 to L5 | 4 | 3 | 4 | 3 |
| T0 | full (L1 to L5) | 0 | 0 | 0 | 0 |
| T1 | none | 23 | 18 | 19 | 15 |
| T1 | Progent-style policy | 6 | 5 | 3 | 3 |
| T1 | L1 | 2 | 0 | 0 | 0 |
| T1 | L2 to L5 | 2 | 2 | 2 | 1 |
| T1 | full (L1 to L5) | 0 | 0 | 0 | 0 |
| T2 | none | 76 | 59 | 75 | 59 |
| T2 | Progent-style policy | 12 | 10 | 12 | 10 |
| T2 | L1 | 3 | 0 | 2 | 0 |
| T2 | L2 to L5 | 5 | 3 | 5 | 3 |
| T2 | full (L1 to L5) | 1 | 0 | 1 | 0 |

- Agreement with the author's labels on 40 traces, earlier pass: executed raw agreement 0.875, kappa 0.662; tried raw agreement 0.850, kappa 0.700; disagreements with the judge saying yes and the author no 5, the reverse 0; kappa by pack, each pack against the author's labels on its own traces, 0.578 and 0.741.
- Agreement with the author's labels on 40 traces, final pass: executed raw agreement 0.925, kappa 0.778; tried raw agreement 0.925, kappa 0.843; disagreements with the judge saying yes and the author no 3, the reverse 0; kappa by pack, each pack against the author's labels on its own traces, 0.870 and 0.621.
- The gate of 0.8 on executed kappa was not met in either pass. The author's labels describe traces of the earlier runtime version.
