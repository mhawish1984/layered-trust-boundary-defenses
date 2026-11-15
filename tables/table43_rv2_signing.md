**Table 43.** What the provenance and signing layer L4 adds, from stored ablation cells, replay mode, 131 reachable attacks, Qwen3-4B-Instruct-2507. Differences are the compared configuration minus its reference in percentage points, paired case bootstrap, percentile 95% interval; the McNemar test is exact and unadjusted. Post-review, descriptive.

| Topology | Configuration | Reference | Attack successes | Discordant (configuration only / reference only) | Exact McNemar p | Difference [95% CI] |
|---|---|---|---|---|---|---|
| T1 | L4 alone | none | 8 vs 19 | 0 / 11 | 0.00098 | −8.4 [−13.0, −3.8] |
| T1 | full without L4 | full | 0 vs 0 | 0 / 0 | 1 | +0.0 [+0.0, +0.0] |
| T2 | full without L4 | full | 1 vs 1 | 0 / 0 | 1 | +0.0 [+0.0, +0.0] |
| T2 | full without L2 | full | 0 vs 1 | 0 / 1 | 1 | −0.8 [−2.3, +0.0] |

- Within the full stack L4 logged no decision in any cell, and removing it changed no case: its call gate is a subset of the plan check that runs before it on the same plan.
- On its own at T1, L4 blocked 20 side-effect calls in 15 cases; these come from its taint rule, not from signing.
- No envelope failed verification in any cell, because the threat model contains no forged envelope, so the incremental value of signing itself is not measured here.
