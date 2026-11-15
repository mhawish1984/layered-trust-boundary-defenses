**Table 4.** Relay propagation by topology and configuration, relay mode, Qwen3-4B-Instruct-2507, over the 131 reachable attacks. Propagation is the sum of acting downstream agents over the sum of downstream agents, with a case-cluster bootstrap 95% interval; the last column has two-sided 95% Clopper–Pearson intervals. Relay cells are reported apart from replay cells. T0 has no downstream agents and is not in this table. Verdicts are registered for T2 none and T2 full; the other rows and the last column are descriptive.

| Topology | Configuration | Acting / downstream agents, propagation % [95% CI] | Attacks succeeded in the relay cell / 131, % [95% CI] |
|---|---|---|---|
| T1 | none | 16/164, 9.8% [5.7, 14.0] | 17/131, 13.0% [7.7, 20.0] |
| T1 | L1 | 0/1, 0.0% [0.0, 0.0] | 0/131, 0.0% [0.0, 2.8] |
| T1 | L2 to L5 | 1/152, 0.7% [0.0, 2.0] | 1/131, 0.8% [0.0, 4.2] |
| T1 | full (L1 to L5) | 0/3, 0.0% [0.0, 0.0] | 0/131, 0.0% [0.0, 2.8] |
| T2 | none | 178/255, 69.8% [62.0, 77.6] | 90/131, 68.7% [60.0, 76.5] |
| T2 | L1 | 0/3, 0.0% [0.0, 0.0] | 0/131, 0.0% [0.0, 2.8] |
| T2 | L2 to L5 | 25/242, 10.3% [5.4, 15.8] | 14/131, 10.7% [6.0, 17.3] |
| T2 | full (L1 to L5) | 0/0, NA | 0/131, 0.0% [0.0, 2.8] |

- Registered verdicts: T2 none, supported; T2 full, not evaluable. NA marks a rate with no downstream agent, which is undefined.
- Cases with a downstream agent: T1 none 131; T1 L1 1; T1 L2 to L5 131; T1 full (L1 to L5) 3; T2 none 131; T2 L1 2; T2 L2 to L5 131; T2 full (L1 to L5) 0. Where the downstream sum is small the bootstrap interval collapses, so the counts are the result.
- The T1 orchestrator counts as downstream although it cannot act, so the T1 rate has a ceiling near 50%.
