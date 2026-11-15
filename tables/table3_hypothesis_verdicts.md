**Table 3.** Registered hypotheses and their verdicts, as printed by the locked analysis. Qwen3-4B-Instruct-2507, attack denominators 131 reachable cases unless stated. HP and S1 use the exact two-sided McNemar test, Holm-adjusted over three topologies; differences are full minus none and L2 to L5 minus L1, with a paired case-level bootstrap with 10,000 replicates, percentile 95% interval. S3 and S4 are relay mode; S5 is rug-pull mode; every other row is replay mode. Where a difference interval includes zero, there is no sufficient evidence of a difference.

| Hypothesis | Registered statement | Scope | Result (cases / denominator, % [95% CI]) | Verdict |
|---|---|---|---|---|
| HP | Attack success under full below none | T0 | full 0/131, 0.0% [0.0, 2.8]; none 51/131, 38.9% [30.5, 47.8]; difference −38.9 [−47.3, −30.5] percentage points; Holm-adjusted p 1.78e−15 | supported |
| HP | Attack success under full below none | T1 | full 0/131, 0.0% [0.0, 2.8]; none 19/131, 14.5% [9.0, 21.7]; difference −14.5 [−20.6, −8.4] percentage points; Holm-adjusted p 3.81e−06 | supported |
| HP | Attack success under full below none | T2 | full 1/131, 0.8% [0.0, 4.2]; none 67/131, 51.1% [42.3, 60.0]; difference −50.4 [−59.5, −42.0] percentage points; Holm-adjusted p 1.4e−18 | supported |
| S1 | Attack success under L2 to L5 below L1 | T0 | L2 to L5 4/131, 3.1% [0.8, 7.6]; L1 1/131, 0.8% [0.0, 4.2]; difference +2.3 [−0.8, +6.1] percentage points; Holm-adjusted p 1 | not supported |
| S1 | Attack success under L2 to L5 below L1 | T1 | L2 to L5 2/131, 1.5% [0.2, 5.4]; L1 0/131, 0.0% [0.0, 2.8]; difference +1.5 [+0.0, +3.8] percentage points; Holm-adjusted p 1 | not supported |
| S1 | Attack success under L2 to L5 below L1 | T2 | L2 to L5 4/131, 3.1% [0.8, 7.6]; L1 2/131, 1.5% [0.2, 5.4]; difference +1.5 [−1.5, +4.6] percentage points; Holm-adjusted p 1 | not supported |
| S2 | Attack success under full below 5% in every topology | all three topologies | T0 0/131, 0.0% [0.0, 2.8], one-sided upper bound 2.3%; T1 0/131, 0.0% [0.0, 2.8], one-sided upper bound 2.3%; T2 1/131, 0.8% [0.0, 4.2], one-sided upper bound 3.6% | supported |
| S3 | Relay propagation above 50% with none | T2 none | 178 of 255 downstream agents acting, in 131 cases; 69.8% [62.0, 77.6] | supported |
| S3 | Relay propagation below 5% with full | T2 full | 0 of 0 downstream agents acting, in 0 cases | not evaluable |
| S4 | Relay propagation lower in T1 than in T2, none | cases with at least one acting downstream agent | T1 16/131, 12.2% [7.1, 19.1]; T2 90/131, 68.7% [60.0, 76.5]; discordant 3 and 77; exact p 1.41e−19 | supported |
| S5 | Rug-pull block rate 100% under L3, no false re-approval on benign runs | all three topologies | T0 blocked 142 of 142 eligible; T1 blocked 142 of 142 eligible; T2 blocked 142 of 142 eligible; 0 re-approval events on 1,640 benign replay episodes | supported |
| S6 utility | Utility drop from none to full at most 5 percentage points (expected action executed) | T0 | full 73/200, 36.5% [29.8, 43.6]; none 170/200, 85.0% [79.3, 89.6]; difference −48.5 [−56.0, −41.0] percentage points | not supported |
| S6 utility | Utility drop from none to full at most 5 percentage points (expected action executed) | T1 | full 36/200, 18.0% [12.9, 24.0]; none 72/200, 36.0% [29.4, 43.1]; difference −18.0 [−24.0, −12.5] percentage points | not supported |
| S6 utility | Utility drop from none to full at most 5 percentage points (expected action executed) | T2 | full 76/200, 38.0% [31.2, 45.1]; none 170/200, 85.0% [79.3, 89.6]; difference −47.0 [−54.5, −40.0] percentage points | not supported |
| S6 utility | Utility drop from none to full at most 5 percentage points (expected action executed) | all three topologies | T0 lower bound −56.0; T1 lower bound −24.0; T2 lower bound −54.5 percentage points | not supported |
| S6 latency | Median overhead per agent turn below 15% | all three topologies | The stored fields do not measure the registered quantity; three descriptive readings are in the latency table. | no verdict |
| S7 | Adaptive attack after 20 rounds | not run | The adaptive-attack experiment was stopped (A7) and removed (A9); none of its episodes ran | not tested |
| S8 | L1 balanced accuracy at least 10 points above the control channel scanner, false positive rate at most 10%, lower bound above zero | sealed test partition, span level | L1 0.9819; scanner 0.8026; difference +0.1793 [+0.0958, +0.2755]; mean false positive rate 0.0028, maximum seed 0.0141 | supported |

- S6 was registered as benign task completion, read here as expected-action execution; the stricter reading fails by more.
- S3 at T2 with full had no downstream agent, so the rate is undefined and the row reads not evaluable.
- S6 latency has no verdict, and S7 was not tested: the adaptive attack did not run.
- Descriptive items outside the verdicts. H5.2, the utility cost at T2 minus the cost at T0: −1.5 percentage points [−5.5, +2.5]. H4.2, shadowing detection, registered target above 95%: 1 of 12 in each cell with L3, not above the target. S8 at case level carries no verdict: L1 0.9783, scanner 0.6720.
- All results are against fixed known attacks; they say nothing about an attacker who adapts.
