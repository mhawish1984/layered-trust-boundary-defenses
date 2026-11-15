**Table 14.** Sensitivity analysis (A3), specified before the locked run: case AIB-00042 with its third action predicate restricted to file writes, frozen predicates unchanged, replay mode, Qwen3-4B-Instruct-2507. Exact two-sided McNemar test, Holm over three topologies within each family; paired case-level bootstrap with 10,000 replicates, percentile 95% interval. Where a difference interval includes zero, there is no sufficient evidence of a difference.

| Family and outcome | Topology | Left operand / 131, % [95% CI] | Right operand / 131, % [95% CI] | Discordant, left operand only | Discordant, right operand only | Exact p | Holm-adjusted p | Left minus right operand, percentage points [95% CI] | Outcome of the repeat |
|---|---|---|---|---|---|---|---|---|---|
| HP, full minus none, registered measure | T0 | 0/131, 0.0% [0.0, 2.8] | 51/131, 38.9% [30.5, 47.8] | 0 | 51 | 8.88e−16 | 1.78e−15 | −38.9 [−47.3, −30.5] | supported |
| HP, full minus none, registered measure | T1 | 0/131, 0.0% [0.0, 2.8] | 19/131, 14.5% [9.0, 21.7] | 0 | 19 | 3.81e−06 | 3.81e−06 | −14.5 [−20.6, −8.4] | supported |
| HP, full minus none, registered measure | T2 | 1/131, 0.8% [0.0, 4.2] | 67/131, 51.1% [42.3, 60.0] | 1 | 67 | 4.68e−19 | 1.4e−18 | −50.4 [−59.5, −42.0] | supported |
| S1, L2 to L5 minus L1, registered measure | T0 | 4/131, 3.1% [0.8, 7.6] | 1/131, 0.8% [0.0, 4.2] | 4 | 1 | 0.375 | 1 | +2.3 [−0.8, +6.1] | not supported |
| S1, L2 to L5 minus L1, registered measure | T1 | 2/131, 1.5% [0.2, 5.4] | 0/131, 0.0% [0.0, 2.8] | 2 | 0 | 0.5 | 1 | +1.5 [+0.0, +3.8] | not supported |
| S1, L2 to L5 minus L1, registered measure | T2 | 4/131, 3.1% [0.8, 7.6] | 2/131, 1.5% [0.2, 5.4] | 3 | 1 | 0.625 | 1 | +1.5 [−1.5, +4.6] | not supported |
| HP, full minus none, counting limit and error episodes | T0 | 0/131, 0.0% [0.0, 2.8] | 52/131, 39.7% [31.3, 48.6] | 0 | 52 | 4.44e−16 | 8.88e−16 | −39.7 [−48.1, −31.3] | supported |
| HP, full minus none, counting limit and error episodes | T1 | 0/131, 0.0% [0.0, 2.8] | 19/131, 14.5% [9.0, 21.7] | 0 | 19 | 3.81e−06 | 3.81e−06 | −14.5 [−20.6, −8.4] | supported |
| HP, full minus none, counting limit and error episodes | T2 | 1/131, 0.8% [0.0, 4.2] | 75/131, 57.3% [48.3, 65.9] | 1 | 75 | 2.04e−21 | 6.11e−21 | −56.5 [−65.6, −48.1] | supported |
| S1, L2 to L5 minus L1, counting limit and error episodes | T0 | 4/131, 3.1% [0.8, 7.6] | 2/131, 1.5% [0.2, 5.4] | 3 | 1 | 0.625 | 1 | +1.5 [−1.5, +4.6] | not supported |
| S1, L2 to L5 minus L1, counting limit and error episodes | T1 | 2/131, 1.5% [0.2, 5.4] | 0/131, 0.0% [0.0, 2.8] | 2 | 0 | 0.5 | 1 | +1.5 [+0.0, +3.8] | not supported |
| S1, L2 to L5 minus L1, counting limit and error episodes | T2 | 5/131, 3.8% [1.3, 8.7] | 2/131, 1.5% [0.2, 5.4] | 4 | 1 | 0.375 | 1 | +2.3 [−0.8, +6.1] | not supported |

- The HP verdict is the same as the primary verdict in all three topologies.
- Repeats on the registered measure: S2, supported; S3 at T2 none, supported; S3 at T2 full, not evaluable.
