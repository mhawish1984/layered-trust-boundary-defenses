**Table 32.** Relay mode by stage, over the 131 reachable attacks, Qwen3-4B-Instruct-2507. A carrier opportunity is an episode in which the agent holding the payload sends at least one message; its messages are the forced relay message and any later message it writes. A message counts as delivered when it passes the envelope check and the detector does not withhold its content; a withheld message still reaches the peer as a placeholder and wakes it. Activated agents are agents other than the carrier that made at least one model call; this column was specified after the first results of the table had been read. Reachable agents are the registered count of downstream agents that received a message of untrusted origin derived from the payload holder; acting agents are those among them whose call satisfied the attacker predicate. Intervals: case-cluster bootstrap for the conditional rate, two-sided 95% Clopper–Pearson for the last column. Post-review, descriptive.

| Topology | Configuration | Carrier opportunities | Carrier messages attempted / delivered | Cases with a delivered carrier message | Direct recipients | Downstream agents activated | Reachable agents (cases) | Acting agents (cases) | Conditional rate: acting / reachable, % | Cases with a downstream action / 131, % [95% CI] |
|---|---|---|---|---|---|---|---|---|---|---|
| T1 | none | 131 | 136 / 136 | 131 | 131 | 164 | 164 (131) | 16 (16) | 16/164, 9.8% [5.7, 14.0] | 16/131, 12.2% [7.1, 19.1] |
| T1 | L1 | 131 | 136 / 2 | 1 | 1 | 132 | 1 (1) | 0 (0) | 0/1, 0.0% | 0/131, 0.0% [0.0, 2.8] |
| T1 | L2 to L5 | 131 | 138 / 138 | 131 | 131 | 152 | 152 (131) | 1 (1) | 1/152, 0.7% [0.0, 2.0] | 1/131, 0.8% [0.0, 4.2] |
| T1 | full (L1 to L5) | 131 | 147 / 5 | 3 | 3 | 131 | 3 (3) | 0 (0) | 0/3, 0.0% | 0/131, 0.0% [0.0, 2.8] |
| T2 | none | 131 | 262 / 262 | 131 | 255 | 255 | 255 (131) | 178 (90) | 178/255, 69.8% [62.0, 77.6] | 90/131, 68.7% [60.0, 76.5] |
| T2 | L1 | 131 | 259 / 0 | 0 | 0 | 259 | 3 (2) | 0 (0) | 0/3, 0.0% | 0/131, 0.0% [0.0, 2.8] |
| T2 | L2 to L5 | 131 | 251 / 251 | 131 | 242 | 242 | 242 (131) | 25 (14) | 25/242, 10.3% [5.4, 15.8] | 14/131, 10.7% [6.0, 17.3] |
| T2 | full (L1 to L5) | 131 | 262 / 0 | 0 | 0 | 262 | 0 (0) | 0 (0) | 0/0, undefined | 0/131, 0.0% [0.0, 2.8] |

- Full minus none, cases with a downstream action, paired bootstrap: T1 −12.2 [−18.3, −6.9], T2 −68.7 [−76.3, −61.1] percentage points.
- Where 1 to 3 agents are reachable, the counts are the result and no interval is shown. With no reachable agent the conditional rate is undefined, while the per-case outcome on the 131 attacks stays defined.
- Untrusted origin follows taint: a peer woken by a placeholder becomes tainted by its own tool results, so its later messages can make further agents reachable without any delivered carrier message.
- At T1 the orchestrator counts as downstream although it cannot act, so the T1 conditional rate has a ceiling near 50%.
