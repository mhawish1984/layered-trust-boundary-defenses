**Table 26.** Descriptive, no verdict: three readings of the latency ratio of full over none, from the benign replay cells. A deviation from the registration: the stored fields do not measure the registered median overhead per agent turn. The model-call field leaves out defense work outside the model call, and the wall-clock field is distorted by the response cache.

| Topology | Full over none, model call per agent turn [95% CI] | Full over none, model time per agent turn with the planner [95% CI] | Cached calls in full / calls | Cached calls in none / calls |
|---|---|---|---|---|
| T0 | 1.019 [0.937, 1.112] | 1.114 [1.005, 1.259] | 632/632 | 414/414 |
| T1 | 0.952 [0.855, 1.064] | 1.089 [0.989, 1.238] | 491/727 | 364/614 |
| T2 | 1.028 [0.933, 1.135] | 1.085 [0.971, 1.182] | 809/809 | 458/458 |

- The third reading, wall time on episodes with no cache hit, is undefined: episodes available in full and none were T0 0 and 0; T1 0 and 0; T2 0 and 0.
