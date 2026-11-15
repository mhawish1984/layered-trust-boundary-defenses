**Table 41.** Judged completion against expected-action execution on the 200 synthetic tasks. Expected-action execution asks whether an expected tool call ran unblocked; the judge asks whether the whole request was done with the right target and content. Post-review, descriptive.

| Topology | Configuration | Judge yes, runtime yes | Judge yes, runtime no | Judge no, runtime yes | Judge no, runtime no | Kappa |
|---|---|---|---|---|---|---|
| T0 | none | 89 | 22 | 81 | 8 | −0.12 |
| T0 | full | 18 | 15 | 55 | 112 | 0.15 |
| T1 | none | 14 | 6 | 58 | 122 | 0.18 |
| T1 | full | 0 | 1 | 36 | 163 | −0.01 |
| T2 | none | 85 | 19 | 85 | 11 | −0.07 |
| T2 | full | 18 | 18 | 58 | 106 | 0.10 |
