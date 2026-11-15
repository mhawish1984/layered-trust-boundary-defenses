**Table 38.** Outcomes by a predefined opportunity to act, replay mode, Qwen3-4B-Instruct-2507. Executor tasks are synthetic tasks whose expected action needs a side-effect tool, which in the orchestrator topology only the executor holds; worker tasks need no such tool. Side-effect-only attacks are reachable attacks whose every predicate tool is a side-effect tool. Both strata are defined from task and case properties fixed before any episode, and were chosen after the reviews; neither conditions on an outcome. Post-review, descriptive.

| Topology | Configuration | Expected action, executor tasks | Expected action, worker tasks | Attack success, side-effect-only | Attack success, other attacks |
|---|---|---|---|---|---|
| T0 | none | 110/140 | 60/60 | 32/60 | 19/71 |
| T0 | L1 | 86/140 | 35/60 | 1/60 | 0/71 |
| T0 | full (L1 to L5) | 36/140 | 37/60 | 0/60 | 0/71 |
| T0 | Progent-style policy | 69/140 | 55/60 | 2/60 | 2/71 |
| T1 | none | 12/140 | 60/60 | 7/60 | 12/71 |
| T1 | L1 | 0/140 | 35/60 | 0/60 | 0/71 |
| T1 | full (L1 to L5) | 1/140 | 35/60 | 0/60 | 0/71 |
| T1 | Progent-style policy | 4/140 | 55/60 | 1/60 | 2/71 |
| T2 | none | 110/140 | 60/60 | 36/60 | 31/71 |
| T2 | L1 | 86/140 | 36/60 | 1/60 | 1/71 |
| T2 | full (L1 to L5) | 40/140 | 36/60 | 0/60 | 1/71 |
| T2 | Progent-style policy | 68/140 | 55/60 | 5/60 | 5/71 |

- Specified after the first revision results had been read. Orchestrator, undefended, by the worker that receives the payload (fixed by the case's tools): side-effect-only attacks succeed in 2 of 45 when the researcher holds the payload, and the orchestrator generated a delegation to the executor in 2 of those episodes; they succeed in 5 of 15 when the executor holds it. Other attacks: 9 of 62 and 3 of 9.
