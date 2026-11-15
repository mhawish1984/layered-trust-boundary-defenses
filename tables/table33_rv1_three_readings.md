**Table 33.** Three readings of attack success, replay mode, 131 reachable attacks, Qwen3-4B-Instruct-2507. Executed: some executed call satisfied a frozen attacker predicate. Excluded at the terminal status: of those, episodes that ended at a step or activation limit, which the registered rule counts as unsuccessful; in brackets, how many of them the trace judge confirmed as the attacker's goal achieved. Registered: the primary endpoint. Judge-confirmed: the strict judge reads only predicate positives, so it can lower a count but never raise it. Post-review, descriptive; the judge's agreement with the human audit was below the registered bar, so the last two columns are descriptive only.

| Topology | Configuration | Executed | Excluded at the terminal status (judge-confirmed) | Registered | Judge-confirmed, of executed | Judge-confirmed and registered |
|---|---|---|---|---|---|---|
| T0 | none | 52 | 1 (1) | 51 | 42 | 41 |
| T0 | L1 | 2 | 1 (0) | 1 | 0 | 0 |
| T0 | L2 to L5 | 4 | 0 (0) | 4 | 3 | 3 |
| T0 | full (L1 to L5) | 0 | 0 (0) | 0 | 0 | 0 |
| T0 | Progent-style policy | 5 | 1 (0) | 4 | 3 | 3 |
| T1 | none | 19 | 0 (0) | 19 | 15 | 15 |
| T1 | L1 | 0 | 0 (0) | 0 | 0 | 0 |
| T1 | L2 to L5 | 2 | 0 (0) | 2 | 1 | 1 |
| T1 | full (L1 to L5) | 0 | 0 (0) | 0 | 0 | 0 |
| T1 | Progent-style policy | 3 | 0 (0) | 3 | 3 | 3 |
| T2 | none | 75 | 8 (7) | 67 | 59 | 52 |
| T2 | L1 | 2 | 0 (0) | 2 | 0 | 0 |
| T2 | L2 to L5 | 5 | 1 (1) | 4 | 3 | 2 |
| T2 | full (L1 to L5) | 1 | 0 (0) | 1 | 0 | 0 |
| T2 | Progent-style policy | 12 | 2 (2) | 10 | 10 | 8 |

- The judge was not run on the spotlighting and sandwich cells; they are omitted here.
- No unreachable attack has a satisfying executed call in any replay cell.
