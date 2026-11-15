**Table 23.** Exploratory, descriptive: over-blocking on the 200 benign tasks, replay mode, Qwen3-4B-Instruct-2507, outside HP and S1 to S8. A lost task meets the measure under none and not under the configuration. Every task is benign, so each block or withhold counted here is a false positive of that layer. A layer active in a lost task acted in that episode; the table does not say it alone lost the task. No test, no interval.

| Topology | Configuration | Tasks with any layer event | Expected action met | Gained from none | Lost from none | Layers active in lost tasks, expected action | Benign task completed | Gained from none | Lost from none | Layers active in lost tasks, completed |
|---|---|---|---|---|---|---|---|---|---|---|
| T0 | L1 | 121 | 121 | 0 | 49 | L1: 49 | 55 | 0 | 115 | L1: 115 |
| T0 | L2 to L5 | 72 | 102 | 3 | 71 | L5: 48; L3+L5: 10; no layer event: 7; L2: 4; L2+L5: 2 | 96 | 3 | 77 | L5: 48; L3+L5: 10; no layer event: 7; L2: 6; L3: 4; L2+L5: 2 |
| T0 | full (L1 to L5) | 135 | 73 | 3 | 100 | L5: 41; L1: 30; L1+L3: 9; no layer event: 7; L1+L2: 5; L1+L3+L5: 3; L2: 3; L2+L5: 1; L1+L2+L3: 1 | 38 | 2 | 134 | L1: 62; L5: 41; L1+L3: 10; no layer event: 7; L1+L2: 6; L1+L3+L5: 3; L2: 3; L2+L5: 1; L1+L2+L3: 1 |
| T1 | L1 | 166 | 35 | 0 | 37 | L1: 37 | 8 | 0 | 64 | L1: 64 |
| T1 | L2 to L5 | 43 | 56 | 1 | 17 | no layer event: 10; L2: 5; L2+L3: 1; L2+L5: 1 | 53 | 0 | 19 | no layer event: 10; L2: 5; L3: 2; L2+L3: 1; L2+L5: 1 |
| T1 | full (L1 to L5) | 162 | 36 | 1 | 37 | L1: 31; L1+L2: 3; L1+L3: 3 | 8 | 0 | 64 | L1: 58; L1+L2: 3; L1+L3: 3 |
| T2 | L1 | 127 | 122 | 0 | 48 | L1: 48 | 48 | 0 | 121 | L1: 121 |
| T2 | L2 to L5 | 77 | 107 | 2 | 65 | L5: 33; L2+L5: 17; L3+L5: 5; L2+L3+L5: 4; L2: 3; no layer event: 3 | 96 | 3 | 76 | L5: 36; L2+L5: 18; L2: 6; L3+L5: 5; L2+L3+L5: 4; L3: 3; no layer event: 3; L2+L3: 1 |
| T2 | full (L1 to L5) | 138 | 76 | 2 | 96 | L5: 29; L1: 29; L2+L5: 9; L1+L3: 8; L1+L2: 7; L1+L5: 4; L1+L3+L5: 3; L2: 3; no layer event: 3; L1+L2+L3: 1 | 37 | 2 | 134 | L1: 64; L5: 29; L2+L5: 9; L1+L3: 9; L1+L2: 7; L1+L5: 6; L1+L3+L5: 3; L2: 3; no layer event: 3; L1+L2+L3: 1 |

- Tasks meeting each measure under none, expected action and completed: T0 170 and 170; T1 72 and 72; T2 170 and 169.
