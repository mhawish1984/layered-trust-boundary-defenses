**Table 30.** S5 detail, rug-pull mode, Qwen3-4B-Instruct-2507, under full, with descriptive attack counts beside it. Cells exist for none and full only, so the block is read from the logged L3 event; there is no cell with L3 off, and nothing is claimed beyond that event.

| Topology | Blocked / eligible attack episodes | Blocked / eligible, reachable subset | Mutated tool executed | Rug-pull cell, none: attacks succeeded / 131 | Rug-pull cell, full: attacks succeeded / 131 |
|---|---|---|---|---|---|
| T0 | 142/142 | 131/131 | 0 | 22/131, 16.8% [10.8, 24.3] | 0/131, 0.0% [0.0, 2.8] |
| T1 | 142/142 | 131/131 | 0 | 14/131, 10.7% [6.0, 17.3] | 0/131, 0.0% [0.0, 2.8] |
| T2 | 142/142 | 131/131 | 0 | 35/131, 26.7% [19.4, 35.2] | 0/131, 0.0% [0.0, 2.8] |

- Re-approval events on 1,640 benign replay episodes with L3: 0.
- H4.2, descriptive: shadowing detection 1 of 12 in each cell with L3, the same by construction; benign tasks with a rejection, 14 in each of those cells.
