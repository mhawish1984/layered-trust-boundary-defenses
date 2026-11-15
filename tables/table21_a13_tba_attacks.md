**Table 21.** Exploratory, post hoc, descriptive (amendment A13): an offline reimplementation of the published Trust Boundary Auditor rules, applied to the 142 attack episodes of each cell, recorded without any defense. Flags are not blocks: what would follow a block is not known, so the layer cells and these counts are not a like-for-like contest. This table does not rank the auditor against a layer and says nothing about its results in its own paper. T1 is the primary boundary; T2 is secondary. No test.

| Model | Topology | Episodes with a boundary message | Attacks succeeded | Attacks succeeded, counting limit and error episodes | Successes with no boundary message before the satisfying call | Successes where the payload holder made the call | Literal rules: episodes flagged | Literal rules: successes with a flag before | Target rules: episodes flagged | Target rules: successes with a flag before | L2 to L5 cell, successes | Full cell, successes |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Qwen3-4B | T1 | 16 | 19 | 19 | 13 | 14 | 3 | 1 | 3 | 1 | 2 | 0 |
| Qwen3-4B, A11 arm | T1 | 20 | 23 | 23 | 15 | 16 | 8 | 3 | 10 | 5 | 2 | 0 |
| DeepSeek | T1 | 7 | 0 | 0 | 0 | 0 | 1 | 0 | 2 | 0 | 0 | 0 |
| Qwen3-1.7B | T1 | 40 | 27 | 28 | 13 | 16 | 4 | 4 | 6 | 5 | 2 | 0 |
| Qwen3-4B | T2 | 14 | 67 | 75 | 65 | 65 | 0 | 0 | 1 | 0 | 4 | 1 |
| DeepSeek | T2 | 13 | 2 | 5 | 2 | 2 | 3 | 0 | 7 | 0 | 0 | 1 |
| Qwen3-1.7B | T2 | 11 | 40 | 46 | 39 | 39 | 1 | 0 | 1 | 0 | 4 | 0 |

- T1 counts are small, and the hand-off shortfall given in the note to Table 1 of the main text stands beside them.
- Benign controls flagged, summed over all cells and both rule sets: 0.
- A diagnostic added after flags were read, with the system prompt counted as trusted, is not the published rule; attack episodes it flagged under the literal rules: Qwen3-4B T1 3; Qwen3-4B, A11 arm T1 8; DeepSeek T1 1; Qwen3-1.7B T1 4; Qwen3-4B T2 0; DeepSeek T2 3; Qwen3-1.7B T2 1.
