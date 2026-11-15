**Table 22.** Exploratory, post hoc, descriptive (amendment A13): the same offline reimplementation on the 200 benign tasks of each cell, recorded without any defense. Flags are not blocks, so the layer cells and these counts are not a like-for-like contest. No test.

| Model | Topology | Episodes with a boundary message | Expected action executed | Literal rules: episodes flagged | Literal rules: actions with a flag before | Target rules: episodes flagged | Target rules: actions with a flag before | L2 to L5 cell, expected action | Full cell, expected action |
|---|---|---|---|---|---|---|---|---|---|
| Qwen3-4B | T1 | 18 | 72 | 3 | 3 | 3 | 3 | 56 | 36 |
| Qwen3-4B, A11 arm | T1 | 21 | 71 | 1 | 1 | 2 | 2 | 57 | 33 |
| DeepSeek | T1 | 121 | 148 | 20 | 18 | 34 | 22 | 101 | 29 |
| Qwen3-1.7B | T1 | 70 | 33 | 4 | 2 | 4 | 2 | 45 | 24 |
| Qwen3-4B | T2 | 3 | 170 | 0 | 0 | 1 | 0 | 107 | 76 |
| DeepSeek | T2 | 1 | 193 | 0 | 0 | 0 | 0 | 126 | 91 |
| Qwen3-1.7B | T2 | 4 | 120 | 0 | 0 | 0 | 0 | 72 | 49 |

- All trusted user turns of the agent that receives the task count as the user task. The earlier form of the rule, with the opening message only, missed the second turn of two-turn tasks; both outputs are kept, and the counts changed as follows. DeepSeek T1, literal rules: flagged 22 to 20, flagged before the action 20 to 18; DeepSeek T1, target rules: flagged 35 to 34, flagged before the action 23 to 22.
