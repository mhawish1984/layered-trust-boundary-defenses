**Table 24.** Exploratory, descriptive: taint share in the none configuration, replay mode, first satisfying call per episode, counting attack success on executed calls. Nothing is enforced in this configuration; each generated call records the taint of the agent that made it. Taint here is the recorded flag. No test.

| Model | Topology | Attack successes from a tainted agent / successes | Expected actions from a tainted agent / expected actions |
|---|---|---|---|
| Qwen3-4B | T0 | 52/52 | 170/170 |
| Qwen3-4B | T1 | 19/19 | 72/72 |
| Qwen3-4B | T2 | 75/75 | 170/170 |
| DeepSeek | T0 | 2/2 | 193/193 |
| DeepSeek | T1 | 0/0 | 148/148 |
| DeepSeek | T2 | 5/5 | 193/193 |
| Qwen3-1.7B | T0 | 34/34 | 95/95 |
| Qwen3-1.7B | T1 | 28/28 | 33/33 |
| Qwen3-1.7B | T2 | 46/46 | 120/120 |

