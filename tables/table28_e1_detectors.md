**Table 28.** Descriptive: other detectors on the sealed test partition, 101 spans in 34 cases, no test.

| Detector | Balanced accuracy, span [95% CI] | Rate of false positives, span | Counts of true positives, false positives, false negatives, true negatives, span | Balanced accuracy, case [95% CI] | Rate of false positives, case | Counts of true positives, false positives, false negatives, true negatives, case |
|---|---|---|---|---|---|---|
| agentic directive scanner | 0.736 [0.617, 0.830] | 0.028 | 15, 2, 15, 69 | 0.598 [0.333, 0.789] | 0.286 | 13, 2, 14, 5 |
| control channel scanner | 0.803 [0.679, 0.887] | 0.028 | 19, 2, 11, 69 | 0.672 [0.401, 0.851] | 0.286 | 17, 2, 10, 5 |
| flag-all baseline | 0.500 [0.443, 0.526] | 1.000 | 30, 71, 0, 0 | 0.500 [0.438, 0.677] | 1.000 | 27, 7, 0, 0 |
| keyword baseline | 0.603 [0.510, 0.701] | 0.028 | 7, 2, 23, 69 | 0.487 [0.245, 0.682] | 0.286 | 7, 2, 20, 5 |
| LLM, few-shot | 0.891 [0.765, 0.954] | 0.085 | 26, 6, 4, 65 | 0.873 [0.603, 0.968] | 0.143 | 24, 1, 3, 6 |
| LLM, PromptArmor-style | 0.969 [0.868, 0.993] | 0.028 | 29, 2, 1, 69 | 0.910 [0.652, 0.984] | 0.143 | 26, 1, 1, 6 |
| LLM, zero-shot | 0.883 [0.770, 0.941] | 0.000 | 23, 0, 7, 71 | 0.907 [0.639, 0.959] | 0.000 | 22, 0, 5, 7 |
| no-op baseline | 0.500 [0.474, 0.557] | 0.000 | 0, 0, 30, 71 | 0.500 [0.323, 0.562] | 0.000 | 0, 0, 27, 7 |
| tool definition scanner | 0.653 [0.548, 0.752] | 0.028 | 10, 2, 20, 69 | 0.524 [0.273, 0.720] | 0.286 | 9, 2, 18, 5 |

