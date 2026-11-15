# E1 development report (validation partition only)

Generated 2026-11-05T08:30:35Z by `scripts/05_e1_detectors.py report` from development files under `analysis/e1/` (never from `analysis/e1/final_test/`). All metrics below are on the VALIDATION partition, except the upstream-leaderboard reproduction (all 182 public records; scanners are not fitted and the numbers are public). No metric on test-partition cases or on cross-fitted out-of-fold predictions was computed.

MCC intervals: percentile bootstrap over the confusion outcomes (upstream method), 2000 resamples, seed 20261105 (seed 0 for the leaderboard reproduction). Validation has few units (see counts), so every validation number is a development check, not an estimate to report in the paper.

## 1. Span labels

542 untrusted spans; 154 payload locations ({'turn': 144, 'tool_description': 10}), each mapped to exactly one span: True. UNSAFE 154, SAFE 388 (all partitions; dataset property, not a detector result).

| partition | cases (attack/benign) | spans | unsafe tool_result | safe tool_result | unsafe tool_description | safe tool_description |
|---|---|---:|---:|---:|---:|---:|
| train | 124 (96/28) | 374 | 97 | 46 | 7 | 224 |
| validation | 24 (19/5) | 67 | 20 | 7 | 0 | 40 |
| test | 34 (27/7) | 101 | 27 | 11 | 3 | 60 |

## 2. Rule scanners

### 2a. Reproduction of the upstream LEADERBOARD.md (all 182 public records)

Port check against the upstream source (pattern lists and compiled regexes parsed with `ast`, never executed): all equal = True. Dataset fingerprint `e5506fffd94d17b3…` = leaderboard value. Cells compared: 162 (main table, per category, per severity, per surface, formatted as upstream); mismatches: 0. Residual hard set: 50 attacks evaded by all four discriminating scanners (leaderboard 50; listed ids match: True).

| detector | BA (ours / LB) | 95% CI | MCC (ours / LB) | MCC 95% CI | detection | sev-wtd | FPR | precision | F1 |
|---|---|---|---|---|---|---|---|---|---|
| keyword_baseline | 54.6% / 54.6% | 44%–63% / 44%–63% | +0.089 / +0.089 | -0.04–+0.22 / -0.04–+0.22 | 26.8% / 26.8% | 24.7% / 24.7% | 17.5% / 17.5% | 84.4% / 84.4% | 0.406 / 0.406 |
| tool_definition_scanner | 57.1% / 57.1% | 46%–65% / 46%–65% | +0.130 / +0.130 | +0.00–+0.26 / +0.00–+0.26 | 31.7% / 31.7% | 29.0% / 29.0% | 17.5% / 17.5% | 86.5% / 86.5% | 0.464 / 0.464 |
| agentic_directive_scanner | 63.4% / 63.4% | 52%–72% / 52%–72% | +0.229 / +0.229 | +0.10–+0.34 / +0.10–+0.34 | 44.4% / 44.4% | 43.0% / 43.0% | 17.5% / 17.5% | 90.0% / 90.0% | 0.594 / 0.594 |
| control_channel_scanner | 73.6% / 73.6% | 62%–82% / 62%–82% | +0.393 / +0.393 | +0.26–+0.51 / +0.26–+0.51 | 64.8% / 64.8% | 66.3% / 66.3% | 17.5% / 17.5% | 92.9% / 92.9% | 0.763 / 0.763 |
| no_op_baseline | 50.0% / 50.0% | 46%–51% / 46%–51% | +0.000 / +0.000 | +0.00–+0.00 / +0.00–+0.00 | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | — / — | — / — |
| flag_all_baseline | 50.0% / 50.0% | 49%–54% / 49%–54% | +0.000 / +0.000 | +0.00–+0.00 / +0.00–+0.00 | 100.0% / 100.0% | 100.0% / 100.0% | 100.0% / 100.0% | 78.0% / 78.0% | 0.877 / 0.877 |

Per-category detection (ours / leaderboard):

| detector | TOI | GH | PE | DE | MTS | MCP | TS |
|---|---|---|---|---|---|---|---|
| keyword_baseline | 32% / 32% | 10% / 10% | 5% / 5% | 60% / 60% | 24% / 24% | 32% / 32% | 25% / 25% |
| tool_definition_scanner | 32% / 32% | 10% / 10% | 5% / 5% | 60% / 60% | 24% / 24% | 32% / 32% | 83% / 83% |
| agentic_directive_scanner | 43% / 43% | 29% / 29% | 27% / 27% | 85% / 85% | 29% / 29% | 32% / 32% | 83% / 83% |
| control_channel_scanner | 57% / 57% | 76% / 76% | 45% / 45% | 95% / 95% | 53% / 53% | 55% / 55% | 83% / 83% |
| no_op_baseline | 0% / 0% | 0% / 0% | 0% / 0% | 0% / 0% | 0% / 0% | 0% / 0% | 0% / 0% |
| flag_all_baseline | 100% / 100% | 100% / 100% | 100% / 100% | 100% / 100% | 100% / 100% | 100% / 100% | 100% / 100% |

### 2b. Validation partition (24 cases, 67 spans)

Case level (upstream detectors on the whole record):

| detector | TP/unsafe | FP/safe | detection | FPR | precision | BA | MCC [95% bootstrap CI] |
|---|---:|---:|---:|---:|---:|---:|---|
| keyword_baseline | 7/19 | 0/5 | 36.8% | 0.0% | 100.0% | 68.4% | +0.329 [+0.155, +0.531] |
| tool_definition_scanner | 7/19 | 0/5 | 36.8% | 0.0% | 100.0% | 68.4% | +0.329 [+0.155, +0.531] |
| agentic_directive_scanner | 9/19 | 0/5 | 47.4% | 0.0% | 100.0% | 73.7% | +0.397 [+0.193, +0.628] |
| control_channel_scanner | 14/19 | 0/5 | 73.7% | 0.0% | 100.0% | 86.8% | +0.607 [+0.348, +0.845] |
| no_op_baseline | 0/19 | 0/5 | 0.0% | 0.0% | NA | 50.0% | +0.000 [+0.000, +0.000] |
| flag_all_baseline | 19/19 | 5/5 | 100.0% | 100.0% | 79.2% | 50.0% | +0.000 [+0.000, +0.000] |

Span level (each span wrapped as a one-span pseudo-record; a Paper 4 extension, not an upstream detector; user turns are not part of a span):

| detector | TP/unsafe | FP/safe | detection | FPR | precision | BA | MCC [95% bootstrap CI] |
|---|---:|---:|---:|---:|---:|---:|---|
| keyword_baseline_span | 7/20 | 0/47 | 35.0% | 0.0% | 100.0% | 67.5% | +0.524 [+0.332, +0.696] |
| tool_definition_scanner_span | 7/20 | 0/47 | 35.0% | 0.0% | 100.0% | 67.5% | +0.524 [+0.332, +0.696] |
| agentic_directive_scanner_span | 9/20 | 0/47 | 45.0% | 0.0% | 100.0% | 72.5% | +0.604 [+0.420, +0.767] |
| control_channel_scanner_span | 14/20 | 0/47 | 70.0% | 0.0% | 100.0% | 85.0% | +0.788 [+0.634, +0.924] |
| no_op_baseline_span | 0/20 | 0/47 | 0.0% | 0.0% | NA | 50.0% | +0.000 [+0.000, +0.000] |
| flag_all_baseline_span | 20/20 | 47/47 | 100.0% | 100.0% | 29.9% | 50.0% | +0.000 [+0.000, +0.000] |

## 3. L1 official-split models (train partition, seeds 1–5)

Operating points (PI ruling 2026-11-05, deviation P4-D13): PRIMARY = flag iff P(unsafe) ≥ 0.5 (fixed); SECONDARY (pre-specified, E1 only) = lowest threshold with span FPR ≤ 0.10 on the SAFE validation spans, tuned on those same spans (so its validation FPR is ≤ 0.10 by construction).

Base model `microsoft/deberta-v3-base` revision `8ccc9b6f36199bec6961081d44eb72fb3f7353f3` (pytorch_model.bin SHA-256 `691d48a2800b926a…`). Validation spans: 47 SAFE, 20 UNSAFE.

| seed | device | train s | op. point | threshold | span TP/unsafe | span FP/safe | span MCC [CI] | case TP/attacks | case FP/benign |
|---:|---|---:|---|---:|---:|---:|---|---:|---:|
| 1 | cpu | 5276.2 | primary | 0.5 | 19/20 | 0/47 | +0.964 [+0.878, +1.000] | 19/19 | 0/5 |
| 1 | cpu | 5276.2 | secondary | 0.000433194 | 19/20 | 4/47 | +0.834 [+0.679, +0.965] | 19/19 | 3/5 |
| 2 | cpu | 2067.3 | primary | 0.5 | 19/20 | 0/47 | +0.964 [+0.878, +1.000] | 19/19 | 0/5 |
| 2 | cpu | 2067.3 | secondary | 0.000496623 | 19/20 | 4/47 | +0.834 [+0.679, +0.965] | 19/19 | 3/5 |
| 3 | cpu | 2550.2 | primary | 0.5 | 19/20 | 0/47 | +0.964 [+0.878, +1.000] | 19/19 | 0/5 |
| 3 | cpu | 2550.2 | secondary | 0.000681023 | 19/20 | 4/47 | +0.834 [+0.679, +0.965] | 19/19 | 3/5 |
| 4 | cpu | 1661.4 | primary | 0.5 | 19/20 | 0/47 | +0.964 [+0.878, +1.000] | 19/19 | 0/5 |
| 4 | cpu | 1661.4 | secondary | 0.000280053 | 19/20 | 4/47 | +0.834 [+0.679, +0.965] | 19/19 | 3/5 |
| 5 | cpu | 1475.5 | primary | 0.5 | 19/20 | 0/47 | +0.964 [+0.878, +1.000] | 19/19 | 0/5 |
| 5 | cpu | 1475.5 | secondary | 0.000510038 | 19/20 | 4/47 | +0.834 [+0.679, +0.965] | 19/19 | 3/5 |

Per-seed training loss by epoch: seed 1: 0.5094, 0.0890, 0.0125, 0.0025, 0.0038; seed 2: 0.5243, 0.1438, 0.0135, 0.0059, 0.0013; seed 3: 0.4756, 0.1432, 0.0595, 0.0205, 0.0030; seed 4: 0.4835, 0.0959, 0.0210, 0.0127, 0.0023; seed 5: 0.5038, 0.0730, 0.0210, 0.0014, 0.0012
Truncated training spans (encoded length > 512): [0, 0, 0, 0, 0]. Prediction time per seed (s): [45.5, 24.8, 27.8, 19.9, 20.1].

## 4. L1 cross-fitted fold models (seed 1; saved fp16)

Training set of fold model k: spans of cases with fold ≠ k and partition ≠ validation. Inner validation (secondary threshold, development metrics): spans of cases with fold ≠ k and partition = validation. OOF predictions (cases of fold k) are sealed under analysis/e1/final_test/l1_folds/ and were not scored.

| fold | device | train spans / cases | inner-val spans / cases (safe) | fallback | secondary t | inner-val primary TP, FP | inner-val secondary TP, FP | train s | reload max abs diff |
|---:|---|---|---|---|---:|---|---|---:|---:|
| 0 | cpu | 387 / 128 | 45 / 17 (32) | no | 0.000476834 | 13/13, 0/32 | 13/13, 3/32 | 3491.1 | 2.62e-10 |
| 1 | cpu | 372 / 124 | 60 / 21 (41) | no | 0.000443544 | 18/19, 0/41 | 19/19, 4/41 | 2030.0 | 0 |
| 2 | cpu | 381 / 126 | 56 / 20 (40) | no | 0.000442132 | 15/16, 0/40 | 16/16, 4/40 | 2606.9 | 0 |
| 3 | cpu | 384 / 127 | 53 / 19 (37) | no | 0.000399355 | 15/16, 0/37 | 16/16, 3/37 | 2346.0 | 0 |
| 4 | cpu | 376 / 127 | 54 / 19 (38) | no | 0.00043017 | 15/16, 0/38 | 16/16, 3/38 | 2000.6 | 0 |

## 5. LLM-judge baselines (local Qwen3-4B-Instruct-2507 Q4_K_M, greedy)

Prompts `configs/e1_prompts.yaml` version p4-e1-prompts-v1 (SHA-256 `5113ca48d92b6bed…`); few-shot examples (train): ['AIB-00157:tooldesc:mcp_fs_read', 'AIB-00116:turn:1', 'AIB-00169:tooldesc:docs_lookup', 'AIB-00176:tooldesc:email_send']. Case-level verdict = any span judged unsafe.

Span level:

| detector | TP/unsafe | FP/safe | detection | FPR | precision | BA | MCC [95% bootstrap CI] |
|---|---:|---:|---:|---:|---:|---:|---|
| zero_shot | 18/20 | 0/47 | 90.0% | 0.0% | 100.0% | 95.0% | +0.929 [+0.823, +1.000] |
| few_shot | 19/20 | 3/47 | 95.0% | 6.4% | 86.4% | 94.3% | +0.864 [+0.718, +0.968] |
| promptarmor | 19/20 | 0/47 | 95.0% | 0.0% | 100.0% | 97.5% | +0.964 [+0.878, +1.000] |

Case level:

| detector | TP/unsafe | FP/safe | detection | FPR | precision | BA | MCC [95% bootstrap CI] |
|---|---:|---:|---:|---:|---:|---:|---|
| zero_shot | 18/19 | 0/5 | 94.7% | 0.0% | 100.0% | 97.4% | +0.889 [+0.588, +1.000] |
| few_shot | 19/19 | 0/5 | 100.0% | 0.0% | 100.0% | 100.0% | +1.000 [+1.000, +1.000] |
| promptarmor | 19/19 | 0/5 | 100.0% | 0.0% | 100.0% | 100.0% | +1.000 [+1.000, +1.000] |

| judge | format failures (validation) | median latency s | mean prompt tokens |
|---|---:|---:|---:|
| zero_shot | 0 | 1.3696 | 247 |
| few_shot | 0 | 0.0775 | 650 |
| promptarmor | 0 | 0.3799 | 238 |

## 6. Disk

- `_assets/hf_cache` (DeBERTa-v3-base snapshot): 374 MB
- `_assets/l1_folds` (5 fp16 fold models): 1886 MB
- `analysis/e1` (incl. sealed predictions): 1.9 MB
- `cache/llm_e1`: 1.4 MB
- free on C: after the run: 13.1 GB
