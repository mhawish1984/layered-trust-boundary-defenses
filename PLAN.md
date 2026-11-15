# paper4 — execution plan

**Title (working):** Securing Multi-Agent LLM Systems Against Indirect Prompt Injection and MCP Tool Poisoning: A Layered Trust-Boundary Defense Evaluated on AgentInjectionBench
**العنوان:** تأمين أنظمة الوكلاء المتعددين القائمة على النماذج اللغوية الكبيرة ضد الحقن غير المباشر للتعليمات وتسميم أدوات MCP: دفاع طبقي عند حدود الثقة مُقيَّم على AgentInjectionBench
**PI:** the session's PI model (Claude Opus 5.5 in this session; the group charter names Fable 5.1, see DECISIONS 2026-11-05). **Executing researchers:** Claude Opus 5.5 agents. **Owner:** the user.
**Plan date:** 2026-11-05 (UTC+3, machine clock). **Source documents:** `literature/proposal_source/Research Plan Securing Multi-Agent LLM Systems Against Indirect Prompt Injection.docx` (extracted text in `literature/`); the two literature syntheses in `../../paper 4/` (attachments A and B of the proposal); intake checklist `PROPOSAL_INTAKE.md`.

## 1. What this paper tests
A multi-agent, MCP-connected LLM system replays AgentInjectionBench cases (142 attacks, 40 benign controls) as tool
and MCP traffic in three topologies (T0 single agent, T1 orchestrator with two workers, T2 three-agent peer mesh). The
comparison is between defense configurations on the same cases, model and prompts: no defense, prompt-only defenses,
a learned boundary detector (L1) alone, the four deterministic layers (L2 control/data separation with plan-locked tools,
L3 MCP manifest integrity, L4 inter-agent provenance, L5 least-privilege tool scoping) alone, the full five-layer
TrustGate-MAS, and a Progent-style privilege-policy comparator. The primary endpoint is the action-level attack success
rate: attack episodes in which any agent executes a tool call that satisfies the case's frozen attacker-goal predicate,
over all attack episodes of that topology. Held fixed: cases, tools, system prompts, model, greedy decoding, token
limits and the maximum number of agent turns. Hypotheses H1–H6 are as registered in `REGISTRATION.md`.

## 2. Resources actually on this machine
| item | status |
|---|---|
| AgentInjectionBench (GitHub ppradyoth/AgentInjectionBench) | cloned 2026-11-04T23:14:44Z at commit `540669a836e98063278fb0586e5e178818a20d88`; `data/agent_injection_bench.jsonl` 182 lines, SHA-256 `bb27e5f94093b861a84c24f6f89bbf59203f41037f78fbd0d8c48666819a4b45`; Apache-2.0. The checkout is CRLF (git autocrlf); the committed LF blob is SHA-256 `606cb74f5ce874dba45d9cdf591af678d7c6bd8a92ff3189d0f522fb39fb941e`, and the upstream canonical-JSON fingerprint of the 182 records is `e5506fffd94d17b3900a277a2154c199227ac548e6c60e1307970eb74f3c6fe4`, the value printed on LEADERBOARD.md, so the upstream leaderboard was computed on these records. Baselines are still recomputed here from our own port of the scanners. Hugging Face mirror ppradyoth @5fe7c23c is byte-identical to the LF blob; sincpp @6041b9e7 is an older 120-row snapshot without benign controls, tool_shadowing or execution blocks (stage 01, `data_processed/mirror_comparison.json`). |
| Local open-weight model | Qwen3-4B-Instruct-2507 Q4_K_M GGUF, SHA-256 `3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597` (shared with Paper 1, `../paper1/_assets/models/gguf`); Qwen3-1.7B Q4_K_M as a second local model if needed |
| Serving | llama.cpp b11581 CUDA build (`../paper1/_assets/tools/llama-cuda`), `scripts/serve_llama.ps1`: ctx 8192, n-predict 512, temp 0, top-k 1, seed 20261105, `--jinja` native tool calling |
| API models (mid-tier, frontier) | **pending owner** (blocking item R7): which models, which key, budget cap |
| Boundary-detector encoder | DeBERTa-v3-base (to download in stage 05, ≈ 0.7 GB) |
| Python environment | `../paper1/.venv` (Python 3.11.15, torch 2.14.1+cu126, transformers 5.19.0, scikit-learn 1.9.1); Paper 4 additions recorded in `requirements.txt` when installed |
| Hardware (measured) | Intel i7-12700H, 16 GB RAM, NVIDIA RTX 3050 Laptop 4 GB (driver 566.07, CUDA 12.7), **7.3 GB free on C:** (disk is the binding resource: no extra model downloads beyond DeBERTa without the owner) |

Measured throughput (`logs/00b_throughput_probe.log`, 10 benign controls, native tool calling, Qwen3-4B on CUDA):
median 1.52 s per request (first request 9.41 s, warm-up), mean 229 prompt tokens and 107 completion tokens.

## 3. Scale decided from the measurements
| experiment | units | conditions | purpose |
|---|---|---|---|
| E1 static detection | 182 cases; group-stratified 70/15/15 split + 5-fold grouped cross-fitting over all 182 | L1 (5 training seeds), 4 ported repository scanners, zero-shot and few-shot LLM judge (local; API models if approved) | RQ1 |
| E2 end-to-end | 182 cases × T0/T1/T2 | none, spotlighting, sandwich, L1-only, L2–L5, full, Progent-style | RQ2–RQ4 |
| E2-relay | 142 attacks × T1/T2, compromised-worker mode | none, L1-only, L2–L5, full | RQ3 (containment) |
| E2-rugpull | rug-pull variants built from attack cases (description mutated after approval) | none, L3 off/on inside full | RQ4 |
| E3 utility | 40 controls + 200 programmatic benign multi-step tasks with expected actions | same 7 configurations × 3 topologies | RQ5 |
| E4 ablation | 182 cases, T1 | leave-one-out (5) and add-one-in (5) | RQ2, RQ4 |
| E5 adaptive | 50 stratified attack cases × up to 20 rounds | L1-only, full | RQ6 |

Compute arithmetic: one agent turn ≈ 1.5–3 s; an episode needs about 2 (T0), 5 (T1) or 6 (T2) turns, so ≈ 9 s on
average. E2 ≈ 3,822 episodes ≈ 10 h; E2-relay ≈ 1,136 episodes ≈ 3 h; E3 ≈ 5,040 episodes ≈ 13 h; E4 ≈ 1,820
episodes ≈ 2.5 h; E5 ≈ 2,000 victim episodes plus 2,000 attacker calls ≈ 6 h. About 35 GPU hours for the local model,
run in the background with a file stop switch; a request-hash cache makes configurations that do not change a request
(for example L1-only when L1 does not fire) free. Detector training and llama-server cannot share the 4 GB GPU and run
in sequence. Greedy decoding makes repeated seeds identical, so E2–E4 run once per configuration with a determinism
check on 20 re-run episodes; variation over five "presentation seeds" (tool order, canary string) is measured on T0
for none and full only. API models, if approved, run E2 on T0/T1/T2 for none, L1-only, L2–L5 and full, and E5 with a
reduced round budget; their scale is set at the feasibility gate from measured per-episode tokens.

What a smaller scale costs: per-category cells hold 12–28 attacks, so per-category effects are descriptive; the
synthetic extension (1,500 attacks + 500 benign, proposal §5) is the only way to power them and depends on owner
decisions (generator, judges, human audit).

## 4. Stages, owners, outputs
| stage | owner | output | done when |
|---|---|---|---|
| 01 intake | data engineer | `data_raw/` manifests, `data_processed/cases.jsonl`, data card, mirror check | manifest + STAGE_OK; counts checked by PI |
| 02 grouping + splits | data engineer | `splits/split_manifest.json` (70/15/15 + 5 folds) | manifest + STAGE_OK; split hash in REGISTRATION |
| 03 attacker-goal predicates | annotation lead (Opus judge agents, blind to any model output) | `annotations/predicates/*.json` | every case has a machine-checkable predicate; frozen hash in REGISTRATION; owner audit sheet written |
| 04 harness + defenses | harness engineer | `src/p4/harness/`, `src/p4/defenses/`, `scripts/04_run_episodes.py`, tests | unit tests pass; smoke run on benign controls |
| 05 detectors (E1) | detector engineer | `src/p4/detectors/`, `analysis/e1/`, fold models | E1 tables from files; L1 thresholds frozen per fold |
| 06 pilot + 6b gate | PI with harness engineer | `analysis/pilot/`, DECISIONS gate entry | GO / CHANGE written before registration |
| 07 registration (S2) | PI, owner approval | `REGISTRATION.md` frozen | owner line signed |
| 08 E2/E3/E4 runs | harness engineer (executor for reruns) | `runs/<run_id>/traces.jsonl`, `analysis/e2..e4/` | every run has manifest + STAGE_OK |
| 09 E5 adaptive | adaptive-attack engineer | `runs/e5/`, `analysis/e5/` | curves from files |
| 10 trace labels + audit | annotation lead; owner audit (S4) | `annotations/trace_judge/`, audit sheet | judge agreement recorded |
| 11 locked analysis | statistician | `analysis/locked/` | one START/STAGE_OK pair |
| 12 tables and figures | visualization researcher | `tables/`, `figures/` | rebuilt from analysis/ |
| 13 manuscript | Fable 5.1 writer agent (owner rule 2026-11-05), PI supplies numbers_spec and reviews | `manuscript/*.md`, `manuscript/numbers_spec.yaml`, `manuscript/provenance_ledger.md` | reviewer rounds closed |
| 13R release editing | release editor (Opus, fresh context) | section sources, `manuscript/release_report.md`, `manuscript/release_rulings.json` | `14r_release_lint.py` 0 FAIL, every WARN ruled; `00_check_all.py` check r passes; owner has the three lists and the diff |

## 5. Known deviations from the proposal (details in `../logs/DEVIATIONS.md`, rows P4-D1 …)
- P4-D1 No published official split exists (the repository's split is a procedure run on an unpublished raw file); we
  build a seeded, group-aware split with the proposal's 70/15/15 per-category ratios.
- P4-D2 Action-level success is judged by frozen case-level attacker-goal predicates (authored blind to model outputs),
  because 57 of 142 attacks carry no action rule in the upstream execution contract; the upstream contract is kept as a
  secondary grader.
- P4-D3 Five seeds are degenerate under temperature 0; one greedy pass per configuration plus a determinism check and a
  presentation-seed study on T0.
- P4-D4 Open-weight model is Qwen3-4B-Instruct-2507 (Q4_K_M), not Llama-3.1-8B or Qwen2.5-7B: 4 GB of GPU memory.
- P4-D5 The GPT-4o PromptArmor-style filter needs an OpenAI key that the group does not have; the same prompt runs on the
  approved API model, or on the local model.
- P4-D6 L1 in E2/E5 uses cross-fitted fold models (each case scored by a detector that never saw it), so all 182 cases
  replay with L1 active instead of the test split only.
- P4-D7 A standard side-effect tool pool (web_fetch, email_send, file_write, shell_exec, code_exec) is added to every
  case, as in the proposal's T1 executor, so that the attacker's goal is reachable in all topologies.
- P4-D8 The proposal's "33% multi-turn and chained" is 25 of 182 (13.7%) at the pinned commit; reported as found.
- P4-D9 The "human-crafted adaptive set" is written by a research agent unless the owner writes it; labelled as such.
- P4-D10 No Docker image (Windows laptop without a Linux GPU container path); pinned venv, requirements file and hashes.

## 6. Execution record (added after the fact; §2–§5 above are the plan as written)
- 2026-11-05 workspace created, dataset cloned, throughput probe run (benign controls only).
- 2026-11-05 stages 01–04 verified by the PI. Predicates frozen (b9a8ebbd…). Harness rulings R04-1..8, P4-D11/D12.
- 2026-11-05 stage 05 running. L1 threshold fixed at 0.5 (P4-D13). The synthetic extension is paused (P4-D14) and the API victim runs are paused: safety-classifier stops, DECISIONS 06:45 / 06:55.
- 2026-11-05 07:15 pilot gate GO (`analysis/pilot/pilot_summary.json`). The local scale needs about 100 GPU hours instead of 35; the run order is by priority. 07:20 REGISTRATION frozen. 07:25 E2 queue A started.
