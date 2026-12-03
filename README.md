# Security and Utility of Layered Trust-Boundary Defenses in Multi-Agent LLM Systems

Code, frozen inputs, labels, analysis outputs, tables and figures of the paper *Security and Utility of Layered
Trust-Boundary Defenses in Multi-Agent LLM Systems: A Registered Evaluation on AgentInjectionBench*.

The study composes five system-level controls enforced outside the model (L1 a trained boundary detector, L2 a tool plan
locked from trusted inputs, L3 pinned tool manifests, L4 signed inter-agent envelopes with runtime-set provenance, L5
least-privilege scoping of tools and arguments) and evaluates them, beside prompt-only and privilege-policy baselines,
on the 142 attack cases of AgentInjectionBench (pinned commit `540669a8`) and 200 synthetic benign tasks, in a single
agent (T0), an orchestrator with two workers (T1) and a mesh of three peers (T2), in replay, relay and rug-pull modes.
The design, hypotheses, tests and partitions were registered before any experiment episode ran (`REGISTRATION.md`,
with fourteen dated amendments appended); `DEVIATIONS.md` lists every departure from the original proposal.

## What is here

| folder or file | content |
|---|---|
| `REGISTRATION.md` | the registration and its amendments A1 to A14, each dated, with what had and had not run at the time |
| `DEVIATIONS.md` | departures from the proposal, with reason and where the paper states them |
| `PLAN.md` | the execution plan |
| `src/p4/` | evaluation runtime (topologies, modes, span hooks, grading), the five defense layers, detectors, data loaders; `src/common/` shared utilities |
| `scripts/` | numbered stage scripts, from intake (`01_intake.py`) to the locked analysis (`11_locked_analysis.py`), tables (`12_tables.py`) and the manuscript build (`14*`); `08_*.ps1` are the run queues that list every experiment cell; `00_check_all.py` re-runs the consistency checks |
| `tests/` | tests for the runtime, defenses, grader, detectors and analysis (run each file with Python; no pytest) |
| `configs/` | registered constants (`study.yaml`), models and decoding, detector prompts, tool classification (`tool_classes.yaml` and its hash) |
| `specs/` | the runtime specification (`HARNESS_SPEC.md`), with the corrections made to the earlier runtime version listed by specification section under Versions, and the dated rulings on it (`HARNESS_NOTES.md`) |
| `supplementary/` | the supplementary tables of the paper (PDF and DOCX), the same files as in the data deposit |
| `splits/` | group graph, seeded group-aware 70/15/15 partition and five cross-fitting folds, with the registered hash |
| `data_processed/` | canonical case records and untrusted spans derived from the benchmark, the data card, and the 200 synthetic benign tasks |
| `annotations/predicates/` | the frozen attacker-goal predicates: both blinded annotator files, the agreement, the rulings and the merged set |
| `annotations/audit/` | the first author's three human audits (predicates, benign tasks, 40 blinded traces) and their agreement figures |
| `annotations/trace_judge*/` | the strict-outcome judge (amendment A6): rubric, both blinded packs, labels and pack keys, for each runtime version |
| `annotations/rv3_utility/` | added in the journal revision: the task-completion rubric, the blinded judge packs (1,964 items and 200 second-judge items), the judge labels, the first author's 40-item anchor sheet, and the private key that joins items to episodes |
| `annotations/rv4_validation/` | added in the journal revision: the blinded 60-episode validation sample of the attacker predicates (positives and negatives), the rubric addendum, the first author's and the judge's labels, and the sampling key with inclusion probabilities |
| `controllers/` | L1 fold map and thresholds |
| `analysis/` | the locked analysis outputs (`locked/`, with their manifest and hashes), detector results (`e1/`, including the sealed test-partition outputs read once by the locked analysis), the pilot, every exploratory output, each in its own file, and the descriptive analyses added in the journal revision (`revision_ijies/`) |
| `tables/`, `figures/` | every table (CSV, Markdown, LaTeX) and the figure of the paper, with manifests |
| `logs/` | stage logs; each ends with `STAGE_OK` |
| `CHECKSUMS.sha256` | SHA-256 of every file in this repository |

## What is not here, and where it is

- **Episode traces and outcomes** of every cell under both runtime versions (amendment A10), the **request cache** that
  lets a rerun reproduce every model output without a model, and the **fine-tuned L1 detector folds** (DeBERTa-v3-base,
  five folds, fp16): in the data deposit on Zenodo, https://doi.org/10.5281/zenodo.24252942. The folds can also be retrained with
  `scripts/05_e1_detectors.py train-folds` (seed and folds as registered); GPU training need not reproduce the weights
  bit for bit.
- **The supplementary tables** of the paper: in `supplementary/` and in the same Zenodo deposit.
- **The earlier runtime version's code** (`p4-harness-v1`): not released. When the conformance audit found its eleven
  defects (amendment A10 in `REGISTRATION.md`), the code was corrected in place and no separate copy was kept. The
  runtime in `src/p4/` is the final version (`p4-harness-v2`), which produced every episode behind the reported rates;
  `tests/test_harness_v2.py` holds its conformance tests. The corrections are listed by specification section in
  `specs/HARNESS_SPEC.md` (Versions), the per-cell differences between the versions are in `analysis/v1_v2_diff.json`
  (`scripts/10d_compare_v1_v2.py`), and the earlier version's episode traces are in the data deposit.
- **The manuscript** is not included while the paper is under review.
- **The benchmark itself** is not redistributed here: `scripts/01_intake.py` reads a clone of
  https://github.com/ppradyoth/AgentInjectionBench at commit `540669a836e98063278fb0586e5e178818a20d88` (Apache-2.0)
  and checks its hashes; `data_processed/` holds the derived records.
- **Model weights** are identified, not included: Qwen3-4B-Instruct-2507 (Q4_K_M GGUF), Qwen3-1.7B (Q4_K_M), served by
  llama.cpp build b11581 (`configs/models.yaml` holds the files and hashes); DeepSeek was called through its public API.

Files are byte-identical to the working copies, so every SHA-256 recorded in a stage manifest verifies; some logs and
manifests therefore contain the original machine paths.

## Reproducing

1. Python 3.11 with the packages in `requirements-lock.txt` (CUDA build of torch for detector training only).
2. Clone the benchmark at the pinned commit into `data_raw/aib_github/` and run `scripts/01_intake.py` and
   `scripts/02_splits.py`; both verify the recorded hashes.
3. To regenerate every table from the locked outputs, run `scripts/12_tables.py` (it re-verifies the hashes of its
   inputs and re-reads every printed value). The locked outputs in `analysis/locked/` were computed from the traces by
   `scripts/11_locked_analysis.py`, whose code is here; it refuses a second run in place by design, and
   `tests/test_locked_analysis.py` runs it on synthetic inputs.
4. To rerun episodes: serve the model with `scripts/serve_llama.ps1` (greedy decoding, fixed seed, prompt caching off)
   and run the cells listed in `scripts/08_v2_queue.ps1` through `scripts/04_run_episodes.py`; with the request cache
   (Zenodo deposit) in place, an unchanged request is answered from the cache, so a rerun doubles as a regression check.
5. The analyses added in the journal revision are descriptive and read only stored episodes, the locked outputs and
   the revision labels: `scripts/15r_revision_analyses.py` (split lineage, relay stages, the three attack readings,
   opportunity strata), `scripts/15r2_signing_ablation.py` (what L4 adds), `scripts/15r3_analysis_rv4.py` (the
   validation sample) and `scripts/15r4_analysis_rv3.py` (judged task completion). Their tables are written by
   `scripts/15r_numbers_tables.py` and `scripts/15r5_numbers_tables_rv234.py`. The judge packs were built by
   `scripts/15r3_pack_rv4.py` and `scripts/15r4_pack_rv3.py` (seed 20261105); rebuilding them is deterministic.

The attack cases are recorded prompt-injection payloads from a public benchmark, run against a sandboxed runtime whose
tools do not touch real services.

## Licences

Code (`src/`, `scripts/`, `tests/`): MIT (`LICENSE`). Labels, analysis outputs, tables, figures and documentation:
CC BY 4.0. Benchmark-derived records in `data_processed/` keep the benchmark's Apache-2.0 licence.

## Citation

See `CITATION.cff`.
