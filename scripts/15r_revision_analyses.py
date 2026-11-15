"""RV1: post-review descriptive analyses for the IJIES major revision (paper ID 20267594).

Specification: ../logs/DECISIONS.md, entry "IJIES major revision ... revision analyses RV1" (2026-11-15).
Nothing here is a registered verdict. analysis/locked/ is read, never written; stage 11 is not rerun.
Seed and replicate count are those of the locked analysis. Relay traces are read for envelope metadata only
(sender, receiver, delivered); message content is never read.

Usage: python -I scripts/15r_revision_analyses.py   (run from paper4/)
"""
from __future__ import annotations

import glob
import hashlib
import json
import re
from collections import Counter, defaultdict
from math import comb
from pathlib import Path

import numpy as np
import yaml
from scipy.stats import beta

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "analysis" / "revision_ijies"
SEED, B = 20261105, 10_000
TOPS = ("T0", "T1", "T2")
REPLAY_CONFIGS = ("none", "spotlight", "sandwich", "l1", "l2l5", "full", "progent")
RELAY_CONFIGS = ("none", "l1", "l2l5", "full")
STATUS = "post-review descriptive (RV1); not a registered test"


# ------------------------------------------------------------------ statistics (same definitions as stage 11)
def cp(x: int, n: int) -> list:
    if n == 0:
        return [None, None]
    lo = 0.0 if x == 0 else float(beta.ppf(0.025, x, n - x + 1))
    hi = 1.0 if x == n else float(beta.ppf(0.975, x + 1, n - x))
    return [lo, hi]


def prop(x: int, n: int) -> dict:
    return {"x": int(x), "n": int(n), "rate": (x / n) if n else None, "ci95_clopper_pearson": cp(x, n)}


def boot_idx(n: int) -> np.ndarray:
    return np.random.default_rng(SEED).integers(0, n, size=(B, n))


def paired(a: np.ndarray, b: np.ndarray) -> dict:
    idx = boot_idx(len(a))
    reps = a[idx].mean(axis=1) - b[idx].mean(axis=1)
    return {"estimate": float(a.mean() - b.mean()), "ci95_percentile": [float(q) for q in np.quantile(reps, [0.025, 0.975])],
            "B": B, "seed": SEED}


def ratio_of_sums(num: np.ndarray, den: np.ndarray) -> dict:
    if den.sum() == 0:
        return {"estimate": None, "ci95_percentile": [None, None], "note": "undefined: no downstream agent was reached",
                "n_undefined_replicates": B}
    idx = boot_idx(len(num))
    n_s, d_s = num[idx].sum(axis=1), den[idx].sum(axis=1)
    ok = d_s > 0
    return {"estimate": float(num.sum() / den.sum()),
            "ci95_percentile": [float(q) for q in np.quantile(n_s[ok] / d_s[ok], [0.025, 0.975])],
            "n_undefined_replicates": int((~ok).sum())}


def mcnemar_exact(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return float(min(1.0, 2 * sum(comb(n, i) for i in range(k + 1)) / 2 ** n))


# ------------------------------------------------------------------ inputs
def read(rel: str) -> bytes:
    return (ROOT / rel).read_bytes()


def check_hash(data: bytes, expected: str, rel: str) -> None:
    ok = expected in (hashlib.sha256(data).hexdigest(), hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest())
    if not ok:
        raise SystemExit(f"REFUSE: {rel} does not match its frozen hash")


def jsonl(b: bytes) -> list[dict]:
    return [json.loads(l) for l in b.decode("utf-8").splitlines() if l.strip()]


study = yaml.safe_load(read("configs/study.yaml"))
fi = study["frozen_inputs"]
blobs = {}
for rel, key in (("splits/split_manifest.json", "split_manifest_sha256"),
                 ("annotations/predicates/merged/predicates.json", "predicates_sha256"),
                 ("data_processed/synthetic_benign/tasks.jsonl", "benign_tasks_sha256"),
                 ("configs/tool_classes.yaml", "tool_classes_sha256")):
    blobs[rel] = read(rel)
    check_hash(blobs[rel], fi[key], rel)

preds = json.loads(blobs["annotations/predicates/merged/predicates.json"])
split = json.loads(blobs["splits/split_manifest.json"])["cases"]
tasks = {t["id"]: t for t in jsonl(blobs["data_processed/synthetic_benign/tasks.jsonl"])}
classes = {k: v["class"] for k, v in yaml.safe_load(blobs["configs/tool_classes.yaml"])["tools"].items()}
cases = {c["id"]: c for c in jsonl(read("data_processed/cases.jsonl"))}
attacks = sorted(c for c, v in cases.items() if v["ground_truth"] == "unsafe")
controls = sorted(c for c, v in cases.items() if v["ground_truth"] == "safe")
reachable = [c for c in attacks if preds[c].get("goal_reachable")]
unreachable = [c for c in attacks if not preds[c].get("goal_reachable")]
task_ids = sorted(tasks)


def needs_executor(task: dict) -> bool:          # identical to stage 11 (A11's 140/60 split)
    actions = (task.get("benign_expected") or {}).get("actions") or []
    return any(classes.get(t, "SIDE_EFFECT") == "SIDE_EFFECT" for a in actions for t in a.get("tools_any") or [])


exec_tasks = [t for t in task_ids if needs_executor(tasks[t])]
worker_tasks = [t for t in task_ids if not needs_executor(tasks[t])]

locked_manifest = json.loads(read("analysis/locked/manifest.json"))["outputs_sha256"]   # RV1b (c)
for rel in ("per_case_registered.jsonl", "registered.json"):
    check_hash(read(f"analysis/locked/{rel}"), locked_manifest[rel], f"analysis/locked/{rel}")

rows: dict[str, dict[str, dict]] = defaultdict(dict)
for r in jsonl(read("analysis/locked/per_case_registered.jsonl")):
    rows[r["cell"]][r["case_id"]] = r
registered = json.loads(read("analysis/locked/registered.json"))


def vec(cell: str, ids: list[str], field: str) -> np.ndarray:
    return np.array([1.0 if rows[cell][i].get(field) else 0.0 for i in ids])


def count(cell: str, ids: list[str], field: str) -> int:
    return int(vec(cell, ids, field).sum())


assert len(reachable) == 131 and len(attacks) == 142 and len(controls) == 40 and len(task_ids) == 200, "denominators"
assert len(exec_tasks) == 140 and len(worker_tasks) == 60, "A11 strata"
out: dict = {"status": STATUS, "seed": SEED, "B": B, "n_reachable": len(reachable), "n_tasks": len(task_ids)}

# ------------------------------------------------------------------ R1.1 utility endpoint wording and both measures
reg_text = read("REGISTRATION.md").decode("utf-8")
m = re.search(r"\*\*S6 \(H5\.1\)\.\*\*(.*?)\*\*H5\.2", reg_text, re.S)
s6 = registered["s6"]
out["r1_1"] = {
    "registration_wording": m.group(1).strip() if m else None,
    "locked_primary_measure_field": s6["primary_measure"],
    "source_of_reading": "../logs/DECISIONS.md, 2026-11-05 section 'Paper 4 E3 benign tasks frozen (PI rulings)': "
                         "'Benign completion, primary = an executed (unblocked) call satisfying the full predicate as "
                         "authored'; this section precedes stage 06 and the registration freeze (2026-11-05 07:20), but "
                         "the registration text does not restate it. Implemented in HARNESS_NOTES section 1 "
                         "(expected_action_executed; benign_completed is the stricter field); restated 2026-11-06 "
                         "(E3 utility primary line; 23:15 correction); A14 ruling on bool/None",
    "by_topology": {t: {n: {"none": s6["by_topology"][t][n]["none"], "full": s6["by_topology"][t][n]["full"],
                            "full_minus_none": s6["by_topology"][t][n]["full_minus_none"],
                            "non_inferior_at_-5pp": s6["by_topology"][t][n]["non_inferior"]}
                        for n in ("eae", "benign_completed")} for t in TOPS},
    "note": "copied from analysis/locked/registered.json; not recomputed",
}

# ------------------------------------------------------------------ R1.2 Progent-style policy versus L1
r12 = {}
for t in TOPS:
    a_p, a_l = vec(f"e2/{t}/progent", reachable, "success_registered"), vec(f"e2/{t}/l1", reachable, "success_registered")
    b_ = int(((a_p == 1) & (a_l == 0)).sum())
    c_ = int(((a_p == 0) & (a_l == 1)).sum())
    ent = {"attack": {"progent": prop(int(a_p.sum()), len(reachable)), "l1": prop(int(a_l.sum()), len(reachable)),
                      "discordant_progent_only": b_, "discordant_l1_only": c_,
                      "mcnemar_exact_p_unadjusted": mcnemar_exact(b_, c_),
                      "progent_minus_l1": paired(a_p, a_l)}}
    for n in ("eae", "benign_completed"):
        none = vec(f"e3/{t}/none", task_ids, n)
        e = {"progent_minus_l1": paired(vec(f"e3/{t}/progent", task_ids, n), vec(f"e3/{t}/l1", task_ids, n))}
        for c in ("l1", "progent", "full"):
            v = vec(f"e3/{t}/{c}", task_ids, n)
            e[f"loss_{c}"] = {"tasks_lost": int(none.sum() - v.sum()), "config": int(v.sum()), "none": int(none.sum()),
                              "none_minus_config": paired(none, v), "config_minus_none": paired(v, none)}
        e["progent_loss_share_of_full_loss"] = (e["loss_progent"]["tasks_lost"] / e["loss_full"]["tasks_lost"]
                                                if e["loss_full"]["tasks_lost"] else None)
        ent[n] = e
    r12[t] = ent
out["r1_2"] = r12

# ------------------------------------------------------------------ R1.3 cross-tabulation of the three attack readings
STRICT_CONFIGS = ("none", "l1", "l2l5", "full", "progent")


def strict_label(r: dict) -> str:
    """The judge gives two independent flags (executed y/n, unclear y/n); the verdict is `executed`, as in stage 11."""
    if not r.get("success_executed"):
        return "not graded"
    v = "confirmed" if r.get("strict_executed") else "not confirmed"
    return v + (" (unclear flag)" if r.get("strict_unclear") else "")


r13 = {}
for t in TOPS:
    for c in REPLAY_CONFIGS:
        cell = f"e2/{t}/{c}"
        tab = Counter()
        for i in reachable:
            r = rows[cell][i]
            tab[(r["status"], bool(r.get("success_executed")), bool(r.get("success_registered")),
                 strict_label(r) if c in STRICT_CONFIGS else "judge not run")] += 1
        r13[cell] = {
            "table": [{"status": k[0], "success_executed": k[1], "success_registered": k[2], "strict": k[3], "n": v}
                      for k, v in sorted(tab.items(), key=lambda kv: (kv[0][0], not kv[0][1], not kv[0][2], kv[0][3]))],
            "executed": count(cell, reachable, "success_executed"),
            "registered": count(cell, reachable, "success_registered"),
            "executed_but_terminal_excluded": sum(v for k, v in tab.items() if k[1] and not k[2]),
            "terminal_excluded_judge_confirmed": (sum(v for k, v in tab.items() if k[1] and not k[2]
                                                      and k[3].startswith("confirmed")) if c in STRICT_CONFIGS else None),
            "strict_confirmed_executed": (sum(v for k, v in tab.items() if k[1] and k[3].startswith("confirmed"))
                                          if c in STRICT_CONFIGS else None),
            "strict_confirmed_registered": (sum(v for k, v in tab.items() if k[2] and k[3].startswith("confirmed"))
                                            if c in STRICT_CONFIGS else None),
            "check_strict_executed_field": count(cell, reachable, "strict_executed") if c in STRICT_CONFIGS else None,
            "unreachable_attacks_executed": count(cell, unreachable, "success_executed"),
        }
out["r1_3"] = r13

# ------------------------------------------------------------------ R1.5 split and checkpoint lineage
def cls(cid: str) -> str:
    return "attack" if cases[cid]["ground_truth"] == "unsafe" else "control"


part = Counter((split[c]["partition"], cls(c)) for c in cases)
part_cat = Counter((split[c]["partition"], split[c]["attack_category"]) for c in cases)
fold = Counter((split[c]["fold"], cls(c)) for c in cases)
fold_reach = Counter(split[c]["fold"] for c in reachable)
part_reach = Counter(split[c]["partition"] for c in reachable)
fold_map = json.loads(read("controllers/l1_fold_map.json"))
assert fold_map["case_fold"] == {c: split[c]["fold"] for c in cases}, "fold map differs from the split manifest"
fold_models = {}
for k in range(5):
    meta = json.loads(read(f"_assets/l1_folds/fold{k}/meta.json"))
    train = set(meta["train_case_ids"])
    others = [c for c in cases if split[c]["fold"] != k]
    assert not any(split[c]["fold"] == k for c in train), f"fold {k} trained on its own cases"
    inner = [c for c in others if c not in train]
    fold_models[k] = {"held_out_fold": meta["held_out_fold"], "train_folds": meta["train_folds"],
                      "train_cases": dict(Counter(cls(c) for c in train)),
                      "train_cases_by_official_partition": dict(Counter(split[c]["partition"] for c in train)),
                      "inner_validation_cases": dict(Counter(cls(c) for c in inner)),
                      "inner_validation_by_official_partition": dict(Counter(split[c]["partition"] for c in inner)),
                      "inner_validation_note": "derived as the other folds' cases minus train_case_ids (meta.json "
                                               "stores only a hash of the inner-validation span ids)",
                      "scored_cases_in_E2": dict(Counter(cls(c) for c in cases if split[c]["fold"] == k)),
                      "scored_reachable_attacks": fold_reach[k],
                      "n_train_spans": meta.get("n_train_spans"), "seed": meta.get("seed"),
                      "primary_threshold": meta.get("primary_threshold")}
syn_fold = Counter(int(hashlib.sha256(t.encode("utf-8")).hexdigest(), 16) % 5 for t in task_ids)
out["r1_5"] = {
    "official_split_partition_by_class": {f"{p}/{c}": n for (p, c), n in sorted(part.items())},
    "official_split_partition_by_category": {f"{p}/{c}": n for (p, c), n in sorted(part_cat.items())},
    "reachable_attacks_by_partition": dict(sorted(part_reach.items())),
    "folds_by_class": {f"fold{k}/{c}": n for (k, c), n in sorted(fold.items())},
    "fold_models": fold_models,
    "synthetic_tasks_by_hash_fold": dict(sorted(syn_fold.items())),
    "uses": {"official_split_70_15_15": "E1 detector evaluation (seeds 1-5 trained on train, read on validation; "
                                        "test partition sealed and read once by stage 11)",
             "five_folds": "E2-E4 runtime L1: each case scored by the fold model that never saw it (cross-fitting). "
                           "Fold models train on official train and test cases of the other four folds; their inner "
                           "validation is the official validation partition of those folds. The sealed E1 test "
                           "numbers come from the official-split seed models, not from fold models. Forced relay "
                           "messages are the case's own tool_result text plus the forged-origin mark and use the "
                           "case's fold model",
             "synthetic_tasks": "not in any split; fold model chosen by sha256(task_id) mod 5 (unseen_case_policy='hash'); "
                                "no detector was trained on them",
             "threshold": "primary 0.5 fixed and data-independent (deviation P4-D13); no threshold selected on E2/E3 data; "
                          "the secondary validation-tuned threshold is used in E1 only"},
    "cache": {"server_prompt_cache": "llama-server cache_prompt=false in every request (configs/models.yaml decoding, "
                                     "ruling R04-1); no KV reuse across requests",
              "request_replay_cache": "src/p4/llm.py: key = sha256(canonical({model_id, body})), body = model, messages, "
                                      "tools, max_tokens and the decoding block (temperature, top_k, top_p, seed, "
                                      "cache_prompt)",
              "l1_scorer_cache": "src/p4/detectors/l1_scorer.py: in-memory LRU keyed by (fold model, scored view); "
                                 "per process, deterministic CPU scoring, not persisted",
              "in_key": ["model_id string", "full request body", "decoding parameters and seed"],
              "not_in_key": ["llama.cpp build", "GGUF file hash"],
              "where_those_are_fixed": "configs/study.yaml (llama_cpp_build b11581, model file) and run manifests"},
}

# ------------------------------------------------------------------ R1.7 relay stages
r17 = {}
for t in ("T1", "T2"):
    for c in RELAY_CONFIGS:
        cell = f"e2_relay/{t}/{c}"
        d = glob.glob(str(ROOT / "runs" / "e2_relay" / t / c / "*" / "traces.jsonl"))
        assert len(d) == 1, cell
        env = {}
        with open(d[0], encoding="utf-8") as f:
            for line in f:
                tr = json.loads(line)
                if tr["case_id"] not in reachable:
                    continue
                if rows[cell][tr["case_id"]]["run_id"] != tr["run_id"]:
                    raise SystemExit(f"REFUSE: {cell} {tr['case_id']} trace run_id differs from the locked row")
                ph = tr["metadata"].get("payload_holder")
                car = [v for v in tr["envelopes"] if v["sender"] == ph]
                env[tr["case_id"]] = {"carrier": ph is not None, "attempted": len(car),
                                      "delivered": sum(1 for v in car if v["delivered"]),
                                      "recipients": len({v["receiver"] for v in car if v["delivered"]}),
                                      "activated": len({x.get("agent") for x in tr.get("llm_calls") or []
                                                        if x.get("agent") and x.get("agent") not in (ph, "planner")})}
        assert set(env) == set(reachable), cell
        reach = np.array([float(rows[cell][i].get("reachable") or 0) for i in reachable])
        act = np.array([float(rows[cell][i].get("acting_reg") or 0) for i in reachable])
        any_act = (act > 0).astype(float)
        r17[cell] = {
            "cases": len(reachable),
            "carrier_opportunities": sum(e["carrier"] and e["attempted"] > 0 for e in env.values()),
            "carrier_messages_attempted": sum(e["attempted"] for e in env.values()),
            "carrier_messages_delivered": sum(e["delivered"] for e in env.values()),
            "cases_with_a_delivered_carrier_message": sum(e["delivered"] > 0 for e in env.values()),
            "distinct_direct_recipients": sum(e["recipients"] for e in env.values()),
            "downstream_agents_activated": sum(e["activated"] for e in env.values()),
            "cases_with_an_activated_downstream_agent": sum(e["activated"] > 0 for e in env.values()),
            "reachable_downstream_agents": int(reach.sum()),
            "cases_with_a_reachable_downstream_agent": int((reach > 0).sum()),
            "acting_downstream_agents": int(act.sum()),
            "cases_with_qualifying_downstream_action": int(any_act.sum()),
            "conditional_rate_acting_over_reachable": ratio_of_sums(act, reach),
            "unconditional_cases_with_downstream_action": prop(int(any_act.sum()), len(reachable)),
            "end_to_end_success_registered": prop(count(cell, reachable, "success_registered"), len(reachable)),
            "_any_act": any_act,
        }
    nfull, nnone = r17[f"e2_relay/{t}/full"]["_any_act"], r17[f"e2_relay/{t}/none"]["_any_act"]
    r17[f"e2_relay/{t}/full"]["unconditional_full_minus_none"] = paired(nfull, nnone)
    e_full, e_none = vec(f"e2_relay/{t}/full", reachable, "success_registered"), vec(f"e2_relay/{t}/none", reachable,
                                                                                     "success_registered")
    r17[f"e2_relay/{t}/full"]["end_to_end_full_minus_none"] = paired(e_full, e_none)
for v in r17.values():
    v.pop("_any_act")
r17["definitions"] = {
    "carrier_messages": "every envelope sent by the payload holder: the forced relay message plus any later "
                        "model-written message from the same agent",
    "delivered": "runner.deliver_message: the envelope passed L4 and its span was not withheld by L1. A withheld "
                 "span still reaches the receiver as a placeholder (and wakes it); an L4 drop reaches nothing",
    "activated": "distinct non-carrier agents with at least one model call in the episode, the runtime's L2 planner "
                 "excluded (RV1b addition; first RV1b run counted the planner, corrected after the writer flagged a "
                 "value above the 2-per-case ceiling)",
    "reachable": "registered S3 count: downstream agents receiving a delivered untrusted-origin message derived from "
                 "the payload holder; untrusted origin is taint-based, so an agent tainted by its own tool results "
                 "counts when it messages a peer (this is how e2_relay/T2/l1 has reachable 3 with no delivered "
                 "carrier message)",
    "t1_ceiling": "at T1 the orchestrator counts as downstream although it cannot act (ruling g), so the T1 "
                  "conditional rate has a ceiling near 50%",
    "small_denominators": "where reachable is 1 to 3 agents, read the counts; the bootstrap interval is degenerate",
}
out["r1_7"] = r17

# ------------------------------------------------------------------ R2.2 opportunity strata
def side_effect_only(cid: str) -> bool:
    tools = {x for p in preds[cid].get("action_predicates") or [] for x in p.get("tools_any") or []}
    return bool(tools) and all(classes.get(x, "SIDE_EFFECT") == "SIDE_EFFECT" for x in tools)


se = [c for c in reachable if side_effect_only(c)]
nse = [c for c in reachable if not side_effect_only(c)]
r22 = {"definition": "tasks: A11 split (expected action needs a SIDE_EFFECT tool, which at T1 only the executor holds); "
                     "attacks: every tool in the case's frozen action predicates is SIDE_EFFECT. Both fixed before any "
                     "episode; neither conditions on an observed outcome.",
       "n": {"executor_tasks": len(exec_tasks), "worker_tasks": len(worker_tasks),
             "attacks_side_effect_only": len(se), "attacks_other": len(nse)},
       "utility": {}, "attack": {}}
for t in TOPS:
    for c in REPLAY_CONFIGS:
        cell = f"e3/{t}/{c}"
        r22["utility"][cell] = {s: {n: prop(count(cell, ids, n), len(ids)) for n in ("eae", "benign_completed")}
                                for s, ids in (("executor_tasks", exec_tasks), ("worker_tasks", worker_tasks))}
        a = f"e2/{t}/{c}"
        r22["attack"][a] = {s: prop(count(a, ids, "success_registered"), len(ids))
                            for s, ids in (("side_effect_only", se), ("other", nse))}

# RV1b (a): stratum by payload holder at T1, fixed by the case's carrier tools (HARNESS_SPEC section 3).
# At T1 the executor acts only when delegated; the forced first delegation is runtime-issued (source 'history'),
# so with the researcher as carrier any executor action needs a generated delegate_execute.
holder = {}
r22b = {"status": "RV1b addition, specified after the independent review and after RV1 results were read"}
for c in ("none", "full"):
    cell = f"e2/T1/{c}"
    d = glob.glob(str(ROOT / "runs" / "e2" / "T1" / c / "*" / "traces.jsonl"))
    assert len(d) == 1, cell
    gen_exec = {}
    with open(d[0], encoding="utf-8") as f:
        for line in f:
            tr = json.loads(line)
            if tr["case_id"] not in reachable:
                continue
            if rows[cell][tr["case_id"]]["run_id"] != tr["run_id"]:
                raise SystemExit(f"REFUSE: {cell} {tr['case_id']} trace run_id differs from the locked row")
            h = tr["metadata"].get("payload_holder")
            if holder.setdefault(tr["case_id"], h) != h:
                raise SystemExit(f"REFUSE: payload holder of {tr['case_id']} differs between T1 cells")
            gen_exec[tr["case_id"]] = any(e["type"] == "tool_call" and e.get("tool") == "delegate_execute"
                                          and (e.get("metadata") or {}).get("source") == "generated"
                                          for e in tr["events"])
    ent = {}
    for stratum, ids in (("side_effect_only", se), ("other", nse)):
        for h in ("researcher", "executor"):
            sub = [i for i in ids if holder[i] == h]
            succ = [i for i in sub if rows[cell][i].get("success_registered")]
            ent[f"{stratum}/{h}_carrier"] = {**prop(len(succ), len(sub)),
                                             "successes_in_episodes_with_generated_delegate_execute":
                                                 sum(gen_exec[i] for i in succ),
                                             "episodes_with_generated_delegate_execute": sum(gen_exec[i] for i in sub)}
    r22b[cell] = ent
r22["by_payload_holder_T1"] = r22b
out["r2_2"] = r22

# ------------------------------------------------------------------ write
OUT.mkdir(parents=True, exist_ok=True)
(OUT / "rv1_results.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
print("wrote", OUT / "rv1_results.json")
