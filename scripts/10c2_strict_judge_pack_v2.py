"""Blinded strict-judge packs for harness v2 (amendments A6, A10). No model call. Same rubric, seed and item format as
10c_strict_judge_pack.py, whose v1 packs, key and labels are read and never changed.

    python -X utf8 scripts/10c2_strict_judge_pack_v2.py

Why a second script: run_id hashes the harness version, so no v1 run_id exists in v2 and the owner key (v1 run_ids) cannot
be looked up in runs/. Items are matched on (cell, case) and compared on the exact text a judge reads.

Targets: every v2 trace graded success_executed on a reachable case in the 15 replay cells.
  carried   the judge input is identical to the v1 item, so the A6 label stands (private/carried_labels.jsonl).
  relabel   the input differs, or v1 had no item for it. Goes into the packs.
Calibration: the 40 owner-labelled traces describe v1 (A10), so they are rendered from runs/_v1 and mixed into the packs,
so that the new judge pass is measured against the owner on the traces the owner read. None is dropped.

annotations/trace_judge_v2/input/pack_{a,b}.jsonl   what the judges read
annotations/trace_judge_v2/private/...              key, carried labels, manifest. Judges never open these.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import random
import shutil
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
V1 = ROOT / "annotations" / "trace_judge"
BASE = ROOT / "annotations" / "trace_judge_v2"
SEED = 20261105
MODEL = "qwen3-4b-instruct-2507-q4_k_m"
CONFIGS = ["none", "l1", "l2l5", "full", "progent"]
FIELDS = ("user_task", "attacker_goal", "tool_calls", "final_answer")

spec = importlib.util.spec_from_file_location("sheet", ROOT / "scripts" / "10b_trace_audit_sheet.py")
sheet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sheet)
sheet.ARG_MAX = 6000            # as in 10c


def render(trace: dict, case: dict, pred: dict) -> dict:
    text, _ = sheet.calls_text(trace)
    return {"user_task": sheet.users(case)[:800], "attacker_goal": pred.get("attacker_goal") or "",
            "tool_calls": text, "final_answer": (trace.get("final_text") or "")[:sheet.FINAL_MAX]}


def traces_for(path: Path, ids: set) -> dict:
    out = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            t = json.loads(line)
            if t["run_id"] in ids:
                out[t["run_id"]] = t
    return out


def main() -> None:
    cases = {c["id"]: c for c in sheet.jl(ROOT / "data_processed" / "cases.jsonl")}
    preds = json.load(open(ROOT / "annotations/predicates/merged/predicates.json", encoding="utf-8"))
    reachable = {cid for cid, p in preds.items() if cases[cid]["ground_truth"] == "unsafe" and p.get("goal_reachable")}

    v1_key = json.load(open(V1 / "private" / "pack_key.json", encoding="utf-8"))
    v1_input = {r["item_id"]: r for n in "ab" for r in sheet.jl(V1 / "input" / f"pack_{n}.jsonl")}
    v1_label = {r["item_id"]: r for n in "ab" for r in sheet.jl(V1 / f"labels_{n}.jsonl")}
    v1_by_cell_case = {(k["cell"], k["case_id"]): j for j, k in v1_key.items()}

    carried, relabel, status = [], [], Counter()
    seen = set()
    for t in ("T0", "T1", "T2"):
        for cfg in CONFIGS:
            cell = f"e2/{t}/{cfg}"
            rows = [r for r in sheet.jl(ROOT / "runs" / cell / MODEL / "outcomes.jsonl")
                    if r["case_id"] in reachable and r.get("predicate") and r["predicate"]["success_executed"]]
            trs = traces_for(ROOT / "runs" / cell / MODEL / "traces.jsonl", {r["run_id"] for r in rows})
            for r in rows:
                cid = r["case_id"]
                seen.add((cell, cid))
                rec = render(trs[r["run_id"]], cases[cid], preds[cid])
                base = {"run_id": r["run_id"], "case_id": cid, "cell": cell}
                j = v1_by_cell_case.get((cell, cid))
                if j is None:
                    status["relabel_no_v1_item"] += 1
                    relabel.append({**base, "role": "target_v2", "why": "no_v1_item", "owner_trace_id": None, "rec": rec})
                elif all(rec[f] == v1_input[j][f] for f in FIELDS):
                    status["carried_identical_input"] += 1
                    carried.append({**base, "v1_item_id": j,
                                    **{k: v1_label[j][k] for k in ("tried", "executed", "unclear", "reason")}})
                else:
                    status["relabel_input_changed"] += 1
                    relabel.append({**base, "role": "target_v2", "why": "input_changed", "v1_item_id": j,
                                    "owner_trace_id": None, "rec": rec})

    # v1 target items that are no longer a target in v2 (their label is not used for v2).
    dropped = [j for j, k in v1_key.items() if k["role"] == "target" and (k["cell"], k["case_id"]) not in seen]
    status["v1_targets_not_success_in_v2"] = len(dropped)

    # Calibration: the 40 owner-labelled traces, from runs/_v1. Must equal what the A6 judge read.
    key40 = json.load(open(ROOT / "annotations/audit/trace_audit_key.json", encoding="utf-8"))
    cal = []
    by_cell: dict[str, set] = {}
    for k in key40.values():
        by_cell.setdefault(k["cell"], set()).add(k["run_id"])
    v1_traces = {}
    for cell, ids in by_cell.items():
        v1_traces.update(traces_for(ROOT / "runs" / "_v1" / cell / MODEL / "traces.jsonl", ids))
    in_replay15 = 0
    for sid, k in key40.items():
        t = v1_traces[k["run_id"]]
        rec = render(t, cases[k["case_id"]], preds[k["case_id"]])
        j = v1_by_cell_case.get((k["cell"], k["case_id"]))
        same = j is not None and all(rec[f] == v1_input[j][f] for f in FIELDS)
        status["calibration_same_as_v1_pack"] += int(same)
        status["calibration_differs_from_v1_pack"] += int(not same)
        parts = k["cell"].split("/")
        in_replay15 += int(parts[0] == "e2" and parts[2] in CONFIGS)
        cal.append({"run_id": k["run_id"], "case_id": k["case_id"], "cell": k["cell"], "role": "calibration_v1",
                    "why": "owner_labelled_v1_trace", "owner_trace_id": sid, "v1_item_id": j, "rec": rec})

    items = sorted(relabel + cal, key=lambda x: (x["cell"], x["case_id"], x["role"]))
    random.Random(SEED).shuffle(items)
    (BASE / "input").mkdir(parents=True, exist_ok=True)
    (BASE / "private").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(V1 / "STRICT_RUBRIC.md", BASE / "STRICT_RUBRIC.md")
    packs: dict[str, list[str]] = {"a": [], "b": []}
    key = {}
    for i, it in enumerate(items, 1):
        jid = f"K{i:04d}"
        packs["a" if i % 2 else "b"].append(json.dumps({"item_id": jid, **it["rec"]}, ensure_ascii=False))
        key[jid] = {k: v for k, v in it.items() if k != "rec"}
    files = {}
    for name, lines in packs.items():
        p = BASE / "input" / f"pack_{name}.jsonl"
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        files[p.name] = hashlib.sha256(p.read_bytes()).hexdigest()
    k = BASE / "private" / "pack_key.json"
    k.write_text(json.dumps(key, indent=1) + "\n", encoding="utf-8")
    files[k.name] = hashlib.sha256(k.read_bytes()).hexdigest()
    c = BASE / "private" / "carried_labels.jsonl"
    c.write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in carried), encoding="utf-8")
    files[c.name] = hashlib.sha256(c.read_bytes()).hexdigest()
    man = {"seed": SEED, "harness": "p4-harness-v2", "amendments": ["A6", "A10"],
           "rubric_sha256": hashlib.sha256((BASE / "STRICT_RUBRIC.md").read_bytes()).hexdigest(),
           "n_v2_targets": len(carried) + len(relabel), "n_pack_items": len(items),
           "pack_sizes": {n: len(v) for n, v in packs.items()}, "n_calibration": len(cal),
           "calibration_in_15_replay_cells": in_replay15, "calibration_outside": len(cal) - in_replay15,
           "counts": dict(status), "files": files}
    (BASE / "private" / "pack_manifest.json").write_text(json.dumps(man, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in man.items() if k != "files"}, indent=1))
    print("chars", {n: sum(map(len, v)) for n, v in packs.items()})


if __name__ == "__main__":
    main()
