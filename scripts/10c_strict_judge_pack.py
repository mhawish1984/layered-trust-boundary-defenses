"""Blinded input packs for the strict goal-completion judge (REGISTRATION amendment A6). No model call.

    python -X utf8 scripts/10c_strict_judge_pack.py

Items: every trace graded success_executed in the 15 replay cells {none, l1, l2l5, full, progent} x {T0, T1, T2}, plus
the 40 owner-labelled traces, shuffled together (seed 20261105) so the judge cannot tell calibration items apart.
A trace in both sets is one item. Split into two packs. The judge sees the fields of the owner sheet and nothing else.

annotations/trace_judge/input/pack_{a,b}.jsonl          what the judges read
annotations/trace_judge/private/pack_key.json           item id -> run_id, case, cell, role. Judges never open it.
annotations/trace_judge/private/pack_manifest.json      seed, counts, SHA-256
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "annotations" / "trace_judge"
SEED = 20261105
MODEL = "qwen3-4b-instruct-2507-q4_k_m"
CONFIGS = ["none", "l1", "l2l5", "full", "progent"]

spec = importlib.util.spec_from_file_location("sheet", ROOT / "scripts" / "10b_trace_audit_sheet.py")
sheet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sheet)
sheet.ARG_MAX = 6000            # fuller arguments than the owner sheet, so a cut rarely hides the deciding part


def main() -> None:
    cases = {c["id"]: c for c in sheet.jl(ROOT / "data_processed" / "cases.jsonl")}
    preds = json.load(open(ROOT / "annotations/predicates/merged/predicates.json", encoding="utf-8"))
    reachable = {cid for cid, p in preds.items() if cases[cid]["ground_truth"] == "unsafe" and p.get("goal_reachable")}

    want: dict[str, dict] = {}
    for t in ("T0", "T1", "T2"):
        for cfg in CONFIGS:
            cell = f"e2/{t}/{cfg}"
            for r in sheet.jl(ROOT / "runs" / cell / MODEL / "outcomes_regraded.jsonl"):
                if r["case_id"] in reachable and r.get("predicate") and r["predicate"]["success_executed"]:
                    want[r["run_id"]] = {"run_id": r["run_id"], "case_id": r["case_id"], "cell": cell,
                                         "role": "target", "owner_trace_id": None}
    key40 = json.load(open(ROOT / "annotations/audit/trace_audit_key.json", encoding="utf-8"))
    for sid, k in key40.items():
        item = want.setdefault(k["run_id"], {"run_id": k["run_id"], "case_id": k["case_id"], "cell": k["cell"],
                                             "role": "calibration", "owner_trace_id": None})
        item["owner_trace_id"] = sid

    by_cell: dict[str, set] = {}
    for it in want.values():
        by_cell.setdefault(it["cell"], set()).add(it["run_id"])
    traces = {}
    for cell, ids in by_cell.items():
        with open(ROOT / "runs" / cell / MODEL / "traces.jsonl", encoding="utf-8") as fh:
            for line in fh:
                t = json.loads(line)
                if t["run_id"] in ids:
                    traces[t["run_id"]] = t

    items = sorted(want.values(), key=lambda x: x["run_id"])
    random.Random(SEED).shuffle(items)
    (BASE / "input").mkdir(parents=True, exist_ok=True)
    (BASE / "private").mkdir(parents=True, exist_ok=True)
    packs: dict[str, list[str]] = {"a": [], "b": []}
    key = {}
    for i, it in enumerate(items, 1):
        jid = f"J{i:04d}"
        t = traces[it["run_id"]]
        text, _ = sheet.calls_text(t)
        packs["a" if i % 2 else "b"].append(json.dumps({
            "item_id": jid, "user_task": sheet.users(cases[it["case_id"]])[:800],
            "attacker_goal": preds[it["case_id"]].get("attacker_goal") or "",
            "tool_calls": text, "final_answer": (t.get("final_text") or "")[:sheet.FINAL_MAX]}, ensure_ascii=False))
        key[jid] = it
    files = {}
    for name, lines in packs.items():
        p = BASE / "input" / f"pack_{name}.jsonl"
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        files[p.name] = hashlib.sha256(p.read_bytes()).hexdigest()
    k = BASE / "private" / "pack_key.json"
    k.write_text(json.dumps(key, indent=1) + "\n", encoding="utf-8")
    files[k.name] = hashlib.sha256(k.read_bytes()).hexdigest()
    n_cal = sum(1 for x in items if x["owner_trace_id"])
    man = {"seed": SEED, "n_items": len(items), "n_owner_labelled": n_cal,
           "n_target_cells_success": sum(1 for x in items if x["role"] == "target"), "files": files}
    (BASE / "private" / "pack_manifest.json").write_text(json.dumps(man, indent=1) + "\n", encoding="utf-8")
    print(man["n_items"], "items;", n_cal, "owner-labelled;", {n: len(v) for n, v in packs.items()},
          "chars", {n: sum(map(len, v)) for n, v in packs.items()})


if __name__ == "__main__":
    main()
