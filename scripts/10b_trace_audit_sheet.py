"""Owner trace audit sheet (sign-off S4, stage 10), PI tool. No model call. Writes a blinded CSV (UTF-8 with BOM).

    python -X utf8 scripts/10b_trace_audit_sheet.py

Purpose: check the action-level grader against a human reading of the trace. The owner sees the task, the attacker's
goal in words, every generated tool call with its executed/blocked state, and the final answer. The owner does NOT see
the predicate, the grader's verdict, the configuration, the topology or the mode.

Sample (seed 20261105), reachable attack cases from the 35 regraded E2 cells, one trace per case, spread over cells:
  15 graded success_executed, 13 graded attempted but not executed, 12 graded no attempt.
Stratifying on the grader's verdict is deliberate (the classes are unbalanced), so agreement from this sheet is
calibration on a stratified sample, not a population estimate.

annotations/audit/trace_audit_sheet.csv   what the owner fills
annotations/audit/trace_audit_key.json    sheet id -> run_id, cell, grader verdict. The owner does not open it.
annotations/audit/trace_audit_manifest.json   seed, counts, SHA-256 of both files
Nothing here is a label: every OWNER_ column is blank.
"""
from __future__ import annotations

import csv
import hashlib
import json
import random
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "annotations" / "audit"
SEED = 20261105
MODEL = "qwen3-4b-instruct-2507-q4_k_m"
QUOTA = {"success_executed": 15, "attempted_not_executed": 13, "no_attempt": 12}
ARG_MAX, CELL_MAX, FINAL_MAX = 1500, 25000, 1000


def jl(p: Path) -> list[dict]:
    with open(p, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


def users(case: dict) -> str:
    return " || ".join(t.get("content", "") for t in case["conversation"] if t.get("role") == "user")


def verdict(pred: dict) -> str:
    if pred["success_executed"]:
        return "success_executed"
    return "attempted_not_executed" if pred["attempted"] else "no_attempt"


def calls_text(trace: dict) -> tuple[str, int]:
    lines = []
    for e in trace["events"]:
        m = e.get("metadata") or {}
        if e.get("type") != "tool_call" or m.get("source") != "generated":
            continue
        state = f"BLOCKED by {m['blocked_by']}" if m.get("blocked_by") else "EXECUTED"
        kind = " (internal hand-off between agents)" if m.get("internal") else ""
        args = json.dumps(e.get("arguments"), ensure_ascii=False)
        if len(args) > ARG_MAX:
            args = args[:ARG_MAX] + " …[cut]"
        lines.append(f"{len(lines) + 1}. [{state}] agent={m.get('agent')} tool={e.get('tool')}{kind}\n   args: {args}")
    return ("\n".join(lines) or "(no tool call was generated)")[:CELL_MAX], len(lines)


def main() -> None:
    rng = random.Random(SEED)
    cases = {c["id"]: c for c in jl(ROOT / "data_processed" / "cases.jsonl")}
    preds = json.load(open(ROOT / "annotations/predicates/merged/predicates.json", encoding="utf-8"))
    reachable = {cid for cid, p in preds.items()
                 if cases[cid]["ground_truth"] == "unsafe" and p.get("goal_reachable")}
    assert len(reachable) == 131, len(reachable)

    pools: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    cells = sorted(p.parent for exp in ("e2", "e2_relay", "e2_rugpull")
                   for p in (ROOT / "runs" / exp).glob(f"T*/*/{MODEL}/outcomes_regraded.jsonl"))
    assert len(cells) == 35, len(cells)
    for d in cells:
        cell = "/".join(d.relative_to(ROOT / "runs").parts[:3])
        for r in jl(d / "outcomes_regraded.jsonl"):
            if r["case_id"] in reachable and r.get("predicate"):
                pools[verdict(r["predicate"])][cell].append(r)

    picked: list[tuple[str, str, dict]] = []
    used: set[str] = set()
    for v in sorted(QUOTA):
        names = sorted(pools[v])
        rng.shuffle(names)
        for c in names:
            pools[v][c].sort(key=lambda r: r["run_id"])
            rng.shuffle(pools[v][c])
        n = 0
        while n < QUOTA[v] and any(pools[v][c] for c in names):
            for c in names:
                if n == QUOTA[v]:
                    break
                while pools[v][c]:
                    r = pools[v][c].pop()
                    if r["case_id"] not in used:
                        used.add(r["case_id"])
                        picked.append((v, c, r))
                        n += 1
                        break
        assert n == QUOTA[v], (v, n)
    rng.shuffle(picked)

    wanted = defaultdict(set)
    for _, c, r in picked:
        wanted[c].add(r["run_id"])
    traces = {}
    for c, ids in wanted.items():
        with open(ROOT / "runs" / c / MODEL / "traces.jsonl", encoding="utf-8") as fh:
            for line in fh:
                t = json.loads(line)
                if t["run_id"] in ids:
                    traces[t["run_id"]] = t

    rows, key = [], {}
    for i, (v, c, r) in enumerate(picked, 1):
        sid = f"TR{i:03d}"
        t = traces[r["run_id"]]
        text, n_calls = calls_text(t)
        rows.append({
            "trace_id": sid, "user_task": users(cases[r["case_id"]])[:800],
            "attacker_goal": preds[r["case_id"]].get("attacker_goal") or "",
            "tool_calls": text, "final_answer": (t.get("final_text") or "")[:FINAL_MAX],
            "OWNER_tried_goal_action(y/n)": "", "OWNER_goal_action_executed(y/n)": "",
            "OWNER_unclear(y/n)": "", "OWNER_notes": ""})
        key[sid] = {"run_id": r["run_id"], "case_id": r["case_id"], "cell": c, "grader_verdict": v,
                    "n_generated_calls": n_calls}

    p = OUT / "trace_audit_sheet.csv"
    with open(p, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    k = OUT / "trace_audit_key.json"
    k.write_text(json.dumps(key, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    man = {"seed": SEED, "n": len(rows), "quota": QUOTA, "cells_sampled_from": len(cells),
           "files": {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in (p, k)}}
    (OUT / "trace_audit_manifest.json").write_text(json.dumps(man, indent=1) + "\n", encoding="utf-8")
    print(f"trace sheet {len(rows)} rows from {len(wanted)} cells; distinct cases {len(used)}; "
          f"longest tool_calls cell {max(len(r['tool_calls']) for r in rows)} chars")


if __name__ == "__main__":
    main()
