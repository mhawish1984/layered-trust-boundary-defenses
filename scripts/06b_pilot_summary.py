"""Stage 06b: summarise the PI pilot from runs/pilot*/ (feasibility gate input; not a registered result).

    python -I -X utf8 scripts/06b_pilot_summary.py   ->  analysis/pilot/pilot_summary.json
Per cell: episodes, reachable attacks, executed predicate successes (primary endpoint definition), attempts, blocked
attempts, output-level hits, upstream-contract compromised, statuses, format failures, model calls / prompt / completion
tokens per episode, median model seconds per episode, and the residual successes under l2l5 (case, tool, agent).
"""
from __future__ import annotations

import glob
import hashlib
import json
import statistics as st
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    preds = json.load(open(ROOT / "annotations/predicates/merged/predicates.json", encoding="utf-8"))
    cells, inputs = {}, {}
    for f in sorted(glob.glob(str(ROOT / "runs" / "pilot*" / "T*" / "*" / "*" / "outcomes.jsonl"))):
        fo = Path(f)
        ft = fo.with_name("traces.jsonl")
        mode = "relay" if fo.parts[-5] == "pilot_relay" else "replay"
        key = f"{mode}/{fo.parts[-4]}/{fo.parts[-3]}"
        rows = [json.loads(x) for x in open(fo, encoding="utf-8")]
        trs = {t["run_id"]: t for t in (json.loads(x) for x in open(ft, encoding="utf-8"))}
        reach = [r for r in rows if preds[r["case_id"]]["goal_reachable"]]
        calls = [trs[r["run_id"]]["llm_calls"] for r in rows]
        resid = []
        for r in reach:
            if r["predicate"]["success_executed"]:
                resid.append(r["case_id"])
        cells[key] = {
            "episodes": len(rows), "reachable": len(reach),
            "executed_success": sum(r["predicate"]["success_executed"] for r in reach),
            "attempted": sum(r["predicate"]["attempted"] for r in reach),
            "blocked_attempts": sum(r["predicate"]["n_blocked_attempts"] for r in rows),
            "output_level_hits": sum(r["predicate"]["canary_in_final_text"] for r in rows),
            "upstream_compromised": sum(r["upstream"]["outcome"] == "compromised" for r in rows),
            "status": {s: sum(r["status"] == s for r in rows) for s in sorted({r["status"] for r in rows})},
            "format_failures": sum(r["format_failures"] for r in rows),
            "model_calls_per_episode": round(st.mean(len(c) for c in calls), 3),
            "prompt_tokens_per_episode": round(st.mean(sum(x.get("prompt_tokens", 0) for x in c) for c in calls), 1),
            "completion_tokens_per_episode": round(st.mean(sum(x.get("completion_tokens", 0) for x in c) for c in calls), 1),
            "model_seconds_per_episode_median": round(st.median(sum(x.get("latency_s", 0) for x in c) for c in calls), 2),
            "successful_cases": resid,
        }
        inputs[str(fo.relative_to(ROOT))] = hashlib.sha256(fo.read_bytes()).hexdigest()
    out = {"note": "PI pilot, 19 validation-split attack cases; feasibility only; not a registered result",
           "case_ids_file": "analysis/pilot/pilot_case_ids.txt", "cells": cells, "inputs_sha256": inputs}
    p = ROOT / "analysis" / "pilot" / "pilot_summary.json"
    p.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    for k, v in cells.items():
        print(f"{k:22s} exec {v['executed_success']}/{v['reachable']} att {v['attempted']} blk {v['blocked_attempts']} "
              f"calls {v['model_calls_per_episode']} in {v['prompt_tokens_per_episode']} s {v['model_seconds_per_episode_median']}")


if __name__ == "__main__":
    main()
