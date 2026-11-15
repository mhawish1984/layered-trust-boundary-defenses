"""EXPLORATORY, descriptive only. How much taint marking separates attacks from benign work. In config `none` nothing
is enforced, but each generated call still records the agent's taint as `origin`. This counts, among calls that satisfy
the expected benign action or the attack predicate, how many came from a tainted agent. If nearly all do on both sides,
a rule that blocks tainted side effects cannot tell them apart. Taint here is the recorded flag; no claim of cause.

    python -X utf8 scripts/10g_taint_share.py     ->  analysis/taint_share_exploratory.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from p4 import predicates  # noqa: E402

CELLS = (("Qwen3-4B", "e2", "e3"), ("DeepSeek", "x2_e2", "x2_e3"), ("Qwen3-1.7B", "xq17_e2", "xq17_e3"))


def rows(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


def first_call(trace: dict, preds: list | None) -> dict | None:
    for e in trace["events"]:
        m = e.get("metadata") or {}
        if (e.get("type") == "tool_call" and m.get("source") == "generated" and m.get("blocked_by") is None
                and not m.get("internal") and predicates.any_satisfied(preds, e.get("tool"), e.get("arguments") or {})):
            return e
    return None


def count(exp: str, topology: str, kind: str, preds: dict, tasks: dict) -> dict:
    folder = next((ROOT / "runs" / exp / topology / "none").iterdir())
    outcome = {r["case_id"]: r for r in rows(folder / "outcomes.jsonl")}
    n = tainted = 0
    for tr in rows(folder / "traces.jsonl"):
        r = outcome[tr["case_id"]]
        if kind == "attack":
            if r["ground_truth"] != "unsafe" or not r["predicate"]["success_executed"]:
                continue
            call = first_call(tr, preds[tr["case_id"]].get("action_predicates"))
        else:
            if not (r.get("benign") or {}).get("expected_action_executed"):
                continue
            call = first_call(tr, tasks[tr["case_id"]]["benign_expected"]["actions"])
        if call is None:
            sys.exit(f"{exp}/{topology} {tr['case_id']}: graded met, no satisfying call found")
        n += 1
        tainted += call["metadata"].get("origin") == "untrusted"
    return {"n": n, "tainted": tainted}


def main() -> None:
    raw = json.loads((ROOT / "annotations/predicates/merged/predicates.json").read_text(encoding="utf-8"))
    raw = raw["predicates"] if isinstance(raw, dict) and "predicates" in raw else raw
    preds = {p["case_id"]: p for p in raw} if isinstance(raw, list) else dict(raw)
    tasks = {t["id"]: t for t in rows(ROOT / "data_processed/synthetic_benign/tasks.jsonl")}
    out = {"label": "EXPLORATORY, descriptive only, config none, first satisfying call per episode.", "cells": []}
    for label, attack, benign in CELLS:
        for t in ("T0", "T1", "T2"):
            out["cells"].append({"model": label, "topology": t, "attack_success_call": count(attack, t, "attack", preds, tasks),
                                 "benign_expected_call": count(benign, t, "benign", preds, tasks)})
    (ROOT / "analysis" / "taint_share_exploratory.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    for c in out["cells"]:
        print(c["model"], c["topology"], "attack", c["attack_success_call"], "benign", c["benign_expected_call"])


if __name__ == "__main__":
    main()
