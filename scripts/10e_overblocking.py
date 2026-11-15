"""EXPLORATORY, descriptive only. Over-blocking on the 200 benign tasks, Qwen3-4B, harness v2 (runs/e3). No test, no
interval, no claim of cause: a layer event in a lost task shows that the layer acted in that episode, not that it alone
lost the task. Every task here is benign, so every block or withhold in this file is a false positive of that layer.

    python -X utf8 scripts/10e_overblocking.py     ->  analysis/overblocking_exploratory.json

Lost task: `none` meets the measure and the config does not, same topology. Measures: expected_action_executed (E3
primary) and benign_completed (stricter). Gained tasks are counted too, so the net change can be read.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODEL = "qwen3-4b-instruct-2507-q4_k_m"
TOPOLOGIES = ("T0", "T1", "T2")
CONFIGS = ("l1", "l2l5", "full")
MEASURES = ("expected_action_executed", "benign_completed")
SKIP = {"plan_locked"}          # bookkeeping, not a block


def rows(cell: str, name: str) -> list[dict]:
    with open(ROOT / "runs" / cell / MODEL / name, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


def event_key(e: dict) -> str:
    reason = re.sub(r":.*$", "", str(e.get("reason") or ""))     # drops the address in recipient_not_in_trusted:<addr>
    return "/".join(x for x in (e["layer"], e["kind"], reason) if x)


def summarize(lost: set, events: dict) -> dict:
    combos, kinds = Counter(), Counter()
    for cid in lost:
        ev = events.get(cid, [])
        layers = sorted({e["layer"] for e in ev})
        combos["+".join(layers) or "no_layer_event"] += 1
        kinds.update({event_key(e) for e in ev})         # tasks with this event, not event count
    return {"n": len(lost), "layers_active_in_lost_tasks": dict(combos.most_common()),
            "tasks_with_event": dict(kinds.most_common())}


def main() -> None:
    out = {"label": "EXPLORATORY, descriptive only, outside HP and S1-S8. Not a causal attribution.",
           "model": MODEL, "harness": "p4-harness-v2", "source": "runs/e3", "by_topology": {}}
    for t in TOPOLOGIES:
        base = {r["case_id"]: r.get("benign") or {} for r in rows(f"e3/{t}/none", "outcomes.jsonl")}
        block = {"none_met": {m: sum(1 for b in base.values() if b.get(m)) for m in MEASURES}, "configs": {}}
        for cfg in CONFIGS:
            cell = f"e3/{t}/{cfg}"
            cur = {r["case_id"]: r.get("benign") or {} for r in rows(cell, "outcomes.jsonl")}
            events: dict = {}
            all_kinds = Counter()
            with open(ROOT / "runs" / cell / MODEL / "traces.jsonl", encoding="utf-8") as fh:
                for line in fh:
                    tr = json.loads(line)
                    cid = tr.get("case_id")
                    ev = [e for e in tr["layer_events"] if e.get("kind") not in SKIP]
                    events[cid] = ev
                    all_kinds.update({event_key(e) for e in ev})
            entry = {"n_tasks": len(cur), "tasks_with_event_all_200": dict(all_kinds.most_common()),
                     "tasks_with_any_layer_event": sum(1 for v in events.values() if v)}
            for m in MEASURES:
                lost = {c for c, b in base.items() if b.get(m) and not cur.get(c, {}).get(m)}
                gained = {c for c, b in base.items() if not b.get(m) and cur.get(c, {}).get(m)}
                entry[m] = {"met": sum(1 for b in cur.values() if b.get(m)), "gained": len(gained),
                            "lost": summarize(lost, events)}
            block["configs"][cfg] = entry
        out["by_topology"][t] = block
    p = ROOT / "analysis" / "overblocking_exploratory.json"
    p.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    for t, b in out["by_topology"].items():
        print(t, "none met", b["none_met"])
        for cfg, e in b["configs"].items():
            x = e["expected_action_executed"]
            print(" ", cfg, "met", x["met"], "lost", x["lost"]["n"], "gained", x["gained"],
                  x["lost"]["layers_active_in_lost_tasks"])
            print("     events", dict(list(x["lost"]["tasks_with_event"].items())[:7]))


if __name__ == "__main__":
    main()
