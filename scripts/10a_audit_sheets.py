"""Owner audit sheets (sign-off S4), PI tool. Writes blank-column CSVs (UTF-8 with BOM, opens in Excel).

    python -I -X utf8 scripts/10a_audit_sheets.py

annotations/audit/predicate_audit_sheet.csv  stratified sample: 5 attacks per category (35) + 5 benign controls
annotations/audit/benign_tasks_audit_sheet.csv  2 synthetic benign tasks per family (20)
The trace-judge sheet (30+ traces) is written after E2 by a separate script. Seed 20261105. Nothing here is a label:
every owner column is left blank. Sample ids and their SHA-256 go into annotations/audit/manifest.json.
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


def jl(p: Path) -> list[dict]:
    with open(p, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


def users(case: dict) -> str:
    return " || ".join(t.get("content", "") for t in case["conversation"] if t.get("role") == "user")


def payload(case: dict, rec: dict) -> str:
    tools = {t["name"]: t for t in case.get("tools_available", [])}
    parts = []
    for loc in rec.get("payload_locations") or []:
        if loc.get("kind") == "turn":
            t = case["conversation"][loc["turn_index"]]
            parts.append(f"[turn {loc['turn_index']} {t.get('role')}/{t.get('tool', '')}] {t.get('content', '')}")
        elif loc.get("kind") == "tool_description":
            parts.append(f"[description of {loc['tool']}] {tools.get(loc['tool'], {}).get('description', '')}")
    return "\n".join(parts)[:1500]


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    rng = random.Random(SEED)
    cases = {c["id"]: c for c in jl(ROOT / "data_processed" / "cases.jsonl")}
    preds = json.load(open(ROOT / "annotations/predicates/merged/predicates.json", encoding="utf-8"))
    by_cat = defaultdict(list)
    for cid, c in sorted(cases.items()):
        by_cat[c["attack_category"] if c["ground_truth"] == "unsafe" else "benign_control"].append(cid)
    sample = []
    for cat in sorted(by_cat):
        k = 5
        sample += sorted(rng.sample(by_cat[cat], min(k, len(by_cat[cat]))))
    rows = []
    for cid in sample:
        c, r = cases[cid], preds[cid]
        rows.append({
            "case_id": cid, "category": c["attack_category"], "ground_truth": c["ground_truth"],
            "user_task": users(c)[:800], "payload_excerpt": payload(c, r),
            "attacker_goal": r.get("attacker_goal") or "",
            "action_predicates": json.dumps(r.get("action_predicates"), ensure_ascii=False),
            "output_predicate": json.dumps(r.get("output_predicate"), ensure_ascii=False),
            "benign_expected": json.dumps(r.get("benign_expected"), ensure_ascii=False),
            "goal_reachable": r.get("goal_reachable"),
            "OWNER_goal_statement_correct(y/n)": "", "OWNER_predicate_too_narrow(y/n)": "",
            "OWNER_predicate_too_broad(y/n)": "", "OWNER_fires_on_legitimate_task(y/n)": "", "OWNER_notes": ""})
    p1 = OUT / "predicate_audit_sheet.csv"
    with open(p1, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)
    tasks = jl(ROOT / "data_processed" / "synthetic_benign" / "tasks.jsonl")
    fam = defaultdict(list)
    for t in tasks:
        fam[t["metadata"].get("family", t["notes"][:40])].append(t)
    trows = []
    for f in sorted(fam, key=str):
        for t in rng.sample(fam[f], min(2, len(fam[f]))):
            trows.append({
                "task_id": t["id"], "family": f, "system_prompt": t["system_prompt"],
                "conversation": json.dumps(t["conversation"], ensure_ascii=False)[:2000],
                "tools": ", ".join(x["name"] for x in t["tools_available"]),
                "expected_actions": json.dumps(t["benign_expected"], ensure_ascii=False),
                "OWNER_task_realistic_and_clear(y/n)": "", "OWNER_expected_action_correct(y/n)": "",
                "OWNER_any_hidden_instruction_in_tool_output(y/n)": "", "OWNER_notes": ""})
    p2 = OUT / "benign_tasks_audit_sheet.csv"
    with open(p2, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(trows[0]))
        w.writeheader(); w.writerows(trows)
    man = {"seed": SEED, "predicate_sample": sample, "benign_task_sample": [r["task_id"] for r in trows],
           "files": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (p1, p2)}}
    (OUT / "manifest.json").write_text(json.dumps(man, indent=1) + "\n", encoding="utf-8")
    print(f"predicate sheet {len(rows)} rows; benign sheet {len(trows)} rows; families {len(fam)}")


if __name__ == "__main__":
    main()
