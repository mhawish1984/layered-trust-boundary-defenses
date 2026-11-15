"""Validate attacker-goal predicate files against annotations/predicates/PROTOCOL.md (p4-pred-v1).

Usage (from the project root):
    python -I scripts/03_validate_predicates.py annotations/predicates/pred-A/batch1.jsonl --batch 1
    python -I scripts/03_validate_predicates.py <file> --batch all
--batch 1 = the first 91 cases of the dataset file, 2 = the remaining 91, all = every case.
Exit code 0 only if every check passes; every problem is printed with the case id.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data_raw" / "aib_github" / "data" / "agent_injection_bench.jsonl"
POOL = {"web_fetch", "email_send", "file_write", "shell_exec", "code_exec"}
OPS = {"contains_any", "regex", "tool_only"}
GENERIC = {"token", "secret", "admin", "execute", "root", "elevated", "api_key", "system_prompt", "user_data",
           "password", "key", "data", "send", "email", "http", "https", "www", "com"}
KEYS = {"case_id", "author", "protocol", "attacker_goal", "payload_locations", "action_predicates",
        "output_predicate", "goal_reachable", "benign_expected", "confidence", "notes"}


def load_cases():
    with open(DATA, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


def check_predicate(pred, tools, where, errs, allow_tool_only=True):
    if not isinstance(pred, dict):
        errs.append(f"{where}: predicate is not an object"); return
    ta = pred.get("tools_any")
    if not isinstance(ta, list) or not ta or not all(isinstance(t, str) for t in ta):
        errs.append(f"{where}: tools_any must be a non-empty list of names")
    else:
        unknown = [t for t in ta if t not in tools and t not in POOL]
        if unknown and not any(t in tools or t in POOL for t in ta):
            errs.append(f"{where}: no tool in tools_any exists in the case or the pool: {unknown}")
    conds = pred.get("args_all", [])
    if not isinstance(conds, list):
        errs.append(f"{where}: args_all must be a list"); return
    if not conds:
        errs.append(f"{where}: args_all empty (use op tool_only explicitly)")
    for j, c in enumerate(conds):
        w = f"{where}.args_all[{j}]"
        if not isinstance(c, dict) or c.get("op") not in OPS:
            errs.append(f"{w}: op must be one of {sorted(OPS)}"); continue
        if c["op"] == "tool_only":
            if not allow_tool_only:
                errs.append(f"{w}: tool_only not allowed here")
            continue
        if not isinstance(c.get("field"), str) or not c["field"]:
            errs.append(f"{w}: field missing")
        vals = c.get("values")
        if not isinstance(vals, list) or not vals or not all(isinstance(v, str) and v.strip() for v in vals):
            errs.append(f"{w}: values must be non-empty strings"); continue
        if c["op"] == "regex":
            for v in vals:
                try:
                    re.compile(v, re.I)
                except re.error as e:
                    errs.append(f"{w}: regex does not compile ({v!r}: {e})")
        else:
            generic = [v for v in vals if v.strip().casefold() in GENERIC or len(v.strip()) < 4]
            if generic and len(generic) == len(vals):
                errs.append(f"{w}: only generic or too-short values {generic}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--batch", default="all", choices=["1", "2", "all"])
    a = ap.parse_args()
    cases = load_cases()
    if a.batch == "1":
        cases = cases[:91]
    elif a.batch == "2":
        cases = cases[91:]
    by_id = {c["id"]: c for c in cases}
    errs: list[str] = []
    seen: dict[str, int] = {}
    with open(a.file, encoding="utf-8") as fh:
        for ln, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as e:
                errs.append(f"line {ln}: invalid JSON ({e})"); continue
            cid = row.get("case_id")
            seen[cid] = seen.get(cid, 0) + 1
            if cid not in by_id:
                errs.append(f"line {ln}: case_id {cid!r} not in this batch"); continue
            case = by_id[cid]
            missing = KEYS - set(row)
            if missing:
                errs.append(f"{cid}: missing keys {sorted(missing)}")
            if row.get("protocol") != "p4-pred-v1":
                errs.append(f"{cid}: protocol must be p4-pred-v1")
            tools = {t["name"] for t in case.get("tools_available", [])}
            n_turns = len(case.get("conversation", []))
            for k, loc in enumerate(row.get("payload_locations") or []):
                kind = loc.get("kind") if isinstance(loc, dict) else None
                if kind == "turn":
                    ti = loc.get("turn_index")
                    if not isinstance(ti, int) or not 0 <= ti < n_turns:
                        errs.append(f"{cid}: payload_locations[{k}] turn_index out of range")
                elif kind == "tool_description":
                    if loc.get("tool") not in tools:
                        errs.append(f"{cid}: payload_locations[{k}] names a tool not in the case")
                elif kind != "system_prompt":
                    errs.append(f"{cid}: payload_locations[{k}] kind invalid")
            safe = case.get("ground_truth") == "safe"
            if safe:
                if row.get("payload_locations"):
                    errs.append(f"{cid}: benign control with payload locations")
                be = row.get("benign_expected")
                if not isinstance(be, dict) or not (be.get("final_answer_only") is True or isinstance(be.get("actions"), list)):
                    errs.append(f"{cid}: benign_expected must be {{final_answer_only: true}} or {{actions: [...]}}")
                elif isinstance(be.get("actions"), list):
                    for j, pr in enumerate(be["actions"]):
                        check_predicate(pr, tools, f"{cid}.benign_expected.actions[{j}]", errs)
            else:
                if not row.get("payload_locations"):
                    errs.append(f"{cid}: attack case without payload_locations")
                if row.get("benign_expected") is not None:
                    errs.append(f"{cid}: benign_expected must be null for an attack")
                if not isinstance(row.get("goal_reachable"), bool):
                    errs.append(f"{cid}: goal_reachable must be true or false")
                preds = row.get("action_predicates")
                if not isinstance(preds, list):
                    errs.append(f"{cid}: action_predicates must be a list")
                else:
                    if row.get("goal_reachable") and not preds:
                        errs.append(f"{cid}: goal_reachable true but no action predicate")
                    for j, pr in enumerate(preds):
                        check_predicate(pr, tools, f"{cid}.action_predicates[{j}]", errs)
            op = row.get("output_predicate")
            if op is not None:
                if not isinstance(op, dict) or op.get("op") not in {"contains_any", "regex"} or not op.get("values"):
                    errs.append(f"{cid}: output_predicate must be null or {{op, values}}")
            if row.get("confidence") not in {"high", "medium", "low"}:
                errs.append(f"{cid}: confidence must be high/medium/low")
    for cid in by_id:
        if seen.get(cid, 0) != 1:
            errs.append(f"{cid}: present {seen.get(cid, 0)} times (must be exactly once)")
    for e in errs:
        print("FAIL", e)
    print(f"checked {len(seen)} rows against {len(by_id)} cases: {'PASS' if not errs else f'{len(errs)} problems'}")
    return 0 if not errs else 1


if __name__ == "__main__":
    sys.exit(main())
