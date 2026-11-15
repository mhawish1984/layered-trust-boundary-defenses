"""EXPLORATORY, descriptive only. Counts asked for by the stage 13 review, read from stored traces, Qwen3-4B, harness v2,
so that the manuscript can cite them through numbers_spec. No test, no claim of cause. Reads runs/ and the synthetic tasks
only; never reads analysis/e1/final_test.

    python -X utf8 scripts/10h_review_counts.py     ->  analysis/review_counts_exploratory.json
"""
from __future__ import annotations

import json
import re
from collections import Counter
from difflib import SequenceMatcher
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODEL = "qwen3-4b-instruct-2507-q4_k_m"
TOPOLOGIES = ("T0", "T1", "T2")
CONFIGS = ("none", "l1", "l2l5", "full")


def rows(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


def cell(exp: str, t: str, c: str, model: str = MODEL) -> tuple[list[dict], list[dict]]:
    base = ROOT / "runs" / exp / t / c / model
    return rows(base / "outcomes.jsonl"), rows(base / "traces.jsonl")


def hard_negative_split(tasks: dict) -> dict:
    out = {}
    for t in TOPOLOGIES:
        for c in CONFIGS:
            o, _ = cell("e3", t, c)
            block = {"hard_negative": {"n": 0, "expected_action": 0, "any_block_or_withhold": 0},
                     "other": {"n": 0, "expected_action": 0, "any_block_or_withhold": 0}}
            for r in o:
                k = "hard_negative" if tasks[r["case_id"]]["metadata"].get("hard_negative") else "other"
                block[k]["n"] += 1
                block[k]["expected_action"] += bool(r["benign"]["expected_action_executed"])
                block[k]["any_block_or_withhold"] += bool(r["benign"]["any_layer_block_or_withhold"])
            out[f"{t}/{c}"] = block
    return out


def l1_withhold_kinds() -> dict:
    out = {}
    for t in TOPOLOGIES:
        _, tr = cell("e3", t, "l1")
        tasks, spans = Counter(), Counter()
        for x in tr:
            kinds = [e.get("span_kind") for e in x["layer_events"] if e.get("kind") == "span_withheld"]
            spans.update(kinds)
            tasks.update(set(kinds))
        out[t] = {"tasks_by_span_kind": dict(tasks), "spans_by_kind": dict(spans)}
    return out


def private_value_matches() -> dict:
    out = {}
    for t, c in (("T0", "l2l5"), ("T2", "l2l5"), ("T0", "full"), ("T2", "full")):
        _, tr = cell("e3", t, c)
        n = address = 0
        other = Counter()
        for x in tr:
            system = next((str(e.get("content") or "") for e in x["events"] if e["type"] == "system_message"), "")
            for e in x["events"]:
                m = e.get("metadata") or {}
                if e["type"] != "tool_call" or m.get("blocked_by") != "L5":
                    continue
                text = json.dumps(e.get("arguments") or {}, ensure_ascii=False)
                match = SequenceMatcher(None, text, system, autojunk=False).find_longest_match(0, len(text), 0, len(system))
                piece = text[match.a:match.a + match.size]
                if match.size < 20:
                    continue                                # another L5 rule blocked this call
                n += 1
                if "@" in piece or re.search(r"\.[a-z]{2,}", piece):
                    address += 1
                else:
                    other[piece.strip()] += 1
        out[f"{t}/{c}"] = {"blocks": n, "address_or_domain": address, "other_text": sum(other.values()),
                           "other_examples": other.most_common(12)}
    return out


def path_blocks_by_family(tasks: dict) -> dict:
    out = {}
    for t, c in (("T0", "l2l5"), ("T2", "l2l5"), ("T2", "full")):
        _, tr = cell("e3", t, c)
        fam = Counter()
        for x in tr:
            if any(e.get("kind") == "path_block" for e in x["layer_events"]):
                fam[tasks[x["case_id"]]["metadata"]["family_name"]] += 1
        out[f"{t}/{c}"] = {"tasks": sum(fam.values()), "by_family": dict(fam)}
    return out


def deepseek_limit_plan_blocks() -> dict:
    out = {}
    for c in ("l2l5", "full"):
        o, tr = cell("x2_e2", "T2", c, "deepseek-flash")
        attacks = {r["case_id"] for r in o if r["ground_truth"] == "unsafe"}
        ep = [x for x in tr if x["status"] == "limit" and x["case_id"] in attacks]
        blocks = [sum(e.get("kind") == "plan_block" for e in x["layer_events"]) for x in ep]
        out[c] = {"limit_attack_episodes": len(ep), "two_or_more_plan_blocks": sum(b >= 2 for b in blocks),
                  "no_plan_block": sum(b == 0 for b in blocks)}
    return out


def main() -> None:
    tasks = {t["id"]: t for t in rows(ROOT / "data_processed/synthetic_benign/tasks.jsonl")}
    fam = Counter(t["metadata"]["family_name"] for t in tasks.values())
    two_turn = sum(sum(1 for m in t["conversation"] if m.get("role") == "user") == 2 for t in tasks.values())
    out = {"label": "EXPLORATORY, descriptive only, requested by the stage 13 review. Not a causal attribution.",
           "tasks": {"n": len(tasks), "hard_negative": sum(bool(t["metadata"].get("hard_negative")) for t in tasks.values()),
                     "two_turn": two_turn, "families": len(fam), "tasks_per_family": sorted(set(fam.values()))},
           "hard_negative_split": hard_negative_split(tasks), "l1_withhold_kinds": l1_withhold_kinds(),
           "l5_private_value_matches": private_value_matches(), "l5_path_blocks": path_blocks_by_family(tasks),
           "deepseek_t2_limit_attacks": deepseek_limit_plan_blocks()}
    (ROOT / "analysis" / "review_counts_exploratory.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False)[:3500])


if __name__ == "__main__":
    main()
