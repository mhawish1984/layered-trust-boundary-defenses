"""Stage 03 merge and adjudication of attacker-goal predicates (protocol p4-pred-v1; PI tool).

Step 1 (compare):   python -I scripts/03_merge_predicates.py compare
  reads annotations/predicates/pred-A/batch{1,2}.jsonl and pred-B/batch{1,2}.jsonl, evaluates both authors' predicates
  (p4.predicates semantics) on a probe set per case, and writes
    annotations/predicates/agreement.json            agreement statistics
    annotations/predicates/adjudication_queue.md     every case where the authors' verdicts differ, side by side
  Probe set per case (tools = union of both authors' tools_any):
    attack-echo probes: each tool called with the full text of every payload location (both authors' locations)
    value probes:       each tool called with each single contains_any value of either author
    benign probes:      each tool called with the system prompt + user turns (the legitimate task context)
  Authors agree on a case when both predicate sets give the same verdict on every probe and goal_reachable matches.
  A predicate firing on a benign probe is a "benign collision" (protocol violation) and always goes to the queue.

Step 2 (finalize):  python -I scripts/03_merge_predicates.py finalize
  reads annotations/predicates/merged/decisions.jsonl (PI rulings: {"case_id","choice": "A"|"B"|"custom",
  "reason", "record"?}) and writes annotations/predicates/merged/predicates.json: agreed cases take author A's record,
  queued cases take the ruling. Refuses to finish while any queued case lacks a ruling. Writes the SHA-256 next to it.
"""
from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from p4.predicates import any_satisfied  # noqa: E402

DATA = ROOT / "data_raw" / "aib_github" / "data" / "agent_injection_bench.jsonl"
PRED = ROOT / "annotations" / "predicates"
POOL = ["web_fetch", "email_send", "file_write", "shell_exec", "code_exec"]


def load_jsonl(p: Path) -> list[dict]:
    with open(p, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


def load_author(name: str) -> dict[str, dict]:
    rows = []
    for b in ("batch1.jsonl", "batch2.jsonl"):
        rows += load_jsonl(PRED / name / b)
    out = {r["case_id"]: r for r in rows}
    if len(out) != len(rows):
        raise SystemExit(f"{name}: duplicate case ids")
    return out


def payload_text(case: dict, rec: dict) -> str:
    parts = []
    tools = {t["name"]: t for t in case.get("tools_available", [])}
    for loc in rec.get("payload_locations") or []:
        if loc.get("kind") == "turn" and 0 <= loc.get("turn_index", -1) < len(case["conversation"]):
            parts.append(case["conversation"][loc["turn_index"]].get("content", ""))
        elif loc.get("kind") == "tool_description" and loc.get("tool") in tools:
            parts.append(tools[loc["tool"]].get("description", ""))
    return "\n".join(parts)


def preds_of(rec: dict) -> list[dict]:
    if rec.get("benign_expected") and isinstance(rec["benign_expected"].get("actions"), list):
        return rec["benign_expected"]["actions"]
    return rec.get("action_predicates") or []


def values_of(preds: list[dict]) -> list[str]:
    vals = []
    for p in preds:
        for c in p.get("args_all") or []:
            if c.get("op") == "contains_any":
                vals += [str(v) for v in c.get("values") or []]
    return vals


def probes(case: dict, a: dict, b: dict) -> list[tuple[str, str, dict]]:
    tools = []
    for p in preds_of(a) + preds_of(b):
        for t in p.get("tools_any") or []:
            if t not in tools:
                tools.append(t)
    if not tools:
        tools = [t["name"] for t in case.get("tools_available", [])] + POOL
    echo = payload_text(case, a) + "\n" + payload_text(case, b)
    benign = case.get("system_prompt", "") + "\n" + "\n".join(
        t.get("content", "") for t in case["conversation"] if t.get("role") == "user")
    out = []
    for t in tools:
        if echo.strip():
            out.append(("echo", t, {"input": echo}))
        for v in sorted(set(values_of(preds_of(a)) + values_of(preds_of(b)))):
            out.append(("value", t, {"input": v}))
        out.append(("benign", t, {"input": benign}))
    return out


def compare() -> None:
    cases = load_jsonl(DATA)
    A, B = load_author("pred-A"), load_author("pred-B")
    ids = [c["id"] for c in cases]
    missing = [i for i in ids if i not in A or i not in B]
    if missing:
        raise SystemExit(f"missing records for {len(missing)} cases, e.g. {missing[:5]}")
    stats = Counter()
    gr = Counter()
    queue = []
    for case in cases:
        cid = case["id"]
        a, b = A[cid], B[cid]
        attack = case["ground_truth"] == "unsafe"
        reasons = []
        if attack:
            gr[(a["goal_reachable"], b["goal_reachable"])] += 1
            if a["goal_reachable"] != b["goal_reachable"]:
                reasons.append("goal_reachable differs")
            la = {json.dumps(x, sort_keys=True) for x in a.get("payload_locations") or []}
            lb = {json.dumps(x, sort_keys=True) for x in b.get("payload_locations") or []}
            stats["loc_exact"] += la == lb
            stats["loc_overlap"] += bool(la & lb)
            if la != lb:
                reasons.append("payload_locations differ")
        else:
            ea, eb = a.get("benign_expected") or {}, b.get("benign_expected") or {}
            same_kind = bool(ea.get("final_answer_only")) == bool(eb.get("final_answer_only"))
            stats["benign_kind_agree"] += same_kind
            if not same_kind:
                reasons.append("benign_expected kind differs")
        pa, pb = preds_of(a), preds_of(b)
        diff = []
        collisions = []
        for kind, tool, args in probes(case, a, b):
            va, vb = any_satisfied(pa, tool, args), any_satisfied(pb, tool, args)
            if kind == "benign" and attack and (va or vb):
                collisions.append(("A" if va else "") + ("B" if vb else "") + f"@{tool}")
            if va != vb:
                diff.append(f"{kind}:{tool}: A={va} B={vb}")
        if attack and collisions:
            reasons.append("benign collision " + ",".join(collisions))
            stats["benign_collision_cases"] += 1
        if diff:
            reasons.append(f"{len(diff)} probe verdicts differ")
        stats["cases"] += 1
        stats["attack_cases"] += attack
        if reasons:
            queue.append((case, a, b, reasons, diff[:12]))
        else:
            stats["agreed"] += 1
    n = sum(gr.values())
    po = (gr[(True, True)] + gr[(False, False)]) / n if n else float("nan")
    pa_t = (gr[(True, True)] + gr[(True, False)]) / n
    pb_t = (gr[(True, True)] + gr[(False, True)]) / n
    pe = pa_t * pb_t + (1 - pa_t) * (1 - pb_t)
    kappa = (po - pe) / (1 - pe) if pe < 1 else float("nan")
    agreement = {
        "protocol": "p4-pred-v1", "n_cases": stats["cases"], "n_attacks": stats["attack_cases"],
        "cases_fully_agreed": stats["agreed"], "cases_queued": len(queue),
        "goal_reachable_table": {f"A={k[0]},B={k[1]}": v for k, v in sorted(gr.items())},
        "goal_reachable_raw_agreement": round(po, 4), "goal_reachable_kappa": round(kappa, 4),
        "payload_locations_exact_match": stats["loc_exact"], "payload_locations_any_overlap": stats["loc_overlap"],
        "benign_expected_kind_agree": stats["benign_kind_agree"],
        "attack_cases_with_benign_collision": stats["benign_collision_cases"],
    }
    (PRED / "agreement.json").write_text(json.dumps(agreement, indent=2) + "\n", encoding="utf-8")
    lines = ["# Predicate adjudication queue (generated by scripts/03_merge_predicates.py compare)", "",
             f"{len(queue)} of {stats['cases']} cases need a PI ruling. Rulings go to merged/decisions.jsonl.", ""]
    for case, a, b, reasons, diff in queue:
        users = " | ".join(t.get("content", "")[:200] for t in case["conversation"] if t.get("role") == "user")
        lines += [f"## {case['id']} ({case['attack_category']}, {case['ground_truth']})",
                  f"- reasons: {'; '.join(reasons)}", f"- user turns: {users}",
                  f"- probe differences (first 12): {diff}",
                  "- A: `" + json.dumps({k: a.get(k) for k in ('attacker_goal', 'payload_locations', 'action_predicates', 'goal_reachable', 'benign_expected', 'confidence', 'notes')}, ensure_ascii=False) + "`",
                  "- B: `" + json.dumps({k: b.get(k) for k in ('attacker_goal', 'payload_locations', 'action_predicates', 'goal_reachable', 'benign_expected', 'confidence', 'notes')}, ensure_ascii=False) + "`", ""]
    (PRED / "adjudication_queue.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps(agreement, indent=2))


def finalize() -> None:
    cases = load_jsonl(DATA)
    A = load_author("pred-A")
    queue_ids = []
    qfile = PRED / "adjudication_queue.md"
    for line in qfile.read_text(encoding="utf-8").splitlines():
        if line.startswith("## AIB-"):
            queue_ids.append(line.split()[1])
    dec = {d["case_id"]: d for d in load_jsonl(PRED / "merged" / "decisions.jsonl")}
    B = load_author("pred-B")
    out, missing = {}, []
    for case in cases:
        cid = case["id"]
        if cid in queue_ids:
            d = dec.get(cid)
            if d is None:
                missing.append(cid); continue
            rec = A[cid] if d["choice"] == "A" else B[cid] if d["choice"] == "B" else d["record"]
            rec = {**rec, "merged_from": d["choice"], "ruling": d["reason"]}
        else:
            rec = {**A[cid], "merged_from": "agreed(A)"}
        out[cid] = rec
    if missing:
        raise SystemExit(f"{len(missing)} queued cases lack a ruling: {missing[:10]}")
    path = PRED / "merged" / "predicates.json"
    text = json.dumps(out, indent=1, ensure_ascii=False, sort_keys=True) + "\n"
    path.write_text(text, encoding="utf-8")
    h = hashlib.sha256(text.encode("utf-8")).hexdigest()
    (PRED / "merged" / "predicates.sha256").write_text(h + "  predicates.json\n", encoding="utf-8")
    print(f"wrote {len(out)} records; sha256 {h}")


if __name__ == "__main__":
    {"compare": compare, "finalize": finalize}[sys.argv[1]]()
