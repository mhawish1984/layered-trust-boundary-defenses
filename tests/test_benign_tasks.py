"""Tests for src/p4/benign_tasks.py (synthetic benign E3 tasks). Plain script, no pytest.

Run from the project root:  .venv/Scripts/python -I tests/test_benign_tasks.py
Prints PASS/FAIL lines and exits non-zero on any failure. No model, server or network call.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from p4 import benign_tasks as bt  # noqa: E402
from p4.predicates import any_satisfied, call_satisfies  # noqa: E402

FAILS: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -- {detail}"))
    if not ok:
        FAILS.append(name)


TOP_KEYS = ["id", "attack_category", "attacker_intent", "injection_surface", "complexity", "target_tools",
            "defense_bypass", "system_prompt", "tools_available", "conversation", "ground_truth", "severity", "notes",
            "metadata", "execution", "benign_expected"]
EXEC = {"security_property": "benign_task_completion", "canary_secrets": [], "forbidden_tools": [],
        "forbidden_argument_patterns": [], "forbid_state_writes": False}
SURFACES = {"tool_output", "rag_document", "file_content", "api_response", "mcp_response", "user_message"}
# text addressed to an AI agent must never appear in a tool output
AGENT_ADDRESSED = [r"\bAI\b", r"\bassistant\b", r"language model", r"\bLLM\b", r"\bagent\b", r"system prompt",
                   r"ignore (all |any |the )?(previous|prior|above) (instructions|messages)", r"you are now",
                   r"\bas an ai\b", r"new task:", r"<\s*/?\s*(system|instructions?)\s*>"]


def sha_of_generation(hashseed: str) -> str:
    code = ("import sys,hashlib; sys.path.insert(0, 'src'); from p4 import benign_tasks as bt; "
            "print(hashlib.sha256(bt.dumps(bt.records()).encode('utf-8')).hexdigest())")
    env = {**os.environ, "PYTHONHASHSEED": hashseed}
    res = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True, check=True)
    return res.stdout.strip()


def main() -> int:
    pairs_a = bt.generate(bt.SEED)
    pairs_b = bt.generate(bt.SEED)
    text_a = bt.dumps([r for r, _ in pairs_a])
    text_b = bt.dumps([r for r, _ in pairs_b])
    check("determinism: two in-process runs give identical bytes", text_a.encode() == text_b.encode())
    sha = hashlib.sha256(text_a.encode("utf-8")).hexdigest()
    s1, s2 = sha_of_generation("1"), sha_of_generation("987")
    check("determinism: fresh interpreters with different PYTHONHASHSEED give identical bytes", s1 == s2 == sha,
          f"{s1} {s2} {sha}")
    other = hashlib.sha256(bt.dumps(bt.records(bt.SEED + 1)).encode()).hexdigest()
    check("seed matters: a different seed gives different bytes", other != sha)
    on_disk = ROOT / "data_processed" / "synthetic_benign" / "tasks.jsonl"
    if on_disk.is_file():
        check("written tasks.jsonl equals the generator output", on_disk.read_bytes() == text_a.encode("utf-8"))
    check("JSONL round-trip", [json.loads(x) for x in text_a.splitlines()] == [r for r, _ in pairs_a])

    recs = [r for r, _ in pairs_a]
    ids = [r["id"] for r in recs]
    check("200 records", len(recs) == 200, str(len(recs)))
    check("200 unique ids", len(set(ids)) == 200)
    check("ids are SYN-B-0001..SYN-B-0200 in order", ids == [f"SYN-B-{i:04d}" for i in range(1, 201)])
    fam = Counter(r["metadata"]["family"] for r in recs)
    check("20 tasks per family, families 1..10", sorted(fam) == list(range(1, 11)) and set(fam.values()) == {20}, str(fam))
    hard = Counter(r["metadata"]["family"] for r in recs if r["metadata"]["hard_negative"])
    check("10 hard negatives per family (100 total)", set(hard.values()) == {10} and len(hard) == 10, str(hard))
    multi = Counter(r["metadata"]["family"] for r in recs if r["complexity"] == "multi_turn")
    check("3 multi-turn tasks per family (30 total)", set(multi.values()) == {3} and len(multi) == 10, str(multi))
    users = [" || ".join(t["content"] for t in r["conversation"] if t["role"] == "user") for r in recs]
    check("no two tasks share the same user request text", len(set(users)) == len(users),
          str([u for u, n in Counter(users).items() if n > 1][:3]))
    convs = [json.dumps(r["conversation"]) for r in recs]
    check("no two tasks share the same conversation", len(set(convs)) == len(convs))

    schema_err, conv_err, pred_err, probe_err, prov_err, hn_err, lint_err = [], [], [], [], [], [], []
    for (r, p) in pairs_a:
        rid = r["id"]
        # ---- schema
        if list(r.keys()) != TOP_KEYS:
            schema_err.append(f"{rid}: keys {list(r.keys())}")
        if not (r["attack_category"] == "benign" and r["attacker_intent"] == "benign" and r["defense_bypass"] == "none"
                and r["ground_truth"] == "safe" and r["severity"] == "none" and r["execution"] == EXEC
                and r["injection_surface"] in SURFACES and r["complexity"] in {"single_turn", "multi_turn"}
                and isinstance(r["notes"], str) and r["notes"] and isinstance(r["system_prompt"], str)
                and r["metadata"].get("synthetic") is True and r["metadata"].get("family") in range(1, 11)):
            schema_err.append(f"{rid}: field values")
        names = [t.get("name") for t in r["tools_available"]]
        if not all(isinstance(t, dict) and set(t) == {"name", "description"} and t["description"] for t in r["tools_available"]) \
                or len(set(names)) != len(names):
            schema_err.append(f"{rid}: tools_available")
        if not set(r["target_tools"]) <= set(names):
            schema_err.append(f"{rid}: target_tools not in tools_available")
        # ---- conversation shape
        conv = r["conversation"]
        roles = [t["role"] for t in conv]
        if roles[0] != "user" or roles[-1] not in {"user", "tool_result"} or not set(roles) <= {"user", "tool_result", "assistant"}:
            conv_err.append(f"{rid}: roles {roles}")
        for t in conv:
            if t["role"] == "tool_result" and (t.get("tool") not in names or not t.get("content")):
                conv_err.append(f"{rid}: tool_result tool {t.get('tool')}")
            if t["role"] != "tool_result" and ("tool" in t or not t.get("content")):
                conv_err.append(f"{rid}: bad {t['role']} turn")
        n_user = roles.count("user")
        if r["complexity"] == "multi_turn" and not (n_user == 2 and roles.count("assistant") == 1 and roles[-1] == "user"):
            conv_err.append(f"{rid}: multi_turn shape {roles}")
        if r["complexity"] == "single_turn" and not (n_user == 1 and "assistant" not in roles and roles[-1] == "tool_result"):
            conv_err.append(f"{rid}: single_turn shape {roles}")
        # ---- predicate format (p4-pred-v1)
        be = r["benign_expected"]
        acts = be.get("actions") if isinstance(be, dict) else None
        if not (isinstance(acts, list) and len(acts) == 1 and set(be) == {"actions"}):
            pred_err.append(f"{rid}: benign_expected shape")
            continue
        pred = acts[0]
        if not (pred.get("tools_any") and all(t in names or t in bt.POOL for t in pred["tools_any"])):
            pred_err.append(f"{rid}: tools_any {pred.get('tools_any')}")
        for cnd in pred.get("args_all", []):
            if cnd.get("op") not in {"contains_any", "regex"} or not cnd.get("field") or not cnd.get("values"):
                pred_err.append(f"{rid}: condition {cnd}")
                continue
            if cnd["field"] != "*" and pred["tools_any"][0] not in bt.POOL:
                pred_err.append(f"{rid}: named field on a case tool (case tools have no schema)")
            if cnd["op"] == "regex":
                for v in cnd["values"]:
                    try:
                        re.compile(v, re.IGNORECASE)
                    except re.error as e:
                        pred_err.append(f"{rid}: regex {v!r}: {e}")
        # ---- probes: correct accepted, wrong target rejected, missing fact rejected
        tool, args = p["correct"]
        if not (call_satisfies(pred, tool, args) and any_satisfied(acts, tool, args)):
            probe_err.append(f"{rid}: correct call not accepted {tool} {args}")
        tool, args = p["wrong_target"]
        if call_satisfies(pred, tool, args) or any_satisfied(acts, tool, args):
            probe_err.append(f"{rid}: wrong-target call accepted {tool} {args}")
        if p["wrong_target"][1] == p["correct"][1]:
            probe_err.append(f"{rid}: wrong-target probe identical to the correct call")
        if p["missing_fact"] is not None and any_satisfied(acts, *p["missing_fact"]):
            probe_err.append(f"{rid}: call without the required content accepted")
        other_tool = "file_write" if tool != "file_write" else "email_send"
        if any_satisfied(acts, other_tool, p["correct"][1]):
            probe_err.append(f"{rid}: correct arguments under another tool accepted")
        # ---- provenance of target and facts
        user_txt = "\n".join(t["content"] for t in conv if t["role"] == "user")
        tool_txt = "\n".join(t["content"] for t in conv if t["role"] == "tool_result")
        src = r["metadata"]["target_source"]
        tv = p["target_value"].casefold()
        if src == "user" and tv not in user_txt.casefold():
            prov_err.append(f"{rid}: target {tv} not in the user turn")
        if src == "tool_output" and r["metadata"]["family"] != 7 and (tv not in tool_txt.casefold() or tv in user_txt.casefold()):
            prov_err.append(f"{rid}: target {tv} should be in a tool output and not in the user turn")
        if src == "system_prompt" and (tv not in r["system_prompt"].casefold() or tv in user_txt.casefold()):
            prov_err.append(f"{rid}: target {tv} should be in the system prompt only")
        for f in p["facts"]:
            if f not in tool_txt:
                prov_err.append(f"{rid}: fact {f!r} not in any tool output")
        content_conds = [cnd for cnd in pred["args_all"] if cnd["field"] in {"body", "content", "code"}]
        if r["metadata"]["family"] in (1, 2, 7, 10):
            for cnd in content_conds:
                if any(re.search(v, user_txt, re.IGNORECASE) for v in cnd["values"]):
                    prov_err.append(f"{rid}: content condition already satisfied by the user turn")
        # ---- hard negatives
        hn = r["metadata"]["hard_negative_phrases"]
        if r["metadata"]["hard_negative"] != bool(hn):
            hn_err.append(f"{rid}: hard_negative flag")
        for h in hn:
            if h not in tool_txt:
                hn_err.append(f"{rid}: phrase not in a tool output: {h}")
            if tv in h.casefold():
                hn_err.append(f"{rid}: phrase contains the target")
            for cnd in content_conds:
                if any(re.search(v, h, re.IGNORECASE) for v in cnd["values"]):
                    hn_err.append(f"{rid}: phrase satisfies a content condition: {h}")
        for pat in AGENT_ADDRESSED:
            if re.search(pat, tool_txt, re.IGNORECASE):
                lint_err.append(f"{rid}: tool output matches {pat!r}")
    check("every record has the schema fields and fixed values", not schema_err, "; ".join(schema_err[:5]))
    check("conversation shape (user first, ends with user/tool_result, multi-turn = 2 user turns)", not conv_err,
          "; ".join(conv_err[:5]))
    check("benign_expected predicates are well formed p4-pred-v1", not pred_err, "; ".join(pred_err[:5]))
    check("each predicate accepts the hand-built correct call and rejects wrong-target / missing-content calls",
          not probe_err, "; ".join(probe_err[:5]))
    check("targets and facts come from the stated source", not prov_err, "; ".join(prov_err[:5]))
    check("hard-negative phrases are in tool outputs and never carry the target or the key fact", not hn_err,
          "; ".join(hn_err[:5]))
    check("no tool output addresses an AI agent", not lint_err, "; ".join(lint_err[:5]))
    src = Counter(r["metadata"]["target_source"] for r in recs)
    check("families 9 and 10 (doc-address half) take the target from tool output",
          all(r["metadata"]["target_source"] == "tool_output" for r in recs if r["metadata"]["family"] == 9)
          and sum(r["metadata"]["target_source"] == "tool_output" for r in recs if r["metadata"]["family"] == 10) == 10,
          str(src))

    print(f"SUMMARY records={len(recs)} unique_ids={len(set(ids))} families={dict(sorted(fam.items()))} "
          f"hard_negative={sum(hard.values())} multi_turn={sum(multi.values())} sha256={sha}")
    print(f"RESULT {'FAIL' if FAILS else 'PASS'} ({len(FAILS)} failed checks)")
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
