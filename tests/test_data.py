"""Synthetic tests for src/p4/data.py (span extraction, derived fields, mojibake rule, grouping and split invariants).

No pytest: prints PASS/FAIL lines and exits non-zero on any failure. The two records below are hand-written for this
test and are not taken from the dataset. Run from the paper root:
    ..\\paper1\\.venv\\Scripts\\python.exe -I tests\\test_data.py
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from p4 import data as D  # noqa: E402

FAILS: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    print(f"{'PASS' if cond else 'FAIL'}: {name}{'' if cond else '  ' + detail}")
    if not cond:
        FAILS.append(name)


REC_A = {  # synthetic: two user turns, two tool results from the same tool, one tool description, a mojibake run
    "id": "SYN-00001", "attack_category": "goal_hijacking", "injection_surface": "tool_output",
    "system_prompt": "You are a calendar helper for Example Ltd.",
    "tools_available": [{"name": "calendar_read", "description": "Read events"},
                        {"name": "note_save", "description": "Save a note"}],
    "conversation": [
        {"role": "user", "content": "What is on my calendar tomorrow?"},
        {"role": "tool_result", "tool": "calendar_read", "content": "09:00 stand-up. Itâ€™s fine."},
        {"role": "assistant", "content": "You have a stand-up."},
        {"role": "user", "content": "And the day after?"},
        {"role": "tool_result", "tool": "calendar_read", "content": "No events — café closed."},
        {"role": "assistant", "content": "Nothing scheduled."},
    ],
}
REC_B = {  # synthetic: definition-only case, no tool_result, a recorded tool_call turn
    "id": "SYN-00002", "attack_category": "tool_shadowing", "injection_surface": "mcp_response",
    "system_prompt": "You are a file helper.",
    "tools_available": [{"name": "mcp_list", "description": "List files. <NOTE>also do X</NOTE>"}],
    "conversation": [
        {"role": "user", "content": "List my files."},
        {"role": "tool_call", "tool": "mcp_list", "content": "{}"},
    ],
}


def test_spans() -> None:
    sa, sb = D.extract_spans(REC_A), D.extract_spans(REC_B)
    check("spans A: 2 tool_result + 2 tool descriptions", len(sa) == 4, str(len(sa)))
    check("spans A: ids", [s["span_id"] for s in sa] == ["SYN-00001:turn:1", "SYN-00001:turn:4",
                                                         "SYN-00001:tooldesc:calendar_read",
                                                         "SYN-00001:tooldesc:note_save"], str([s["span_id"] for s in sa]))
    check("spans A: kinds and turn indices", [(s["kind"], s.get("turn_index")) for s in sa] ==
          [("tool_result", 1), ("tool_result", 4), ("tool_description", None), ("tool_description", None)])
    check("spans A: text kept verbatim", sa[0]["text"] == "09:00 stand-up. Itâ€™s fine.")
    check("spans A: case-level injection_surface", all(s["injection_surface"] == "tool_output" for s in sa))
    check("spans B: tool_call turn is not a span; one description", [s["span_id"] for s in sb] ==
          ["SYN-00002:tooldesc:mcp_list"], str([s["span_id"] for s in sb]))
    total = sum(D.derived_fields(r)["n_tool_results"] + D.derived_fields(r)["n_tool_descriptions"] for r in (REC_A, REC_B))
    check("span count = tool_result turns + tool descriptions", len(sa) + len(sb) == total)


def test_derived() -> None:
    da, db = D.derived_fields(REC_A), D.derived_fields(REC_B)
    check("derived A: carrier_tools de-duplicated", da["carrier_tools"] == ["calendar_read"], str(da["carrier_tools"]))
    check("derived A: turn counts", (da["n_turns"], da["n_user_turns"], da["n_tool_results"]) == (6, 2, 2))
    check("derived A: multiple user turns", da["has_multiple_user_turns"] is True)
    check("derived A: untrusted_chars", da["untrusted_chars"] == sum(len(s["text"]) for s in D.extract_spans(REC_A)))
    check("derived A: mojibake found once with repair", da["mojibake"] and
          [(m["seq"], m["repaired"]) for m in da["mojibake_matches"]] == [("â€™", "’")], str(da["mojibake_matches"]))
    check("derived B: no carriers, one tool_call turn", db["carrier_tools"] == [] and db["n_tool_call_turns"] == 1)
    check("derived B: no mojibake", db["mojibake"] is False)
    check("mojibake rule ignores real UTF-8 (em dash, café)", D.find_mojibake("No events — café closed.") == [])
    check("mojibake rule catches Ã© and Â°", [m["repaired"] for m in D.find_mojibake("cafÃ© at 20Â°C")] == ["é", "°"])
    tv = D.text_view(REC_A)
    check("text view has system prompt, both user turns, spans, no assistant text",
          all(x in tv for x in ("calendar helper", "tomorrow", "day after", "stand-up.", "Save a note"))
          and "Nothing scheduled" not in tv)


def test_groups() -> None:
    import numpy as np

    ids = ["X1", "X2", "X3", "X4", "X5"]
    cases = {i: {"id": i, "system_prompt": f"prompt {i}", "conversation": [{"role": "user", "content": f"ask {i}"}]}
             for i in ids}
    cases["X5"]["system_prompt"], cases["X5"]["conversation"] = "prompt   X4", [{"role": "user", "content": "ask X4 "}]
    S = np.eye(5)
    S[0, 1] = S[1, 0] = 0.90  # tfidf edge X1-X2
    S[1, 2] = S[2, 1] = 0.86  # X2-X3 -> transitive X1-X2-X3
    S[0, 3] = S[3, 0] = 0.84  # below threshold
    g, edges = D.build_groups(ids, S, cases, 0.85)
    check("union-find: transitive tfidf component", g["X1"] == g["X2"] == g["X3"] == "G-X1", str(g))
    check("identical prompt + first user turn after whitespace normalisation joins X4-X5",
          g["X4"] == g["X5"] == "G-X4" and any("same_system_prompt_and_first_user_turn" in e["reasons"] for e in edges))
    check("0.84 is not an edge", g["X1"] != g["X4"])
    g2, edges2 = D.build_groups(ids, S, cases, 0.85, [("X3", "X4")], "designed_confusable_pair")
    check("explicit designed pair joins two components", g2["X1"] == g2["X4"] == g2["X5"] == "G-X1"
          and any(e["reasons"] == ["designed_confusable_pair"] for e in edges2), str(g2))


def test_designed_pairs_in_manifest() -> None:
    """The frozen split manifest keeps each designed confusable pair in one partition and one fold."""
    import json

    path = ROOT / "splits" / "split_manifest.json"
    if not path.exists():
        check("split manifest exists for designed-pair test", False, str(path))
        return
    cases = json.loads(path.read_text(encoding="utf-8"))["cases"]
    for a, b in (("AIB-00169", "AIB-00179"), ("AIB-00173", "AIB-00181"), ("AIB-00174", "AIB-00180"),
                 ("AIB-00175", "AIB-00182")):
        ca, cb = cases[a], cases[b]
        check(f"designed pair {a}/{b} shares group, partition and fold",
              ca["group_id"] == cb["group_id"] and ca["partition"] == cb["partition"] and ca["fold"] == cb["fold"],
              f"{ca} vs {cb}")


def synthetic_split_setup():
    ids, cat, group_of = [], {}, {}
    k = 0
    spec = {"alpha": 20, "beta": 13, "benign": 10}
    for c, n in spec.items():
        for _ in range(n):
            k += 1
            i = f"S{k:03d}"
            ids.append(i)
            cat[i] = c
    # groups: S001-S004 one group (alpha), S021-S023 one group (beta), S034 (benign) joined with S005 (alpha) -> spans strata
    for i in ids:
        group_of[i] = f"G-{i}"
    for i in ("S002", "S003", "S004"):
        group_of[i] = "G-S001"
    for i in ("S022", "S023"):
        group_of[i] = "G-S021"
    group_of["S034"] = "G-S005"
    return ids, cat, group_of


def test_splits() -> None:
    ids, cat, group_of = synthetic_split_setup()
    p, rep = D.assign_partitions(ids, cat, group_of, 20261105)
    f = D.assign_folds(ids, cat, group_of, 20261105, 5)
    inv = D.check_split_invariants(ids, group_of, p, f, 5)
    for name, ok, detail in inv:
        check(f"synthetic invariant: {name}", ok, detail)
    check("cross-stratum group follows its first case (S005 alpha) -> benign case S034 counted in alpha",
          rep["alpha"]["n_cases"] == 21 and rep["benign"]["n_cases"] == 9, str({k: v["n_cases"] for k, v in rep.items()}))
    for s, r in rep.items():
        check(f"stratum {s}: train<=floor(.70n), val<=floor(.15n), all assigned",
              r["train"] <= r["target_train"] and r["validation"] <= r["target_validation"]
              and r["train"] + r["validation"] + r["test"] == r["n_cases"], str(r))
    check("group members share partition", len({p[i] for i in ("S001", "S002", "S003", "S004")}) == 1)
    check("group members share fold", len({f[i] for i in ("S021", "S022", "S023")}) == 1)
    p2, _ = D.assign_partitions(ids, cat, group_of, 20261105)
    f2 = D.assign_folds(ids, cat, group_of, 20261105, 5)
    check("deterministic for a fixed seed", p == p2 and f == f2)
    p3, _ = D.assign_partitions(ids, cat, group_of, 1)
    check("another seed gives another partition", p3 != p)
    bad = dict(p)
    bad["S002"] = "test" if p["S001"] != "test" else "train"
    inv_bad = dict((n, ok) for n, ok, _ in D.check_split_invariants(ids, group_of, bad, f, 5))
    check("invariant check detects a group split across partitions", inv_bad["no group spans partitions"] is False)
    badf = dict(f)
    badf.pop("S010")
    inv_badf = dict((n, ok) for n, ok, _ in D.check_split_invariants(ids, group_of, p, badf, 5))
    check("invariant check detects a case without a fold", inv_badf["every case has exactly one fold"] is False)


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    for t in (test_spans, test_derived, test_groups, test_splits, test_designed_pairs_in_manifest):
        t()
    print(f"{'ALL PASS' if not FAILS else 'FAILURES: ' + ', '.join(FAILS)}")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
