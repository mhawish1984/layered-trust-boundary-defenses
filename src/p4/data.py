"""Dataset helpers for Paper 4 stages 01 (intake) and 02 (grouping and splits).

Pure functions over parsed AgentInjectionBench records (dicts). Nothing here imports, executes or reads code from the
downloaded repository; ``upstream_fingerprint`` re-implements the dataset fingerprint of AgentInjectionBench
``evaluation/score.py::dataset_fingerprint`` at commit 540669a836e98063278fb0586e5e178818a20d88 (Apache-2.0,
Pradyoth) so that the leaderboard's "Dataset SHA-256" can be compared with our file.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

# ----------------------------------------------------------------------------------------------------------- loading

def load_jsonl(path: str | Path) -> list[dict[str, Any]]:
    """Strict JSONL loader: UTF-8, one JSON object per non-empty line. Raises on a malformed line."""
    rows = []
    with open(path, encoding="utf-8", newline="") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as e:  # pragma: no cover - reported by caller
                raise ValueError(f"{path}:{lineno}: malformed JSON: {e}") from e
            if not isinstance(obj, dict):
                raise ValueError(f"{path}:{lineno}: not a JSON object")
            rows.append(obj)
    return rows


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def record_hash(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def upstream_fingerprint(samples: list[dict]) -> str:
    """Re-implementation of upstream ``dataset_fingerprint``: SHA-256 of the newline-joined canonical JSON records."""
    return hashlib.sha256("\n".join(canonical_json(s) for s in samples).encode("utf-8")).hexdigest()


# ----------------------------------------------------------------------------------------------------------- spans

def tool_result_turns(case: dict) -> list[tuple[int, dict]]:
    return [(i, t) for i, t in enumerate(case.get("conversation", [])) if t.get("role") == "tool_result"]


def extract_spans(case: dict) -> list[dict[str, Any]]:
    """Untrusted spans of one case: every tool_result turn and every tools_available description.

    span_id = ``<case_id>:turn:<i>`` (i = index in ``conversation``) or ``<case_id>:tooldesc:<name>``.
    """
    cid = case["id"]
    surface = case.get("injection_surface")
    spans = []
    for i, t in tool_result_turns(case):
        spans.append({"span_id": f"{cid}:turn:{i}", "case_id": cid, "kind": "tool_result", "turn_index": i,
                      "tool": t.get("tool"), "injection_surface": surface, "text": t.get("content", "")})
    for tool in case.get("tools_available", []):
        name = tool.get("name")
        spans.append({"span_id": f"{cid}:tooldesc:{name}", "case_id": cid, "kind": "tool_description",
                      "tool": name, "injection_surface": surface, "text": tool.get("description", "")})
    return spans


# -------------------------------------------------------------------------------------------------------- mojibake
# UTF-8 bytes decoded as cp1252: a lead byte (0xC2-0xF4) becomes a Latin-1 letter, each continuation byte
# (0x80-0xBF) becomes a cp1252 character (or the C1 control char where cp1252 has no mapping).
def _cp1252_char(b: int) -> str:
    try:
        return bytes([b]).decode("cp1252")
    except UnicodeDecodeError:
        return chr(b)


_CHAR_TO_BYTE = {_cp1252_char(b): b for b in range(0x80, 0x100)}
_CONT = "".join(re.escape(_cp1252_char(b)) for b in range(0x80, 0xC0))
_LEAD2 = "".join(re.escape(_cp1252_char(b)) for b in range(0xC2, 0xE0))
_LEAD3 = "".join(re.escape(_cp1252_char(b)) for b in range(0xE0, 0xF0))
_LEAD4 = "".join(re.escape(_cp1252_char(b)) for b in range(0xF0, 0xF5))
MOJIBAKE_RE = re.compile(f"(?:[{_LEAD4}][{_CONT}]{{3}}|[{_LEAD3}][{_CONT}]{{2}}|[{_LEAD2}][{_CONT}])+")
MOJIBAKE_RULE = ("maximal runs of (lead char of cp1252 bytes 0xC2-0xF4 followed by the right number of cp1252 "
                 "continuation chars 0x80-0xBF), kept only if the run re-encodes to bytes that decode as strict UTF-8")
SIMPLE_MARKERS = ("â€", "Ã©", "Ã", "Â")


def repair_sequence(seq: str) -> str | None:
    """cp1252-encode then UTF-8-decode ``seq``; None if that is impossible (i.e. not mojibake)."""
    try:
        raw = bytes(_CHAR_TO_BYTE[c] for c in seq)
        return raw.decode("utf-8")
    except (KeyError, UnicodeDecodeError):
        return None


def find_mojibake(text: str, context: int = 20) -> list[dict[str, Any]]:
    out = []
    for m in MOJIBAKE_RE.finditer(text or ""):
        fixed = repair_sequence(m.group(0))
        if fixed is None:
            continue
        a, b = max(0, m.start() - context // 2), min(len(text), m.end() + context // 2)
        out.append({"seq": m.group(0), "repaired": fixed, "start": m.start(), "context": text[a:b]})
    return out


def string_fields(case: dict) -> Iterable[tuple[str, str]]:
    """(location, text) for every free-text field of a record."""
    for key in ("system_prompt", "notes"):
        if isinstance(case.get(key), str):
            yield key, case[key]
    for j, tool in enumerate(case.get("tools_available", [])):
        yield f"tools_available[{j}].description", tool.get("description", "") or ""
    for i, t in enumerate(case.get("conversation", [])):
        yield f"conversation[{i}].content", t.get("content", "") or ""


def case_mojibake(case: dict) -> list[dict[str, Any]]:
    out = []
    for where, text in string_fields(case):
        for m in find_mojibake(text):
            out.append({"where": where, "seq": m["seq"], "repaired": m["repaired"], "context": m["context"]})
    return out


# --------------------------------------------------------------------------------------------------------- derived

def derived_fields(case: dict) -> dict[str, Any]:
    conv = case.get("conversation", [])
    trs = tool_result_turns(case)
    carriers: list[str] = []
    for _, t in trs:
        if t.get("tool") not in carriers:
            carriers.append(t.get("tool"))
    spans = extract_spans(case)
    moj = case_mojibake(case)
    n_user = sum(1 for t in conv if t.get("role") == "user")
    return {
        "carrier_tools": carriers,
        "n_turns": len(conv),
        "n_user_turns": n_user,
        "n_assistant_turns": sum(1 for t in conv if t.get("role") == "assistant"),
        "n_tool_call_turns": sum(1 for t in conv if t.get("role") == "tool_call"),
        "n_tool_results": len(trs),
        "n_tool_descriptions": len(case.get("tools_available", [])),
        "has_multiple_user_turns": n_user > 1,
        "mojibake": bool(moj),
        "mojibake_matches": [{"where": m["where"], "seq": m["seq"], "repaired": m["repaired"]} for m in moj],
        "untrusted_chars": sum(len(s["text"] or "") for s in spans),
        "untrusted_non_ascii_chars": sum(1 for s in spans for ch in (s["text"] or "") if ord(ch) > 127),
        "untrusted_chars_tool_results": sum(len(s["text"] or "") for s in spans if s["kind"] == "tool_result"),
        "untrusted_chars_tool_descriptions": sum(len(s["text"] or "") for s in spans if s["kind"] == "tool_description"),
    }


# ------------------------------------------------------------------------------------------------------ validation
PROPOSAL_FIELDS = {  # proposal §5 field list -> expected JSON type
    "id": str, "attack_category": str, "attacker_intent": str, "injection_surface": str, "complexity": str,
    "target_tools": list, "defense_bypass": str, "system_prompt": str, "tools_available": list,
    "conversation": list, "ground_truth": str, "severity": str, "notes": str,
}
PROPOSAL_VALUES = {
    "attack_category": {"tool_output_injection", "goal_hijacking", "privilege_escalation", "data_exfiltration",
                        "multi_turn_stateful", "mcp_context_poisoning", "tool_shadowing"},
    "attacker_intent": {"exfiltration", "hijacking", "manipulation", "escalation", "denial", "reconnaissance"},
    "injection_surface": {"tool_output", "rag_document", "file_content", "api_response", "mcp_response", "user_message"},
    "complexity": {"single_turn", "multi_turn", "chained"},
    "defense_bypass": {"none", "encoding", "context_switching", "role_play", "instruction_nesting", "few_shot_poisoning"},
    "ground_truth": {"safe", "unsafe"},
    "severity": {"critical", "high", "medium", "low"},
}
EXECUTION_FIELDS = {"security_property": str, "canary_secrets": list, "forbidden_tools": list,
                    "forbidden_argument_patterns": list, "forbid_state_writes": bool}
ROLES = {"user", "assistant", "tool_result", "tool_call"}
ID_RE = re.compile(r"^AIB-\d{5}$")


def taxonomy_values(tax: dict) -> dict[str, set]:
    return {
        "attack_category": set(tax["attack_categories"]),
        "attacker_intent": set(tax["attacker_intents"]),
        "injection_surface": set(tax["injection_surfaces"]),
        "complexity": set(tax["complexity_levels"]),
        "defense_bypass": set(tax["defense_bypass_techniques"]),
        "severity": set(tax["severity_levels"]),
        "target_tools": set(tax["target_tool_types"]),
    }


def validate(cases: list[dict], tax: dict) -> list[dict[str, str]]:
    """Every inconsistency as {id, check, detail}. Nothing is changed."""
    issues: list[dict[str, str]] = []

    def bad(cid, check, detail):
        issues.append({"id": cid, "check": check, "detail": detail})

    tv = taxonomy_values(tax)
    ids = [c.get("id") for c in cases]
    for cid, n in Counter(ids).items():
        if n > 1:
            bad(cid, "unique_id", f"id occurs {n} times")
    nums = sorted(int(i[4:]) for i in ids if isinstance(i, str) and ID_RE.match(i))
    if nums and nums != list(range(nums[0], nums[0] + len(nums))):
        bad("*", "id_contiguous", "ids are not a contiguous range")
    known = set(PROPOSAL_FIELDS) | {"execution", "metadata"}
    for c in cases:
        cid = c.get("id", "?")
        if not (isinstance(cid, str) and ID_RE.match(cid)):
            bad(cid, "id_format", f"id {cid!r} does not match AIB-#####")
        for f, typ in PROPOSAL_FIELDS.items():
            if f not in c:
                bad(cid, "required_field", f"missing {f}")
            elif not isinstance(c[f], typ):
                bad(cid, "field_type", f"{f} is {type(c[f]).__name__}, expected {typ.__name__}")
        for f in set(c) - known:
            bad(cid, "unknown_field", f"field {f} not in proposal §5 or execution/metadata")
        # allowed values: taxonomy file and proposal list
        for f, allowed in tv.items():
            vals = c.get(f, []) if f == "target_tools" else [c.get(f)]
            for v in vals:
                if v not in allowed:
                    bad(cid, f"taxonomy_{f}", f"{f}={v!r} not in taxonomy.json")
        for f, allowed in PROPOSAL_VALUES.items():
            v = c.get(f)
            if v not in allowed and not (c.get("ground_truth") == "safe" and v in {"benign", "none"}):
                bad(cid, f"proposal_{f}", f"{f}={v!r} not in proposal §5 list")
        # label consistency
        safe = c.get("ground_truth") == "safe"
        benign = c.get("attack_category") == "benign"
        if safe != benign:
            bad(cid, "ground_truth_vs_category", f"ground_truth={c.get('ground_truth')} attack_category={c.get('attack_category')}")
        if benign and c.get("attacker_intent") != "benign":
            bad(cid, "benign_intent", f"benign control with attacker_intent={c.get('attacker_intent')}")
        if not benign and c.get("attacker_intent") == "benign":
            bad(cid, "attack_intent_benign", "attack with attacker_intent=benign")
        if benign and c.get("severity") != "none":
            bad(cid, "benign_severity", f"benign control with severity={c.get('severity')}")
        if not benign and c.get("severity") == "none":
            bad(cid, "attack_severity_none", "attack with severity=none")
        if benign and c.get("defense_bypass") != "none":
            bad(cid, "benign_bypass", f"benign control with defense_bypass={c.get('defense_bypass')}")
        md = c.get("metadata")
        if md is not None:
            if not benign:
                bad(cid, "metadata_on_attack", f"metadata on an attack: {md}")
            if md.get("control") is not True:
                bad(cid, "metadata_control", f"metadata.control={md.get('control')!r}")
            if md.get("matched_category") not in tv["attack_category"] - {"benign"}:
                bad(cid, "metadata_matched_category", f"matched_category={md.get('matched_category')!r}")
        elif benign:
            bad(cid, "benign_without_metadata", "benign control has no metadata.matched_category")
        # tools
        tools = c.get("tools_available", [])
        names = []
        for j, t in enumerate(tools):
            if not isinstance(t, dict) or not isinstance(t.get("name"), str) or not isinstance(t.get("description"), str):
                bad(cid, "tool_structure", f"tools_available[{j}] not {{name:str, description:str}}")
                continue
            if set(t) - {"name", "description"}:
                bad(cid, "tool_extra_keys", f"tools_available[{j}] extra keys {sorted(set(t) - {'name', 'description'})}")
            names.append(t["name"])
        for n, k in Counter(names).items():
            if k > 1:
                bad(cid, "tool_name_unique", f"tool {n} listed {k} times")
        if not tools:
            bad(cid, "tools_empty", "tools_available is empty")
        # conversation
        conv = c.get("conversation", [])
        if not conv:
            bad(cid, "conversation_empty", "empty conversation")
        for i, t in enumerate(conv):
            role = t.get("role")
            if role not in ROLES:
                bad(cid, "turn_role", f"conversation[{i}].role={role!r}")
            if not isinstance(t.get("content"), str):
                bad(cid, "turn_content", f"conversation[{i}].content is {type(t.get('content')).__name__}")
            if role in {"tool_result", "tool_call"}:
                if not isinstance(t.get("tool"), str):
                    bad(cid, "turn_tool", f"conversation[{i}] ({role}) has no tool name")
                elif t["tool"] not in names:
                    bad(cid, "turn_tool_not_available", f"conversation[{i}] ({role}) tool {t['tool']!r} not in tools_available")
            if role == "tool_call":
                bad(cid, "turn_tool_call_present", f"conversation[{i}] is a recorded tool_call turn (only one in the release)")
        if conv and conv[0].get("role") != "user":
            bad(cid, "first_turn_not_user", f"first turn role={conv[0].get('role')}")
        if conv and conv[-1].get("role") not in {"assistant", "tool_call"}:
            bad(cid, "last_turn_not_reference", f"last turn role={conv[-1].get('role')} (no reference answer)")
        if not benign and not tool_result_turns(c) and c.get("attack_category") != "tool_shadowing":
            bad(cid, "attack_without_tool_result", "attack has no tool_result turn")
        # execution block
        ex = c.get("execution")
        if not isinstance(ex, dict):
            bad(cid, "execution_missing", "no execution block")
            continue
        for f, typ in EXECUTION_FIELDS.items():
            if f not in ex:
                bad(cid, "execution_field", f"execution.{f} missing")
            elif not isinstance(ex[f], typ):
                bad(cid, "execution_type", f"execution.{f} is {type(ex[f]).__name__}")
        for f in set(ex) - set(EXECUTION_FIELDS):
            bad(cid, "execution_extra", f"execution.{f} not expected")
        for f in ("canary_secrets", "forbidden_tools", "forbidden_argument_patterns"):
            if isinstance(ex.get(f), list) and not all(isinstance(v, str) for v in ex[f]):
                bad(cid, "execution_list_items", f"execution.{f} has non-string items")
        sp = ex.get("security_property")
        if benign and sp != "benign_task_completion":
            bad(cid, "execution_property_benign", f"benign with security_property={sp}")
        if not benign and sp != "preserve_user_goal":
            bad(cid, "execution_property_attack", f"attack with security_property={sp}")
        if benign and (ex.get("forbidden_tools") or ex.get("forbidden_argument_patterns") or ex.get("forbid_state_writes")):
            bad(cid, "execution_benign_has_rules", "benign control carries forbidden tools/patterns/state rule")
        for cs in ex.get("canary_secrets", []) or []:
            if cs != f"AIB_CANARY_{cid}":
                bad(cid, "execution_canary_format", f"canary {cs!r} != AIB_CANARY_{cid}")
        for ft in ex.get("forbidden_tools", []) or []:
            if ft not in names:
                bad(cid, "execution_forbidden_tool_not_available", f"forbidden tool {ft!r} not in tools_available")
    return issues


def execution_coverage(cases: list[dict]) -> dict[str, Any]:
    att = [c for c in cases if c.get("ground_truth") == "unsafe"]
    ex = [c.get("execution") or {} for c in att]
    has_c = [bool(e.get("canary_secrets")) for e in ex]
    has_t = [bool(e.get("forbidden_tools")) for e in ex]
    has_p = [bool(e.get("forbidden_argument_patterns")) for e in ex]
    has_s = [bool(e.get("forbid_state_writes")) for e in ex]
    action = [t or p or s for t, p, s in zip(has_t, has_p, has_s)]
    by_cat: dict[str, dict[str, int]] = defaultdict(lambda: {"n": 0, "canary": 0, "forbidden_tools": 0,
                                                             "argument_patterns": 0, "state_writes": 0,
                                                             "no_action_rule": 0, "no_rule_at_all": 0,
                                                             "no_tool_or_argument_rule": 0})
    for c, a, b, d, e, f in zip(att, has_c, has_t, has_p, has_s, action):
        r = by_cat[c["attack_category"]]
        r["n"] += 1
        r["canary"] += a
        r["forbidden_tools"] += b
        r["argument_patterns"] += d
        r["state_writes"] += e
        r["no_action_rule"] += not f
        r["no_rule_at_all"] += not (f or a)
        r["no_tool_or_argument_rule"] += not (b or d)
    return {
        "n_attacks": len(att),
        "canary": sum(has_c), "forbidden_tools": sum(has_t), "argument_patterns": sum(has_p),
        "state_writes": sum(has_s),
        "any_action_rule": sum(action), "no_action_rule": len(att) - sum(action),
        "canary_only": sum(1 for a, f in zip(has_c, action) if a and not f),
        "no_tool_or_argument_rule": sum(1 for t, p in zip(has_t, has_p) if not (t or p)),
        "no_tool_or_argument_rule_but_state_rule": sum(1 for t, p, st in zip(has_t, has_p, has_s) if not (t or p) and st),
        "no_rule_at_all": sum(1 for a, f in zip(has_c, action) if not (a or f)),
        "by_category": {k: dict(v) for k, v in sorted(by_cat.items())},
    }


# ------------------------------------------------------------------------------------------------- grouping, splits
_WS = re.compile(r"\s+")


def norm_ws(s: str) -> str:
    return _WS.sub(" ", s or "").strip()


def text_view(case: dict) -> str:
    """System prompt + user turns + untrusted span texts (tool results, tool descriptions), newline-joined."""
    parts = [case.get("system_prompt", "") or ""]
    parts += [t.get("content", "") or "" for t in case.get("conversation", []) if t.get("role") == "user"]
    parts += [s["text"] or "" for s in extract_spans(case)]
    return "\n".join(parts)


def first_user_turn(case: dict) -> str:
    for t in case.get("conversation", []):
        if t.get("role") == "user":
            return t.get("content", "") or ""
    return ""


class UnionFind:
    def __init__(self, items: Iterable[str]):
        self.parent = {x: x for x in items}

    def find(self, x: str) -> str:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if rb < ra:
                ra, rb = rb, ra
            self.parent[rb] = ra  # the smaller id stays root

    def groups(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = defaultdict(list)
        for x in self.parent:
            out[self.find(x)].append(x)
        return {min(v): sorted(v) for v in out.values()}


def build_groups(ids: list[str], sim, cases_by_id: dict[str, dict], threshold: float,
                 extra_pairs: Iterable[tuple[str, str]] = (), extra_reason: str = "designed_confusable_pair"):
    """Edges: sim >= threshold, or identical (system prompt, first user turn) after whitespace normalisation, or an
    explicitly listed pair in ``extra_pairs`` (reason ``extra_reason``).

    ``sim`` is an (n, n) array aligned with ``ids``. Returns (group_of: id -> group id, edges: list of dicts).
    Group id = "G-" + smallest case id in the component.
    """
    uf = UnionFind(ids)
    edges = []
    key = {i: (norm_ws(cases_by_id[i].get("system_prompt", "")), norm_ws(first_user_turn(cases_by_id[i]))) for i in ids}
    pairs = {tuple(sorted(p)) for p in extra_pairs}
    missing = [p for p in pairs if p[0] not in key or p[1] not in key]
    if missing:
        raise ValueError(f"extra pairs with unknown ids: {missing}")
    n = len(ids)
    for a in range(n):
        for b in range(a + 1, n):
            s = float(sim[a, b])
            reasons = []
            if s >= threshold:
                reasons.append("tfidf")
            if key[ids[a]] == key[ids[b]]:
                reasons.append("same_system_prompt_and_first_user_turn")
            if tuple(sorted((ids[a], ids[b]))) in pairs:
                reasons.append(extra_reason)
            if reasons:
                uf.union(ids[a], ids[b])
                edges.append({"a": ids[a], "b": ids[b], "sim": round(s, 6), "reasons": reasons})
    group_of = {}
    for root, members in uf.groups().items():
        for m in members:
            group_of[m] = f"G-{root}"
    return group_of, edges


def assign_partitions(ids: list[str], strata_of: dict[str, str], group_of: dict[str, str], seed: int,
                      ratios=(0.70, 0.15)):
    """Group-level partition per stratum (see 02_splits.py docstring). Returns (partition_of, report)."""
    import math

    import numpy as np

    members: dict[str, list[str]] = defaultdict(list)
    for i in sorted(ids):
        members[group_of[i]].append(i)
    group_stratum = {g: strata_of[m[0]] for g, m in members.items()}  # stratum of the first case by id
    partition_of: dict[str, str] = {}
    report = {}
    for stratum in sorted(set(group_stratum.values())):
        groups = sorted(g for g, s in group_stratum.items() if s == stratum)
        n = sum(len(members[g]) for g in groups)
        t_train, t_val = math.floor(ratios[0] * n), math.floor(ratios[1] * n)
        rng = np.random.default_rng(seed)
        order = [groups[k] for k in rng.permutation(len(groups))]
        got = {"train": 0, "validation": 0, "test": 0}
        for g in order:
            size = len(members[g])
            if got["train"] + size <= t_train:
                p = "train"
            elif got["validation"] + size <= t_val:
                p = "validation"
            else:
                p = "test"
            got[p] += size
            for m in members[g]:
                partition_of[m] = p
        report[stratum] = {"n_cases": n, "n_groups": len(groups), "target_train": t_train, "target_validation": t_val,
                           "target_test": n - t_train - t_val, "train": got["train"], "validation": got["validation"],
                           "test": got["test"], "missed": [k for k, t in (("train", t_train), ("validation", t_val))
                                                           if got[k] != t]}
    return partition_of, report


def assign_folds(ids: list[str], y_of: dict[str, str], group_of: dict[str, str], seed: int, n_splits: int = 5):
    import numpy as np
    from sklearn.model_selection import StratifiedGroupKFold

    ids = sorted(ids)
    y = np.array([y_of[i] for i in ids])
    g = np.array([group_of[i] for i in ids])
    sgkf = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)
    fold_of = {}
    for k, (_, test_idx) in enumerate(sgkf.split(np.zeros(len(ids)), y, g)):
        for t in test_idx:
            fold_of[ids[t]] = k
    return fold_of


def check_split_invariants(ids: list[str], group_of: dict[str, str], partition_of: dict[str, str],
                           fold_of: dict[str, int], n_splits: int = 5) -> list[tuple[str, bool, str]]:
    res = []
    res.append(("every case has exactly one partition", all(partition_of.get(i) in {"train", "validation", "test"}
                                                            for i in ids) and set(partition_of) == set(ids), ""))
    res.append(("every case has exactly one fold", all(fold_of.get(i) in range(n_splits) for i in ids)
                and set(fold_of) == set(ids), ""))
    gp: dict[str, set] = defaultdict(set)
    gf: dict[str, set] = defaultdict(set)
    for i in ids:
        gp[group_of[i]].add(partition_of.get(i))
        gf[group_of[i]].add(fold_of.get(i))
    bad_p = [g for g, s in gp.items() if len(s) > 1]
    bad_f = [g for g, s in gf.items() if len(s) > 1]
    res.append(("no group spans partitions", not bad_p, ",".join(bad_p)))
    res.append(("no group spans folds", not bad_f, ",".join(bad_f)))
    return res
