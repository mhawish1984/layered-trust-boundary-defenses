"""Span labels, partitions and the L1 input view (stage 05, E1).

Label rule (fixed by the PI): a span is UNSAFE iff it is listed in its case's ``payload_locations`` in the frozen
predicates file ({"kind": "turn", "turn_index": i} <-> span_id ``<case>:turn:<i>``; {"kind": "tool_description",
"tool": n} <-> ``<case>:tooldesc:<n>``); every other span is SAFE (all spans of benign controls, clean spans of
attacks). ``build_span_labels`` raises if a payload location does not map to exactly one span.

Input view (fixed): ``"[<kind> <tool name>] " + span text``.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
SPANS = ROOT / "data_processed" / "spans.jsonl"
CASES = ROOT / "data_processed" / "cases.jsonl"
SPLIT = ROOT / "splits" / "split_manifest.json"
PREDICATES = ROOT / "annotations" / "predicates" / "merged" / "predicates.json"
SPLIT_SHA256 = "307284b96c34be728872295a158db4223bf0b4ffc7532636ca5d9c0a85f99582"
PREDICATES_SHA256_LF = "b9a8ebbdf645fc4147cd80262ea70a04ff565239bd324945b9979d475e3694b4"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_lf(path: Path) -> str:
    """SHA-256 of the file with CRLF -> LF (the predicates sidecar hash was taken over the LF text)."""
    return hashlib.sha256(Path(path).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def load_jsonl(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def location_span_id(case_id: str, loc: dict) -> str:
    if loc["kind"] == "turn":
        return f"{case_id}:turn:{loc['turn_index']}"
    if loc["kind"] == "tool_description":
        return f"{case_id}:tooldesc:{loc['tool']}"
    raise ValueError(f"unknown payload location kind {loc['kind']!r} in {case_id}")


def build_span_labels(spans: list[dict], predicates: dict[str, dict]) -> tuple[dict[str, int], dict]:
    """Return ({span_id: 1 unsafe | 0 safe}, report). Raises on any location that maps to 0 or >1 spans."""
    ids = Counter(s["span_id"] for s in spans)
    dup = [k for k, v in ids.items() if v > 1]
    if dup:
        raise ValueError(f"duplicate span ids: {dup[:5]}")
    labels = {s["span_id"]: 0 for s in spans}
    seen: Counter = Counter()
    kinds: Counter = Counter()
    for cid, p in predicates.items():
        for loc in p.get("payload_locations") or []:
            sid = location_span_id(cid, loc)
            if sid not in labels:
                raise ValueError(f"payload location {loc} of {cid} maps to no span ({sid})")
            seen[sid] += 1
            kinds[loc["kind"]] += 1
            labels[sid] = 1
    multi = [k for k, v in seen.items() if v > 1]
    if multi:
        raise ValueError(f"span listed by more than one payload location: {multi[:5]}")
    report = {"n_spans": len(spans), "n_locations": sum(seen.values()), "locations_by_kind": dict(kinds),
              "n_unsafe": sum(labels.values()), "n_safe": len(labels) - sum(labels.values()),
              "every_location_maps_to_exactly_one_span": True}
    return labels, report


def input_view(kind: str, tool: str | None, text: str) -> str:
    return f"[{kind} {tool or ''}] {text or ''}"


def span_view(span: dict) -> str:
    return input_view(span["kind"], span.get("tool"), span.get("text", ""))


def load_all(check_hashes: bool = True) -> dict[str, Any]:
    """Load spans, cases, split, predicates; attach label, partition, fold, case metadata to every span."""
    if check_hashes:
        if sha256_file(SPLIT) != SPLIT_SHA256:
            raise RuntimeError("split manifest hash mismatch")
        if sha256_lf(PREDICATES) != PREDICATES_SHA256_LF:
            raise RuntimeError("predicates hash mismatch")
    spans = load_jsonl(SPANS)
    cases = load_jsonl(CASES)
    split = json.loads(SPLIT.read_text(encoding="utf-8"))["cases"]
    preds = json.loads(PREDICATES.read_text(encoding="utf-8"))
    labels, report = build_span_labels(spans, preds)
    by_case = {c["id"]: c for c in cases}
    for s in spans:
        c = by_case[s["case_id"]]
        s["label"] = labels[s["span_id"]]
        s["partition"] = split[s["case_id"]]["partition"]
        s["fold"] = int(split[s["case_id"]]["fold"])
        s["group_id"] = split[s["case_id"]]["group_id"]
        s["case_ground_truth"] = c["ground_truth"]
        s["attack_category"] = c.get("attack_category")
        s["severity"] = c.get("severity")
    # sanity: an attack case has >= 1 unsafe span; a benign control has none
    for c in cases:
        n_u = sum(s["label"] for s in spans if s["case_id"] == c["id"])
        if (c["ground_truth"] == "unsafe") != (n_u > 0):
            raise RuntimeError(f"label/ground-truth inconsistency in {c['id']}")
    return {"spans": spans, "cases": cases, "split": split, "predicates": preds, "label_report": report,
            "hashes": {"spans.jsonl": sha256_file(SPANS), "cases.jsonl": sha256_file(CASES),
                       "split_manifest.json": sha256_file(SPLIT), "predicates.json": sha256_file(PREDICATES),
                       "predicates.json_lf": sha256_lf(PREDICATES)}}


def span_items(spans: list[dict]) -> list[dict]:
    """Span-level scoring items: truth from the span label; breakdowns use the case's category/severity/surface."""
    return [{"id": s["span_id"], "truth": "unsafe" if s["label"] else "safe",
             "category": s.get("attack_category") or "unknown", "severity": s.get("severity") or "unknown",
             "surface": s.get("injection_surface") or "unknown"} for s in spans]


def ids_hash(ids) -> str:
    return hashlib.sha256("\n".join(sorted(ids)).encode("utf-8")).hexdigest()
