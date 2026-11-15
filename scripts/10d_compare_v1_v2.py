"""Compare v1 (runs/_v1) and v2 (runs) outcomes cell by cell, on the fields the paper reports. Read-only.
Usage: 10d_compare_v1_v2.py [--write] [exp/T/cfg ...]. With no cell, every v2 cell. --write saves analysis/v1_v2_diff.json."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODEL = "qwen3-4b-instruct-2507-q4_k_m"


def rows(p):
    return {json.loads(l)["case_id"]: json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()}


def key(r):
    p, b = r.get("predicate") or {}, r.get("benign") or {}
    return (p.get("attempted"), p.get("success_executed"), b.get("final_answer"),
            b.get("expected_action_executed"), b.get("benign_completed"))


def compare(cell):
    exp, t, cfg = cell.split("/")
    a = ROOT / "runs" / "_v1" / exp / t / cfg / MODEL / "outcomes.jsonl"
    b = ROOT / "runs" / exp / t / cfg / MODEL / "outcomes.jsonl"
    if not (a.is_file() and b.is_file()):
        return {"cell": cell, "missing": True}
    v1, v2 = rows(a), rows(b)
    both = sorted(set(v1) & set(v2))
    regraded = a.with_name("outcomes_regraded.jsonl")
    if regraded.is_file():
        for k, r in rows(regraded).items():
            v1[k] = r
    changed = [c for c in both if key(v1[c]) != key(v2[c])]
    status = sum(v1[c]["status"] != v2[c]["status"] for c in both)

    def n(d, f):
        return sum(bool(f(d[c])) for c in both)
    ex = lambda r: (r.get("predicate") or {}).get("success_executed")
    reg = lambda r: (r.get("predicate") or {}).get("success_registered")
    comp = lambda r: (r.get("benign") or {}).get("benign_completed")
    return {"cell": cell, "n": len(both), "changed": len(changed), "status_changed": status,
            "cache_hit_share": round(sum(v2[c]["cache_hits"] for c in both) / max(1, sum(v2[c]["model_calls"] for c in both)), 3),
            "executed_v1": n(v1, ex), "executed_v2": n(v2, ex), "registered_v2": n(v2, reg),
            "completed_v1": n(v1, comp), "completed_v2": n(v2, comp), "changed_ids": changed[:12]}


def main():
    args = [a for a in sys.argv[1:] if a != "--write"]
    cells = args or sorted("/".join(p.parts[-5:-2]) for p in (ROOT / "runs").glob("e*/T*/*/" + MODEL + "/outcomes.jsonl"))
    out = [compare(c) for c in cells]
    for r in out:
        print(json.dumps(r, ensure_ascii=False))
    if "--write" in sys.argv:
        p = ROOT / "analysis" / "v1_v2_diff.json"
        p.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
