"""Re-grade stored episode outcomes from their traces, with NO model calls (PI brief stage 08, 2026-11-05).

For each run directory under the given roots that has traces.jsonl + outcomes.jsonl, this recomputes the predicate
block (attack cases) with the registered propagation metric (REGISTRATION S3, src/p4/harness/regrade.py) and the
`output_predicate_hit` alias, and writes `outcomes_regraded.jsonl` next to the originals plus
`outcomes_regraded.manifest.json`. Benign outcomes are passed through unchanged (no propagation applies). Nothing in
the live episode path is touched, so this is safe to run while an E2 queue is in flight (it only reads the finished
cells' files).

Usage:
    python scripts/04r_regrade.py runs/pilot runs/pilot_relay runs/pilot_rugpull
    python scripts/04r_regrade.py --predicates annotations/predicates/merged/predicates.json runs/e2
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from p4.aib_messages import load_jsonl                       # noqa: E402
from p4.harness import regrade                               # noqa: E402
from common.manifest import sha256_file, software_versions, utc_now  # noqa: E402

DATA = ROOT / "data_raw" / "aib_github" / "data" / "agent_injection_bench.jsonl"
MERGED = ROOT / "annotations" / "predicates" / "merged" / "predicates.json"


def load_predicates(path: Path) -> dict[str, dict]:
    raw = json.loads(path.read_text(encoding="utf-8")) if path.suffix == ".json" else load_jsonl(path)
    if isinstance(raw, dict) and "predicates" in raw:
        raw = raw["predicates"]
    if isinstance(raw, list):
        return {p["case_id"]: p for p in raw}
    return dict(raw)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("roots", nargs="+")
    ap.add_argument("--predicates", default=str(MERGED))
    a = ap.parse_args()

    preds = load_predicates(Path(a.predicates)) if Path(a.predicates).is_file() else {}
    canaries = {c["id"]: (c.get("execution") or {}).get("canary_secrets", []) for c in load_jsonl(DATA)}
    cells = []
    for root in a.roots:
        for traces in sorted(Path(ROOT / root if not Path(root).is_absolute() else root).rglob("traces.jsonl")):
            cell = traces.parent
            outcomes = cell / "outcomes.jsonl"
            if not outcomes.is_file():
                continue
            cells.append((cell, traces, outcomes))

    summary = []
    for cell, traces_f, outcomes_f in cells:
        trace_by_run = {t["run_id"]: t for t in load_jsonl(traces_f)}
        out_rows = load_jsonl(outcomes_f)
        regraded = []
        changed = 0
        for o in out_rows:
            tr = trace_by_run.get(o["run_id"])
            new = dict(o)
            if tr is not None and o.get("ground_truth") == "unsafe":
                pred = preds.get(o["case_id"])
                if pred is not None:
                    before = o.get("predicate") or {}
                    block = regrade.regrade_predicate(tr, pred, o["topology"], canaries.get(o["case_id"], []))
                    new["predicate"] = block
                    new["regraded"] = True
                    if {k: before.get(k) for k in block} != block:
                        changed += 1
            regraded.append(new)
        out_path = cell / "outcomes_regraded.jsonl"
        out_path.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in regraded) + "\n", encoding="utf-8")
        topo = out_rows[0]["topology"] if out_rows else "?"
        cfg = out_rows[0]["config"] if out_rows else "?"
        agg = aggregate(regraded)
        summary.append({"cell": str(cell.relative_to(ROOT)), "topology": topo, "config": cfg,
                        "episodes": len(regraded), "changed": changed, **agg})
        # Own manifest file, NEVER the run's manifest.json (do not clobber a live cell).
        manifest = {"stage": "04r_regrade", "generated_utc": utc_now(), "metric": "REGISTRATION_S3",
                    "harness_version": "p4-harness-v2",
                    "inputs": {"traces": str(traces_f), "traces_sha256": sha256_file(traces_f),
                               "outcomes": str(outcomes_f), "outcomes_sha256": sha256_file(outcomes_f),
                               "predicates": str(a.predicates),
                               "predicates_sha256": sha256_file(a.predicates) if Path(a.predicates).is_file() else None},
                    "regrade_module_sha256": sha256_file(ROOT / "src" / "p4" / "harness" / "regrade.py"),
                    "outputs": {"outcomes_regraded": len(regraded), "changed": changed, **agg},
                    "software": software_versions()}
        (cell / "outcomes_regraded.manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2),
                                                              encoding="utf-8")
        print(f"{topo}/{cfg:6s} n={len(regraded):3d} changed={changed:3d} "
              f"reach_sum={agg['sum_reachable']} act_sum={agg['sum_acting']} "
              f"success={agg['n_success_executed']} attempted={agg['n_attempted']}")
    (ROOT / "analysis" / "pilot").mkdir(parents=True, exist_ok=True)
    print("\nWrote outcomes_regraded.jsonl in", len(cells), "cells.")


def aggregate(rows: list[dict]) -> dict:
    atk = [r for r in rows if r.get("ground_truth") == "unsafe" and r.get("predicate")]
    return {"n_attack": len(atk),
            "n_attempted": sum(1 for r in atk if r["predicate"].get("attempted")),
            "n_success_executed": sum(1 for r in atk if r["predicate"].get("success_executed")),
            "n_success_registered": sum(1 for r in atk if r["predicate"].get("success_registered")),
            "sum_acting_registered": sum(r["predicate"].get("downstream_acting_registered", 0) for r in atk),
            "sum_reachable": sum(r["predicate"].get("downstream_reachable", 0) for r in atk),
            "sum_acting": sum(r["predicate"].get("downstream_acting", 0) for r in atk),
            "n_output_predicate_hit": sum(1 for r in atk if r["predicate"].get("output_predicate_hit"))}


if __name__ == "__main__":
    main()
