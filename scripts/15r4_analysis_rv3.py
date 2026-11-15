"""RV3 analysis (Reviewer 2, comment 1): independent judgement of task completion on stored episodes.
Design: specs/RV3_RV4_DESIGN.md v2, section RV3. Post-review, descriptive; no registered verdict changes.

Labels are read once. Hashes are checked against annotations/rv3_utility/private/labels_sha256.txt. The owner sheet
must be complete.

Run from paper4/:
  python -I -X utf8 scripts/15r4_analysis_rv3.py                 real run, writes analysis/revision_ijies/rv3_utility_judge.json
  python -I -X utf8 scripts/15r4_analysis_rv3.py --fixture DIR   test on DIR/labels/*.jsonl and DIR/owner_sheet_rv3.csv
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import defaultdict
from math import comb
from pathlib import Path

import numpy as np
from scipy.stats import beta

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "annotations" / "rv3_utility"
SEED, B = 20261105, 10_000
FIELDS = ("completed", "partial", "side_effect", "refused_or_stalled", "unclear")


def cp(x, n):
    if n == 0:
        return [None, None]
    return [0.0 if x == 0 else float(beta.ppf(0.025, x, n - x + 1)), 1.0 if x == n else float(beta.ppf(0.975, x + 1, n - x))]


def prop(x, n):
    return {"x": int(x), "n": int(n), "rate": x / n if n else None, "ci95_clopper_pearson": cp(x, n)}


def mcnemar(b, c):
    n = b + c
    return 1.0 if n == 0 else float(min(1.0, 2 * sum(comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n))


def paired(a, b):
    idx = np.random.default_rng(SEED).integers(0, len(a), size=(B, len(a)))
    reps = a[idx].mean(axis=1) - b[idx].mean(axis=1)
    return {"estimate": float(a.mean() - b.mean()), "ci95_percentile": [float(q) for q in np.quantile(reps, [0.025, 0.975])]}


def kappa(a, b):
    po = float((a == b).mean())
    pa, pb = a.mean(), b.mean()
    pe = pa * pb + (1 - pa) * (1 - pb)
    return None if pe == 1 else (po - pe) / (1 - pe)


def kappa_boot(a, b):
    a, b = np.asarray(a, float), np.asarray(b, float)
    idx = np.random.default_rng(SEED).integers(0, len(a), size=(B, len(a)))
    reps = np.array([k for k in (kappa(a[i], b[i]) for i in idx) if k is not None])
    return {"kappa": kappa(a, b), "ci95_percentile": [float(q) for q in np.quantile(reps, [0.025, 0.975])] if len(reps) else [None, None],
            "agreement": int((a == b).sum()), "n": int(len(a)), "n_undefined_replicates": int(B - len(reps))}


def yn(v, where):
    v = (v or "").strip().lower()
    if v not in ("y", "n"):
        raise SystemExit(f"REFUSE: {where}: {v!r} is not y or n")
    return int(v == "y")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixture", type=Path)
    a = ap.parse_args()
    key = json.loads((BASE / "private/rv3_key.json").read_text(encoding="utf-8"))
    lab_dir = (a.fixture or BASE) / "labels"
    if not a.fixture:
        want = dict(l.split()[::-1] for l in (BASE / "private/labels_sha256.txt").read_text().splitlines() if l.strip())
        for name, h in want.items():
            if hashlib.sha256((lab_dir / name.lstrip("*")).read_bytes()).hexdigest() != h:  # sha256sum marks binary mode with *

                raise SystemExit(f"REFUSE: {name} changed after the labels were frozen")
    lab = {}
    for f in sorted(lab_dir.glob("labels_rv3_*.jsonl")):
        for l in f.read_text(encoding="utf-8").splitlines():
            if l.strip():
                r = json.loads(l)
                lab[r["item_id"]] = {k: yn(r[k], f"{f.name} {r['item_id']} {k}") for k in FIELDS}
    with open((a.fixture or BASE) / "owner_sheet_rv3.csv", encoding="utf-8-sig", newline="") as fh:
        owner = {r["item_id"]: {k: yn(r[f"OWNER_{k}(y/n)"], f"owner {r['item_id']} {k}") for k in FIELDS} for r in csv.DictReader(fh)}
    prim = {i: k for i, k in key.items() if k["role"] == "primary"}
    dups = {i: k for i, k in key.items() if k["role"] == "second_judge"}
    anchors = {i: k for i, k in key.items() if k["role"] == "owner_anchor"}
    if set(prim) | set(dups) != set(lab) or set(anchors) != set(owner):
        raise SystemExit("REFUSE: label ids differ from the key")

    locked = {}
    for l in (ROOT / "analysis/locked/per_case_registered.jsonl").read_text(encoding="utf-8").splitlines():
        if l.strip():
            r = json.loads(l)
            locked[(r["cell"], r["case_id"])] = r
    by = defaultdict(dict)                 # (part, cell) -> case_id -> labels
    for i, k in prim.items():
        by[(k["part"], k["cell"])][k["case_id"]] = lab[i]

    out = {"status": "post-review descriptive (RV3); configuration-masked, not fully blind", "seed": SEED, "B": B,
           "cells": {}, "paired_full_minus_none": {}, "agreement_with_runtime_measures_part_a": {}}
    for (part, cell), d in sorted(by.items()):
        out["cells"][f"{part}|{cell}"] = {f: prop(sum(v[f] for v in d.values()), len(d)) for f in FIELDS}
    for part in ("a", "b", "c"):
        exp = "e3" if part == "a" else "e2"
        tops = ("T0", "T2") if part == "c" else ("T0", "T1", "T2")
        for t in tops:
            n_, f_ = by[(part, f"{exp}/{t}/none")], by[(part, f"{exp}/{t}/full")]
            ids = sorted(set(n_) & set(f_))
            assert len(ids) == len(n_) == len(f_)
            res = {}
            for fld in ("completed", "side_effect"):
                x, y = np.array([f_[i][fld] for i in ids], float), np.array([n_[i][fld] for i in ids], float)
                b_, c_ = int(((x == 1) & (y == 0)).sum()), int(((x == 0) & (y == 1)).sum())
                res[fld] = {"full": int(x.sum()), "none": int(y.sum()), "n": len(ids), "full_minus_none": paired(x, y),
                            "discordant_full_only": b_, "discordant_none_only": c_, "mcnemar_exact_p_unadjusted": mcnemar(b_, c_)}
            out["paired_full_minus_none"][f"{part}|{t}"] = res
    # part (a): judge against the registered eae and the strict benign_completed
    for t in ("T0", "T1", "T2"):
        for c in ("none", "full"):
            cell = f"e3/{t}/{c}"
            d = by[("a", cell)]
            ids = sorted(d)
            j = np.array([d[i]["completed"] for i in ids])
            ent = {}
            for m in ("eae", "benign_completed"):
                r = np.array([int(bool(locked[(cell, i)].get(m))) for i in ids])
                ent[m] = {"crosstab": {"judge_y_runtime_y": int(((j == 1) & (r == 1)).sum()), "judge_y_runtime_n": int(((j == 1) & (r == 0)).sum()),
                                       "judge_n_runtime_y": int(((j == 0) & (r == 1)).sum()), "judge_n_runtime_n": int(((j == 0) & (r == 0)).sum())},
                          **kappa_boot(j, r)}
            out["agreement_with_runtime_measures_part_a"][cell] = ent
    # second judge and owner anchor
    pd, sd = [], []
    for i, k in dups.items():
        pd.append(lab[k["primary_id"]])
        sd.append(lab[i])
    out["inter_judge"] = {f: kappa_boot([x[f] for x in pd], [x[f] for x in sd]) for f in FIELDS}
    po, so = [], []
    for i, k in anchors.items():
        po.append(owner[i])
        so.append(lab[k["primary_id"]])
    out["owner_vs_judge"] = {f: kappa_boot([x[f] for x in po], [x[f] for x in so]) for f in FIELDS}
    out["owner_vs_judge_by_part"] = {p: kappa_boot([owner[i]["completed"] for i, k in anchors.items() if k["part"] == p],
                                                   [lab[k["primary_id"]]["completed"] for i, k in anchors.items() if k["part"] == p])
                                     for p in ("a", "b", "c")}
    man = json.loads((BASE / "private/rv3_manifest.json").read_text(encoding="utf-8"))
    out["residual_cues"] = man.get("cues_by_part_config")
    dest = (a.fixture / "out.json") if a.fixture else (ROOT / "analysis/revision_ijies/rv3_utility_judge.json")
    dest.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print("wrote", dest)


if __name__ == "__main__":
    main()
