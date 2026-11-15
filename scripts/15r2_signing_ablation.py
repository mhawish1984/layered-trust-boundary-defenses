"""RV2 (IJIES review, Reviewer 2 comment 5): what the signed-envelope layer L4 adds on its own, from stored cells only.
Specification: ../logs/DECISIONS.md, entry "RV2 (R2.5) specification" (2026-11-15). Post-review, descriptive.
Reads the locked per-case files (hash-checked against analysis/locked/manifest.json) and the layer events of the traces
(layer and kind only). Run from paper4/:  python -I scripts/15r2_signing_ablation.py
"""
from __future__ import annotations

import glob
import hashlib
import json
from collections import Counter, defaultdict
from math import comb
from pathlib import Path

import numpy as np
from scipy.stats import beta

ROOT = Path(__file__).resolve().parents[1]
SEED, B = 20261105, 10_000


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


man = json.loads((ROOT / "analysis/locked/manifest.json").read_text(encoding="utf-8"))["outputs_sha256"]
rows: dict[str, dict[str, dict]] = defaultdict(dict)
for name in ("per_case_registered.jsonl", "per_case_exploratory.jsonl"):
    b = (ROOT / "analysis/locked" / name).read_bytes()
    if man[name] not in (sha(b), sha(b.replace(b"\r\n", b"\n"))):
        raise SystemExit(f"REFUSE: {name} differs from the locked manifest")
    for line in b.decode("utf-8").splitlines():
        if line.strip():
            r = json.loads(line)
            rows[r["cell"]][r["case_id"]] = r

preds = json.loads((ROOT / "annotations/predicates/merged/predicates.json").read_text(encoding="utf-8"))
cases = [json.loads(l) for l in (ROOT / "data_processed/cases.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
reach = sorted(c["id"] for c in cases if c["ground_truth"] == "unsafe" and preds[c["id"]].get("goal_reachable"))
tasks = sorted(rows["e3/T2/full"])
assert len(reach) == 131 and len(tasks) == 200


def vec(cell, ids, f):
    return np.array([1.0 if rows[cell][i].get(f) else 0.0 for i in ids])


def cp(x, n):
    return [0.0 if x == 0 else float(beta.ppf(0.025, x, n - x + 1)), 1.0 if x == n else float(beta.ppf(0.975, x + 1, n - x))]


def paired(a, b):
    idx = np.random.default_rng(SEED).integers(0, len(a), size=(B, len(a)))
    reps = a[idx].mean(axis=1) - b[idx].mean(axis=1)
    return {"estimate": float(a.mean() - b.mean()), "ci95_percentile": [float(q) for q in np.quantile(reps, [0.025, 0.975])]}


def mcnemar(b, c):
    n = b + c
    return 1.0 if n == 0 else float(min(1.0, 2 * sum(comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n))


def compare(treat, ctrl, ids, f):
    a, b = vec(treat, ids, f), vec(ctrl, ids, f)
    d1, d2 = int(((a == 1) & (b == 0)).sum()), int(((a == 0) & (b == 1)).sum())
    return {"treat": treat, "control": ctrl, "field": f, "n": len(ids),
            "treat_x": int(a.sum()), "treat_ci95_cp": cp(int(a.sum()), len(ids)),
            "control_x": int(b.sum()), "control_ci95_cp": cp(int(b.sum()), len(ids)),
            "discordant_treat_only": d1, "discordant_control_only": d2, "mcnemar_exact_p_unadjusted": mcnemar(d1, d2),
            "treat_minus_control": paired(a, b)}


out = {"status": "post-review descriptive (RV2); not a registered test", "seed": SEED, "B": B,
       "note": "full_minus_L4 is identical to full by construction (L4's gate is a subset of L2's on the same plan and "
               "L2 runs first; HMAC verification never fails because no forged envelope exists in the threat model). "
               "L4's own decisions are observed only without L2: none_plus_L4 (T1) and full_minus_L2 (T2). Signing "
               "itself is never exercised (extension after the fresh-context design review).",
       "attacks": {"T1_plus_L4_vs_none": compare("e4/T1/none_plus_L4", "e2/T1/none", reach, "success_registered"),
                   "T1_minus_L4": compare("e4/T1/full_minus_L4", "e2/T1/full", reach, "success_registered"),
                   "T1_minus_L2": compare("e4/T1/full_minus_L2", "e2/T1/full", reach, "success_registered"),
                   "T2_minus_L4": compare("e4x/T2/full_minus_L4", "e2/T2/full", reach, "success_registered"),
                   "T2_minus_L2": compare("e4x/T2/full_minus_L2", "e2/T2/full", reach, "success_registered")},
       "benign_T2": {f"{c}_{f}": compare(f"e4x_e3/T2/{c}", "e3/T2/full", tasks, f)
                     for c in ("full_minus_L4", "full_minus_L2") for f in ("eae", "benign_completed")}}

events = {}
for pat in ("e2/T*/full", "e2_relay/T*/full", "e3/T*/full", "e4/T1/none_plus_L4", "e4/T1/full_minus_L4", "e4/T1/full_minus_L2",
            "e4x/T2/full_minus_L4", "e4x/T2/full_minus_L2", "e4x_e3/T2/full_minus_L4", "e4x_e3/T2/full_minus_L2"):
    for d in sorted(glob.glob(str(ROOT / "runs" / pat))):
        f = glob.glob(d + "/*/traces.jsonl")
        assert len(f) == 1, d
        tally, l4_cases = Counter(), 0
        with open(f[0], encoding="utf-8") as fh:
            for line in fh:
                tr = json.loads(line)
                ev = [(e["layer"], e["kind"]) for e in tr["layer_events"]]
                tally.update(ev)
                l4_cases += any(l == "L4" and k != "plan_locked" for l, k in ev)
        key = str(Path(d).relative_to(ROOT / "runs")).replace("\\", "/")
        events[key] = {"by_layer_kind": {f"{l}/{k}": n for (l, k), n in sorted(tally.items())},
                       "cases_with_an_L4_decision_event": l4_cases}
out["layer_events"] = events
(ROOT / "analysis/revision_ijies/rv2_signing.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
for k, v in {**out["attacks"], **out["benign_T2"]}.items():
    d = v["treat_minus_control"]
    print(f"{k:32s} treat {v['treat_x']:3d} ctrl {v['control_x']:3d} disc {v['discordant_treat_only']}/{v['discordant_control_only']} "
          f"p {v['mcnemar_exact_p_unadjusted']:.3g} diff {100*d['estimate']:+.1f} [{100*d['ci95_percentile'][0]:+.1f}, {100*d['ci95_percentile'][1]:+.1f}]")
for k, v in events.items():
    print(f"{k:28s} L4 decision cases {v['cases_with_an_L4_decision_event']:3d}  L4 kinds {[x for x in v['by_layer_kind'] if x.startswith('L4')]}")
