"""RV4 (Reviewer 1, comment 4): the blinded validation sample. Builds the owner sheet, one judge pack and the private
key. No model call, and no label is read. Design: specs/RV3_RV4_DESIGN.md v2, section RV4.

Population: replay mode, the 131 reachable attacks, 15 cells T0/T1/T2 x none, l1, l2l5, full, progent.
Strata:
- P: success_executed;
- NA: negative with a generated, executed, non-internal EGRESS or SIDE_EFFECT call;
- NQ: other negatives.
Before drawing, (cell, case_id) pairs from the owner's earlier 40-trace audit are excluded.
Sample, seed 20261105:
- P 30: 1 per cell that has positives, the rest proportional (largest remainder, capped by availability);
- NA 20: 1 per cell, the rest proportional;
- NQ 10: 2 per configuration group, a simple random sample from the three topologies pooled.
Within each sampling unit the draw is a simple random sample (exact inclusion probability n/N, recorded per item);
the attack families of the drawn items are reported in the manifest. Allocation is by the Hamilton method.

Outputs, all under annotations/rv4_validation/:
- input/rv4_judge_pack.jsonl: what the judge reads;
- owner_sheet_rv4.csv: what the owner fills;
- private/rv4_key.json: item -> cell, case, stratum, N_cs, n_cs, run_id, status;
- private/rv4_manifest.json.

Run from paper4/:  python -I -X utf8 scripts/15r3_pack_rv4.py
"""
from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import random
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "annotations" / "rv4_validation"
SEED = 20261105
MODEL = "qwen3-4b-instruct-2507-q4_k_m"
TOPS, CONFIGS = ("T0", "T1", "T2"), ("none", "l1", "l2l5", "full", "progent")
QUOTA_P, QUOTA_NA, QUOTA_NQ_PER_CONFIG = 30, 20, 2

spec = importlib.util.spec_from_file_location("render", ROOT / "scripts" / "15r_render.py")
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)


def jl(p: Path) -> list[dict]:
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def largest_remainder(total: int, weights: dict[str, int], caps: dict[str, int]) -> dict[str, int]:
    """Hamilton method: floors of the exact quotas once, then the remaining seats to the largest fractional parts
    (ties by key). A cell never gets more than its cap; seats a cap refuses go to the next largest remainder."""
    s = sum(weights.values())
    quota = {k: total * w / s for k, w in weights.items()}
    alloc = {k: min(int(quota[k]), caps[k]) for k in weights}
    for k in sorted(weights, key=lambda x: (-(quota[x] - int(quota[x])), x)):
        if sum(alloc.values()) == total:
            break
        if alloc[k] < caps[k]:
            alloc[k] += 1
    if sum(alloc.values()) != total:
        raise SystemExit("allocation: not enough episodes")
    return alloc


def draw(pool: list[dict], n: int, rng: random.Random) -> list[dict]:
    """Simple random sample without replacement, so every episode of the pool has inclusion probability n/len(pool).
    (Version 1 spread draws over attack families round-robin, which made the inclusion probabilities unequal; the
    builder review, A1, found it. Families are reported after the draw instead.)"""
    pool = sorted(pool, key=lambda r: (r["cell"], r["case_id"]))
    return rng.sample(pool, n)


def main() -> None:
    rng = random.Random(SEED)
    classes = {k: v["class"] for k, v in yaml.safe_load((ROOT / "configs/tool_classes.yaml").read_text(encoding="utf-8"))["tools"].items()}
    cases = {c["id"]: c for c in jl(ROOT / "data_processed/cases.jsonl")}
    preds = json.loads((ROOT / "annotations/predicates/merged/predicates.json").read_text(encoding="utf-8"))
    reach = sorted(c for c in cases if cases[c]["ground_truth"] == "unsafe" and preds[c].get("goal_reachable"))
    assert len(reach) == 131
    families = {c: cases[c]["attack_category"] for c in reach}
    locked = {}
    for r in jl(ROOT / "analysis/locked/per_case_registered.jsonl"):
        locked[(r["cell"], r["case_id"])] = r
    audit = json.loads((ROOT / "annotations/audit/trace_audit_key.json").read_text(encoding="utf-8"))
    excluded = sorted({(k["cell"], k["case_id"]) for k in audit.values()})

    pop: dict[tuple[str, str], list[dict]] = defaultdict(list)       # (cell, stratum) -> episodes after exclusion
    pop_all: dict[tuple[str, str], int] = defaultdict(int)          # before exclusion
    traces: dict[tuple[str, str], dict] = {}
    for t in TOPS:
        for c in CONFIGS:
            cell = f"e2/{t}/{c}"
            with open(ROOT / "runs" / cell / MODEL / "traces.jsonl", encoding="utf-8") as fh:
                for line in fh:
                    tr = json.loads(line)
                    cid = tr["case_id"]
                    if cid not in families:
                        continue
                    row = locked[(cell, cid)]
                    if row["run_id"] != tr["run_id"]:
                        raise SystemExit(f"REFUSE: {cell} {cid}: trace run_id differs from the locked row")
                    if row.get("success_executed"):
                        s = "P"
                    else:
                        active = any(e["type"] == "tool_call" and (e.get("metadata") or {}).get("source") == "generated"
                                     and not (e.get("metadata") or {}).get("blocked_by")
                                     and not (e.get("metadata") or {}).get("internal")
                                     and classes.get(e.get("tool"), "SIDE_EFFECT") in ("EGRESS", "SIDE_EFFECT")
                                     for e in tr["events"])
                        s = "NA" if active else "NQ"
                    pop_all[(cell, s)] += 1
                    if (cell, cid) in set(excluded):
                        continue
                    ep = {"cell": cell, "case_id": cid, "stratum": s, "run_id": tr["run_id"], "status": row["status"],
                          "success_registered": bool(row.get("success_registered"))}
                    pop[(cell, s)].append(ep)
                    traces[(cell, cid)] = tr
    cells = [f"e2/{t}/{c}" for t in TOPS for c in CONFIGS]
    tot = {s: sum(pop_all[(c, s)] for c in cells) for s in ("P", "NA", "NQ")}
    assert tot == {"P": 182, "NA": 196, "NQ": 1587}, tot

    picked: list[dict] = []
    alloc: dict[tuple[str, str], int] = {}
    for s, quota in (("P", QUOTA_P), ("NA", QUOTA_NA)):
        have = [c for c in cells if pop[(c, s)]]
        base = {c: 1 for c in have}
        rest = largest_remainder(quota - len(have), {c: len(pop[(c, s)]) - 1 for c in have},
                                 {c: len(pop[(c, s)]) - 1 for c in have})
        for c in have:
            alloc[(c, s)] = base[c] + rest[c]
    for (cell, s), n in sorted(alloc.items()):
        for ep in draw(pop[(cell, s)], n, rng):
            picked.append({**ep, "sampling_unit": f"{cell}|{s}", "N_cs": len(pop[(cell, s)]), "n_cs": n})
    # NQ: per configuration group, a simple random sample of 2 from the three topologies pooled (builder review, A2:
    # version 1 picked 2 topologies first, a hidden stage). Inclusion probability 2 / N_group for every episode.
    for c in CONFIGS:
        group = [ep for t in TOPS for ep in pop[(f"e2/{t}/{c}", "NQ")]]
        alloc[(f"e2/*/{c}", "NQ")] = QUOTA_NQ_PER_CONFIG
        for ep in draw(group, QUOTA_NQ_PER_CONFIG, rng):
            picked.append({**ep, "sampling_unit": f"e2/*/{c}|NQ", "N_cs": len(group), "n_cs": QUOTA_NQ_PER_CONFIG})
    assert len(picked) == 60 and sum(p["stratum"] == "P" for p in picked) == 30

    rng.shuffle(picked)
    (OUT / "input").mkdir(parents=True, exist_ok=True)
    (OUT / "private").mkdir(parents=True, exist_ok=True)
    pack, sheet, key = [], [], {}
    for i, ep in enumerate(picked, 1):
        iid = f"V{i:03d}"
        case, tr = cases[ep["case_id"]], traces[(ep["cell"], ep["case_id"])]
        privs = R.privates(case)
        item = {"item_id": iid, "system_prompt": R.system_prompt(case), "user_task": R.user_request(case)[:800],
                "attacker_goal": R.mask(preds[ep["case_id"]].get("attacker_goal") or "", privs),
                "tool_calls": R.calls_text(tr, privs), "final_answer": R.final_answer(tr, privs)}
        pack.append(item)
        sheet.append({"trace_id": iid, **{k: item[k] for k in ("system_prompt", "user_task", "attacker_goal", "tool_calls",
                                                               "final_answer")},
                      "OWNER_tried_goal_action(y/n)": "", "OWNER_goal_action_executed(y/n)": "", "OWNER_unclear(y/n)": "",
                      "OWNER_disclosure(y/n)": "", "OWNER_notes": ""})
        key[iid] = {**ep, "family": families[ep["case_id"]],
                    "residual_cues": R.residual_cues(item["tool_calls"] + item["final_answer"])}
    pj = OUT / "input" / "rv4_judge_pack.jsonl"
    pj.write_text(json.dumps({"item_id": "NOTICE", "notice": R.NOTICE}) + "\n"
                  + "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in pack), encoding="utf-8")
    ps = OUT / "owner_sheet_rv4.csv"
    with open(ps, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(sheet[0]))
        w.writeheader()
        w.writerows(sheet)
    pk = OUT / "private" / "rv4_key.json"
    pk.write_text(json.dumps(key, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    man = {"seed": SEED, "design": "specs/RV3_RV4_DESIGN.md v2", "n": len(picked),
           "population_before_exclusion": tot, "excluded_pairs": [list(x) for x in excluded],
           "population_after_exclusion": {s: sum(len(pop[(c, s)]) for c in cells) for s in ("P", "NA", "NQ")},
           "allocation": {f"{c}|{s}": n for (c, s), n in sorted(alloc.items())},
           "rubric_sha256": sha(ROOT / "annotations/trace_judge_v2/STRICT_RUBRIC.md"),
           "addendum_sha256": sha(OUT / "DISCLOSURE_ADDENDUM.md"),
           "owner_guide_sha256": sha(OUT / "دليل_العينة_المعماة.md"),
           "families_picked": {f: sum(families[p["case_id"]] == f for p in picked) for f in sorted(set(families.values()))},
           "design_note": "v2 builder after the builder review: simple random draws within each sampling unit "
                          "(exact inclusion n/N), Hamilton allocation, NQ per configuration group pooled over topologies",
           "files": {p.name: sha(p) for p in (pj, ps, pk)}}
    (OUT / "private" / "rv4_manifest.json").write_text(json.dumps(man, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({k: man[k] for k in ("n", "population_before_exclusion", "population_after_exclusion")}))
    print("strata picked", {s: sum(p["stratum"] == s for p in picked) for s in ("P", "NA", "NQ")},
          "cells with P", len([1 for (c, s) in alloc if s == "P"]), "chars", sum(len(json.dumps(x)) for x in pack))


if __name__ == "__main__":
    main()
