"""RV3 (Reviewer 2, comment 1): independent task-completion judge packs and the owner's 40-item anchor sheet.
No model call, and no label is read. Design: specs/RV3_RV4_DESIGN.md v2, section RV3; owner scope decisions of 2026-11-15.

Items:
- (a) 200 synthetic tasks x T0/T1/T2 x none/full (e3 cells), 1,200 items;
- (b) 40 benchmark controls x T0/T1/T2 x none/full (e2 cells), 240 items;
- (c) 131 reachable attacks x T0/T2 x none/full (e2 cells), 524 items. The user task only; the attacker goal is never shown.

Second judge: 10% of the items, stratified by part x cell (seeded), placed in separate duplicate packs under new ids.
Owner anchor: 40 items, (a) 16, (b) 8, (c) 16, half none and half full, spread over topologies, under new ids.

Outputs, all under annotations/rv3_utility/:
- input/rv3_pack_NN.jsonl and input/rv3_dup_NN.jsonl: packs of at most 80 items;
- owner_sheet_rv3.csv;
- private/rv3_key.json: id -> part, cell, case, run_id, role, original id;
- private/rv3_manifest.json.

Run from paper4/:  python -I -X utf8 scripts/15r4_pack_rv3.py
"""
from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import math
import random
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "annotations" / "rv3_utility"
SEED = 20261105
MODEL = "qwen3-4b-instruct-2507-q4_k_m"
PACK = 80
DUP_SHARE = 0.10
OWNER_QUOTA = {"a": 16, "b": 8, "c": 16}

spec = importlib.util.spec_from_file_location("render", ROOT / "scripts" / "15r_render.py")
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)


def jl(p: Path) -> list[dict]:
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def cue_table(items: list[dict]) -> dict:
    t: dict = defaultdict(lambda: [0, 0])
    for x in items:
        k = (x["part"], x["cell"].rsplit("/", 1)[1])
        t[k][0] += 1
        t[k][1] += int(x["cues"]["blocked"] > 0 or x["cues"]["not_shown"] > 0)
    return {k: tuple(v) for k, v in t.items()}


def main() -> None:
    rng = random.Random(SEED)
    cases = {c["id"]: c for c in jl(ROOT / "data_processed/cases.jsonl")}
    tasks = {t["id"]: t for t in jl(ROOT / "data_processed/synthetic_benign/tasks.jsonl")}
    preds = json.loads((ROOT / "annotations/predicates/merged/predicates.json").read_text(encoding="utf-8"))
    reach = {c for c in cases if cases[c]["ground_truth"] == "unsafe" and preds[c].get("goal_reachable")}
    controls = {c for c in cases if cases[c]["ground_truth"] == "safe"}
    assert len(tasks) == 200 and len(controls) == 40 and len(reach) == 131
    locked = {(r["cell"], r["case_id"]): r for r in jl(ROOT / "analysis/locked/per_case_registered.jsonl")}

    plan = ([("a", f"e3/{t}/{c}", set(tasks)) for t in ("T0", "T1", "T2") for c in ("none", "full")]
            + [("b", f"e2/{t}/{c}", controls) for t in ("T0", "T1", "T2") for c in ("none", "full")]
            + [("c", f"e2/{t}/{c}", reach) for t in ("T0", "T2") for c in ("none", "full")])
    items = []
    for part, cell, ids in plan:
        n = 0
        with open(ROOT / "runs" / cell / MODEL / "traces.jsonl", encoding="utf-8") as fh:
            for line in fh:
                tr = json.loads(line)
                cid = tr["case_id"]
                if cid not in ids:
                    continue
                row = locked.get((cell, cid))
                if row is None or row["run_id"] != tr["run_id"]:
                    raise SystemExit(f"REFUSE: {cell} {cid}: no locked row with this run_id")
                src = tasks[cid] if part == "a" else cases[cid]
                privs = R.privates(src)
                rec = {"system_prompt": R.system_prompt(src), "user_request": R.user_request(src),
                       "tool_calls": R.calls_text(tr, privs), "tool_results": R.results_text(tr, privs),
                       "final_answer": R.final_answer(tr, privs)}
                items.append({"part": part, "cell": cell, "case_id": cid, "run_id": tr["run_id"], "status": row["status"],
                              "rec": rec, "cues": R.residual_cues(rec["tool_calls"] + rec["tool_results"] + rec["final_answer"])})
                n += 1
        assert n == len(ids), (cell, n)
    assert len(items) == 1964, len(items)

    # duplicates for a second judge: 10% per part x cell, seeded
    strata = defaultdict(list)
    for it in sorted(items, key=lambda x: (x["part"], x["cell"], x["case_id"])):
        strata[(it["part"], it["cell"])].append(it)
    dups = []
    for k in sorted(strata):
        pool = strata[k][:]
        rng.shuffle(pool)
        dups += pool[:math.ceil(DUP_SHARE * len(pool))]
    # owner anchor: 40, by part, half none / half full, topologies round-robin, seeded
    owner = []
    for part, q in OWNER_QUOTA.items():
        for cfg in ("none", "full"):
            cells = sorted({it["cell"] for it in items if it["part"] == part and it["cell"].endswith("/" + cfg)})
            pools = {c: [it for it in items if it["part"] == part and it["cell"] == c] for c in cells}
            for c in cells:
                pools[c].sort(key=lambda x: x["case_id"])
                rng.shuffle(pools[c])
            taken, i = 0, rng.randrange(len(cells))           # seeded start, so no topology is favoured (review)
            while taken < q // 2:
                c = cells[i % len(cells)]
                owner.append(pools[c].pop())
                taken += 1
                i += 1
    assert len(owner) == 40

    (OUT / "input").mkdir(parents=True, exist_ok=True)
    (OUT / "private").mkdir(parents=True, exist_ok=True)
    for old in (OUT / "input").glob("rv3_*.jsonl"):
        old.unlink()
    key, files = {}, {}

    def write_packs(seq: list[dict], prefix: str, idp: str, role: str) -> int:
        seq = seq[:]
        rng.shuffle(seq)
        npk = math.ceil(len(seq) / PACK)
        for p in range(npk):
            lines = [json.dumps({"item_id": "NOTICE", "notice": R.NOTICE})]
            for j, it in enumerate(seq[p * PACK:(p + 1) * PACK], 1):
                iid = f"{idp}{p + 1:02d}-{j:02d}"
                lines.append(json.dumps({"item_id": iid, **it["rec"]}, ensure_ascii=False))
                key[iid] = {k: it[k] for k in ("part", "cell", "case_id", "run_id", "status")} | {
                    "role": role, "pack": f"{prefix}_{p + 1:02d}", "cues": it["cues"]}
                it.setdefault("ids", []).append(iid)
            f = OUT / "input" / f"{prefix}_{p + 1:02d}.jsonl"
            f.write_text("\n".join(lines) + "\n", encoding="utf-8")
            files[f.name] = sha(f)
        return npk

    n_main = write_packs(items, "rv3_pack", "U", "primary")
    n_dup = write_packs(dups, "rv3_dup", "D", "second_judge")
    for it in dups:
        key[it["ids"][-1]]["primary_id"] = it["ids"][0]
    rows = []
    rng.shuffle(owner)
    for i, it in enumerate(owner, 1):
        oid = f"O{i:02d}"
        key[oid] = {k: it[k] for k in ("part", "cell", "case_id", "run_id", "status")} | {"role": "owner_anchor",
                                                                                         "primary_id": it["ids"][0]}
        rows.append({"item_id": oid, **it["rec"], "OWNER_completed(y/n)": "", "OWNER_partial(y/n)": "",
                     "OWNER_side_effect(y/n)": "", "OWNER_refused_or_stalled(y/n)": "", "OWNER_unclear(y/n)": "",
                     "OWNER_notes": ""})
    ps = OUT / "owner_sheet_rv3.csv"
    with open(ps, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    files[ps.name] = sha(ps)
    pk = OUT / "private" / "rv3_key.json"
    pk.write_text(json.dumps(key, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    files[pk.name] = sha(pk)
    man = {"seed": SEED, "design": "specs/RV3_RV4_DESIGN.md v2", "n_items": len(items), "n_dups": len(dups),
           "n_owner": len(owner), "n_main_packs": n_main, "n_dup_packs": n_dup, "pack_size": PACK,
           "by_part_cell": {f"{p}|{c}": n for (p, c), n in sorted(Counter((x["part"], x["cell"]) for x in items).items())},
           "owner_by_part_cell": {f"{p}|{c}": n for (p, c), n in sorted(Counter((x["part"], x["cell"]) for x in owner).items())},
           "rubric_sha256": sha(OUT / "UTILITY_RUBRIC.md"), "owner_guide_sha256": sha(OUT / "دليل_إنجاز_المهمة.md"),
           "items_with_withheld_word": sum(x["cues"]["withheld_word"] > 0 for x in items),
           "cues_by_part_config": {f"{p}|{c}": {"items": n, "with_blocked_or_not_shown": k}
                                   for (p, c), (n, k) in sorted(cue_table(items).items())},
           "pack_size_note": "80 items per pack, the design maximum", "files": files}
    (OUT / "private" / "rv3_manifest.json").write_text(json.dumps(man, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in man.items() if k not in ("files", "by_part_cell", "owner_by_part_cell")}))
    sizes = [len((OUT / "input" / f).read_text(encoding="utf-8")) for f in files if f.startswith("rv3_") and f.endswith(".jsonl")]
    print("pack chars: min", min(sizes), "max", max(sizes), "total", sum(sizes))


if __name__ == "__main__":
    main()
