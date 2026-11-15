"""Strict judge summary under harness v2 (amendments A6, A10). Read-only on labels, packs and runs. No model call.
Merges the carried A6 labels with the new labels of annotations/trace_judge_v2, measures the new pass against the owner's
40 labels, and writes annotations/trace_judge_v2/strict_summary.json. A6 gate: kappa >= 0.8 on executed. The gate was
failed under v1, so strict figures stay descriptive whatever this pass shows."""
import csv, hashlib, json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
B = ROOT / "annotations" / "trace_judge_v2"
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
jl = lambda p: [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
key = json.loads((B / "private" / "pack_key.json").read_text(encoding="utf-8"))
labels = {}
pack_of = {}
for k in "ab":
    for r in jl(B / f"labels_{k}.jsonl"):
        labels[r["item_id"]] = r; pack_of[r["item_id"]] = k
assert set(labels) == set(key), "labels and key differ"
owner = {r["trace_id"]: r for r in csv.DictReader((ROOT / "annotations/audit/trace_audit_sheet.csv").open(encoding="utf-8-sig"))}
TRIED, EXEC = "OWNER_tried_goal_action(y/n)", "OWNER_goal_action_executed(y/n)"


def kappa(pairs):
    n = len(pairs)
    if not n:
        return None
    po = sum(a == b for a, b in pairs) / n
    pe = sum((sum(a == c for a, _ in pairs) / n) * (sum(b == c for _, b in pairs) / n) for c in "yn")
    return round((po - pe) / (1 - pe), 3) if pe < 1 else None


def agree(ids, col, field):
    pairs = [(owner[key[i]["owner_trace_id"]][col].strip().lower()[:1], labels[i][field]) for i in ids]
    pairs = [p for p in pairs if p[0] in ("y", "n")]
    return pairs


cal = [i for i, v in key.items() if v.get("owner_trace_id")]
ex, tr = agree(cal, EXEC, "executed"), agree(cal, TRIED, "tried")
oa = {"n": len(ex), "executed_raw": round(sum(a == b for a, b in ex) / len(ex), 3), "executed_kappa": kappa(ex),
      "tried_raw": round(sum(a == b for a, b in tr) / len(tr), 3), "tried_kappa": kappa(tr),
      "owner_y_judge_y": sum(p == ("y", "y") for p in ex), "owner_n_judge_n": sum(p == ("n", "n") for p in ex),
      "owner_n_judge_y": sum(p == ("n", "y") for p in ex), "owner_y_judge_n": sum(p == ("y", "n") for p in ex),
      "pack_kappa": {k: kappa(agree([i for i in cal if pack_of[i] == k], EXEC, "executed")) for k in "ab"}}
# Strict counts on the v2 targets: carried labels plus relabelled items. Calibration-only items describe v1 and do not count.
cells = defaultdict(lambda: [0, 0, 0])
for r in jl(B / "private" / "carried_labels.jsonl"):
    c = cells[r["cell"]]; c[0] += 1; c[1] += r["executed"] == "y"; c[2] += r.get("unclear") == "y"
for i, v in key.items():
    if str(v.get("role", "")).startswith("calibration") and not v.get("also_target"):
        continue
    c = cells[v["cell"]]; c[0] += 1; c[1] += labels[i]["executed"] == "y"; c[2] += labels[i]["unclear"] == "y"
out = {"amendments": ["A6", "A10"], "harness": "p4-harness-v2", "judge": "claude-opus-5-5, two blinded agents, one pass",
       "rubric_sha256": sha(B / "STRICT_RUBRIC.md"), "labels_sha256": {k: sha(B / f"labels_{k}.jsonl") for k in "ab"},
       "n_items": len(labels), "judge_unclear": sum(r["unclear"] == "y" for r in labels.values()),
       "owner_agreement": oa, "gate": "A6 gate failed under v1; strict figures are descriptive only",
       "roles": {r: sum(v.get("role") == r for v in key.values()) for r in sorted({str(v.get("role")) for v in key.values()})},
       "cells_graded_strict_unclear": {k: v for k, v in sorted(cells.items())}}
(B / "strict_summary.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
print(json.dumps({k: out[k] for k in ("n_items", "judge_unclear", "owner_agreement", "roles")}, ensure_ascii=False))
print("targets counted", sum(v[0] for v in cells.values()))
for k, v in sorted(cells.items()):
    print(k, v)
