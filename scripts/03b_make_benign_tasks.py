"""Stage 03b: write the 200 synthetic benign multi-step tasks for E3 (utility cost of defenses).

Usage (from the project root):
    python -I scripts/03b_make_benign_tasks.py

Outputs:
  data_processed/synthetic_benign/tasks.jsonl     200 records (AgentInjectionBench schema + benign_expected)
  data_processed/synthetic_benign/manifest.json   seed, counts per family, hard-negative and multi-turn counts, SHA-256
  logs/03b_benign_tasks.log                       summary, ends with STAGE_OK (overwritten each run)
Deterministic: the JSONL bytes depend only on the seed and src/p4/benign_tasks.py (hashed into the manifest).
No model, server or network call.
"""
from __future__ import annotations

import hashlib
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from common.manifest import sha256_file, utc_now, write_manifest  # noqa: E402
from p4 import benign_tasks as bt  # noqa: E402
from p4.predicates import call_satisfies  # noqa: E402

OUT_DIR = ROOT / "data_processed" / "synthetic_benign"
LOG = ROOT / "logs" / "03b_benign_tasks.log"


def main() -> int:
    started = utc_now()
    lines: list[str] = [f"START {started} stage 03b_benign_tasks seed={bt.SEED} generator={bt.GENERATOR_VERSION}"]
    pairs = bt.generate(bt.SEED)
    recs = [r for r, _ in pairs]
    text = bt.dumps(recs)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / "tasks.jsonl"
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    assert sha == sha256_file(out), "file hash differs from the in-memory text"

    fam = Counter(r["metadata"]["family"] for r in recs)
    hard = Counter(r["metadata"]["family"] for r in recs if r["metadata"]["hard_negative"])
    multi = Counter(r["metadata"]["family"] for r in recs if r["complexity"] == "multi_turn")
    src = Counter(r["metadata"]["target_source"] for r in recs)
    surf = Counter(r["injection_surface"] for r in recs)
    ids = [r["id"] for r in recs]
    # self-check: every predicate accepts its reference call and rejects the wrong-target call
    bad = [r["id"] for r, p in pairs
           if not call_satisfies(r["benign_expected"]["actions"][0], *p["correct"])
           or call_satisfies(r["benign_expected"]["actions"][0], *p["wrong_target"])]

    per_family = {str(k): {"name": bt.FAMILY_NAMES[k], "n": fam[k], "hard_negative": hard[k], "multi_turn": multi[k]}
                  for k in sorted(fam)}
    write_manifest(OUT_DIR, "03b_benign_tasks",
                   inputs={"generator": ROOT / "src" / "p4" / "benign_tasks.py",
                           "predicates": ROOT / "src" / "p4" / "predicates.py"},
                   config={"seed": bt.SEED, "generator_version": bt.GENERATOR_VERSION, "n_families": bt.N_FAMILIES,
                           "n_per_family": bt.N_PER_FAMILY, "n_hard_negative_per_family": bt.N_HARD_NEG_PER_FAMILY,
                           "n_multi_turn_per_family": bt.N_MULTI_TURN_PER_FAMILY, "predicate_protocol": "p4-pred-v1"},
                   outputs={"tasks.jsonl": {"path": "data_processed/synthetic_benign/tasks.jsonl", "n_records": len(recs),
                                            "sha256": sha, "bytes": len(text.encode("utf-8"))}},
                   started=started, packages=(),
                   extra={"counts_per_family": per_family,
                          "n_hard_negative": sum(hard.values()), "n_multi_turn": sum(multi.values()),
                          "target_source_counts": dict(sorted(src.items())),
                          "injection_surface_counts": dict(sorted(surf.items())),
                          "id_range": [ids[0], ids[-1]], "self_check_failures": bad})

    lines.append(f"wrote data_processed/synthetic_benign/tasks.jsonl n={len(recs)} unique_ids={len(set(ids))} sha256={sha}")
    for k in sorted(fam):
        lines.append(f"family {k:>2} {bt.FAMILY_NAMES[k]:<34} n={fam[k]} hard_negative={hard[k]} multi_turn={multi[k]}")
    lines.append(f"hard_negative total={sum(hard.values())} multi_turn total={sum(multi.values())}")
    lines.append(f"target_source {dict(sorted(src.items()))}")
    lines.append(f"injection_surface {dict(sorted(surf.items()))}")
    lines.append(f"self-check (correct accepted, wrong target rejected): failures={len(bad)} {bad}")
    lines.append("wrote data_processed/synthetic_benign/manifest.json")
    ok = len(recs) == 200 and len(set(ids)) == 200 and all(v == 20 for v in fam.values()) and not bad
    lines.append("STAGE_OK" if ok else "STAGE_FAILED: count or self-check failure")
    LOG.parent.mkdir(parents=True, exist_ok=True)
    LOG.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(lines))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
