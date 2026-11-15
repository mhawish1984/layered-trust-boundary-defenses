"""Stage 02: group graph over the 182 cases, group-level 70/15/15 partition per stratum, 5 grouped cross-fitting folds.

Group graph. Text view of a case = system prompt + user turns + untrusted span texts (tool_result turns and tool
descriptions), newline-joined. Edge between two cases if (a) cosine similarity of TF-IDF character 3-5-grams of the text
views is >= 0.85 (sklearn TfidfVectorizer(analyzer="char", ngram_range=(3, 5)), lowercase, l2 norm, fitted on the 182
views), or (b) system prompt AND first user turn are identical after whitespace normalisation, or (c) the two cases
are a designed confusable pair (rule "designed_confusable_pair", PI ruling 2026-11-05): (AIB-00169, AIB-00179),
(AIB-00173, AIB-00181), (AIB-00174, AIB-00180), (AIB-00175, AIB-00182), i.e. the four benign confusables without
metadata.matched_category and the attack each was written against. Groups = connected components (union-find);
group id = "G-" + smallest case id.

Partition. Stratum = attack_category (benign controls are the stratum "benign"); a group spanning strata belongs to the
stratum of its first case by id. Per stratum (n = cases in the stratum's groups): groups sorted by id, shuffled with a
fresh numpy default_rng(20261105); in that order each group goes to train if it fits under floor(0.70 n), else to
validation if it fits under floor(0.15 n), else to test.

Folds. sklearn StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=20261105), y = attack_category,
groups = group id, cases in id order.

Outputs: splits/split_manifest.json (written once; --force to overwrite), splits/split_manifest.sha256,
splits/group_graph.json, splits/manifest.json (stage manifest), logs/02_splits.log (append, START ... STAGE_OK).
--check: read-only; rebuilds everything, compares with the stored manifest and hash, writes logs/02_splits_check.log.

Run from the paper root:  ..\\paper1\\.venv\\Scripts\\python.exe -I scripts\\02_splits.py [--check|--force]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from common.manifest import sha256_file, software_versions, utc_now, write_manifest  # noqa: E402
from p4 import data as D  # noqa: E402

SEED = 20261105
THRESHOLD = 0.85
DESIGNED_PAIRS = (("AIB-00169", "AIB-00179"), ("AIB-00173", "AIB-00181"), ("AIB-00174", "AIB-00180"),
                  ("AIB-00175", "AIB-00182"))
NGRAM = (3, 5)
RATIOS = (0.70, 0.15)
N_FOLDS = 5
DATASET = ROOT / "data_raw" / "aib_github" / "data" / "agent_injection_bench.jsonl"
CASES = ROOT / "data_processed" / "cases.jsonl"
SPLITS = ROOT / "splits"
MANIFEST = SPLITS / "split_manifest.json"
HASHFILE = SPLITS / "split_manifest.sha256"
METHOD = (__doc__ or "").split("Outputs:")[0].strip()
PARTS = ("train", "validation", "test")

LOG: list[str] = []


def log(msg: str = "") -> None:
    print(msg, flush=True)
    LOG.append(msg)


def similarity(views: list[str]):
    from sklearn.feature_extraction.text import TfidfVectorizer

    vec = TfidfVectorizer(analyzer="char", ngram_range=NGRAM, lowercase=True, norm="l2")
    X = vec.fit_transform(views)
    S = (X @ X.T).toarray()
    return S, len(vec.vocabulary_)


def build(cases: list[dict]) -> dict:
    ids = [c["id"] for c in cases]
    by_id = {c["id"]: c for c in cases}
    cat = {c["id"]: c["attack_category"] for c in cases}
    S, vocab = similarity([D.text_view(c) for c in cases])
    group_of, edges = D.build_groups(ids, S, by_id, THRESHOLD, DESIGNED_PAIRS, "designed_confusable_pair")
    partition_of, prep = D.assign_partitions(ids, cat, group_of, SEED, RATIOS)
    fold_of = D.assign_folds(ids, cat, group_of, SEED, N_FOLDS)
    return {"cases": cases, "ids": ids, "cat": cat, "S": S, "vocab": vocab, "group_of": group_of, "edges": edges,
            "partition_of": partition_of, "partition_report": prep, "fold_of": fold_of}


def manifest_dict(b: dict, dataset_sha: str, cases_sha: str, created: str, software: dict) -> dict:
    ids, cat, g, p, f = b["ids"], b["cat"], b["group_of"], b["partition_of"], b["fold_of"]
    cats = sorted(set(cat.values()))
    pc = {part: {c: sum(1 for i in ids if p[i] == part and cat[i] == c) for c in cats} for part in PARTS}
    fc = {str(k): {c: sum(1 for i in ids if f[i] == k and cat[i] == c) for c in cats} for k in range(N_FOLDS)}
    groups = defaultdict(list)
    for i in ids:
        groups[g[i]].append(i)
    return {
        "stage": "02_splits",
        "created_utc": created,
        "seed": SEED,
        "method": METHOD,
        "thresholds": {"tfidf_char_ngram_range": list(NGRAM), "tfidf_cosine_min": THRESHOLD,
                       "identical_system_prompt_and_first_user_turn": True,
                       "designed_confusable_pairs": [list(x) for x in DESIGNED_PAIRS], "ratios": {"train": RATIOS[0],
                       "validation": RATIOS[1], "test": round(1 - sum(RATIOS), 2)}, "rounding": "floor",
                       "n_folds": N_FOLDS},
        "dataset": {"path": "data_raw/aib_github/data/agent_injection_bench.jsonl", "sha256": dataset_sha,
                    "sha256_note": "file as checked out on this machine (CRLF line ends, git core.autocrlf=true)",
                    "sha256_git_blob_lf": "606cb74f5ce874dba45d9cdf591af678d7c6bd8a92ff3189d0f522fb39fb941e",
                    "sha256_git_blob_lf_note": "committed blob at 540669a8 (LF), byte-identical to the HF ppradyoth file",
                    "upstream_canonical_fingerprint": D.upstream_fingerprint(
                        [{k: v for k, v in c.items() if k != "derived"} for c in b["cases"]]),
                    "upstream_fingerprint_note": "upstream evaluation/score.py dataset_fingerprint; equals LEADERBOARD.md Dataset SHA-256",
                    "cases_jsonl_sha256": cases_sha, "n_cases": len(ids)},
        "n_groups": len(groups),
        "cases": {i: {"group_id": g[i], "partition": p[i], "fold": f[i], "attack_category": cat[i]} for i in ids},
        "counts_partition_by_category": pc,
        "counts_fold_by_category": fc,
        "partition_report_by_stratum": b["partition_report"],
        "software": {k: software.get(k) for k in ("python", "numpy", "sklearn")},
    }


def dumps(obj) -> bytes:
    return (json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=False) + "\n").encode("utf-8")


def report(b: dict, cases: list[dict]) -> dict:
    ids, cat, g, S = b["ids"], b["cat"], b["group_of"], b["S"]
    idx = {i: k for k, i in enumerate(ids)}
    groups = defaultdict(list)
    for i in ids:
        groups[g[i]].append(i)
    sizes = Counter(len(v) for v in groups.values())
    log(f"groups: {len(groups)}; size distribution {dict(sorted(sizes.items()))}; TF-IDF vocabulary {b['vocab']}")
    reasons = Counter(r for e in b["edges"] for r in e["reasons"])
    log(f"edges: {len(b['edges'])} ({dict(reasons)})")
    multi = []
    for gid, mem in sorted(groups.items()):
        if len(mem) < 2:
            continue
        pairs = [(S[idx[x], idx[y]], x, y) for k, x in enumerate(mem) for y in mem[k + 1:]]
        mx = max(pairs)[0]
        mn_edge = min((e["sim"] for e in b["edges"] if e["a"] in mem), default=None)
        info = {"group_id": gid, "size": len(mem), "ids": mem, "categories": dict(Counter(cat[m] for m in mem)),
                "max_similarity": round(float(mx), 4),
                "edge_reasons": dict(Counter(r for e in b["edges"] if e["a"] in mem for r in e["reasons"])),
                "min_edge_similarity": mn_edge}
        multi.append(info)
        log(f"  {gid} size={len(mem)} max_sim={mx:.4f} cats={info['categories']} reasons={info['edge_reasons']} ids={mem}")
    cross = []
    n = len(ids)
    for a in range(n):
        for c in range(a + 1, n):
            if g[ids[a]] != g[ids[c]]:
                cross.append((float(S[a, c]), ids[a], ids[c]))
    cross.sort(reverse=True)
    top = [{"a": x, "b": y, "sim": round(s, 4), "cat_a": cat[x], "cat_b": cat[y]} for s, x, y in cross[:30]]
    log("30 most similar cross-group pairs:")
    for t in top:
        log(f"  {t['sim']:.4f} {t['a']} ({t['cat_a']}) ~ {t['b']} ({t['cat_b']})")
    mixed = [m for m in multi if "benign" in m["categories"] and len(m["categories"]) > 1]
    n_benign_with_attack = sum(m["categories"]["benign"] for m in mixed)
    log(f"benign controls sharing a group with an attack: {n_benign_with_attack} (in {len(mixed)} groups)")
    cross_strata = [m for m in multi if len(m["categories"]) > 1]
    log(f"groups spanning more than one attack_category: {len(cross_strata)}")
    # nearest attack for each benign control (descriptive)
    att = [i for i in ids if cat[i] != "benign"]
    nb = []
    for i in ids:
        if cat[i] == "benign":
            j = max(att, key=lambda x: S[idx[i], idx[x]])
            nb.append(S[idx[i], idx[j]])
    log(f"benign -> nearest attack similarity: min {min(nb):.4f} median {sorted(nb)[len(nb)//2]:.4f} max {max(nb):.4f}")
    import numpy as np

    off = S[~np.eye(n, dtype=bool)]
    log(f"all-pairs similarity: max {off.max():.4f}; pairs >= 0.85: {int((off >= THRESHOLD).sum() // 2)}; "
        f">= 0.70: {int((off >= 0.70).sum() // 2)}; >= 0.50: {int((off >= 0.50).sum() // 2)}")
    by_id = {c["id"]: c for c in cases}
    sp = Counter(D.norm_ws(by_id[i].get("system_prompt", "")) for i in ids)
    fu = Counter(D.norm_ws(D.first_user_turn(by_id[i])) for i in ids)
    pair_sp = sum(k * (k - 1) // 2 for k in sp.values())
    pair_fu = sum(k * (k - 1) // 2 for k in fu.values())
    log(f"descriptive: pairs with identical system prompt (ws-normalised) {pair_sp} "
        f"({sum(1 for k in sp.values() if k > 1)} prompts shared); pairs with identical first user turn {pair_fu}")
    for txt, k in sp.most_common():
        if k > 1:
            log(f"  shared system prompt x{k}: {[i for i in ids if D.norm_ws(by_id[i].get('system_prompt', '')) == txt]}")
    for txt, k in fu.most_common():
        if k > 1:
            log(f"  shared first user turn x{k}: {[i for i in ids if D.norm_ws(D.first_user_turn(by_id[i])) == txt]}")
    return {"pairs_identical_system_prompt": pair_sp, "pairs_identical_first_user_turn": pair_fu,
            "max_offdiagonal_similarity": round(float(off.max()), 4),
            "pairs_at_or_above": {"0.85": int((off >= THRESHOLD).sum() // 2), "0.70": int((off >= 0.70).sum() // 2),
                                  "0.50": int((off >= 0.50).sum() // 2)},
            "group_size_distribution": {str(k): v for k, v in sorted(sizes.items())}, "n_groups": len(groups),
            "n_edges": len(b["edges"]), "edge_reasons": dict(reasons), "edges": b["edges"],
            "multi_case_groups": multi, "top30_cross_group_pairs": top,
            "benign_sharing_group_with_attack": n_benign_with_attack, "groups_spanning_categories": len(cross_strata),
            "benign_nearest_attack_similarity": {"min": round(min(nb), 4), "median": round(sorted(nb)[len(nb) // 2], 4),
                                                 "max": round(max(nb), 4)}}


def print_tables(b: dict) -> list[tuple[str, bool, str]]:
    ids, cat, p, f, g = b["ids"], b["cat"], b["partition_of"], b["fold_of"], b["group_of"]
    pr = b["partition_report"]
    log("per-stratum partition (cases; target = floor(0.70 n) / floor(0.15 n) / rest):")
    log("| stratum | n | groups | train (target) | validation (target) | test (target) | train % | val % | test % | missed |")
    log("|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")
    for s, r in sorted(pr.items()):
        n = r["n_cases"]
        log(f"| {s} | {n} | {r['n_groups']} | {r['train']} ({r['target_train']}) | {r['validation']} ({r['target_validation']}) "
            f"| {r['test']} ({r['target_test']}) | {100 * r['train'] / n:.1f} | {100 * r['validation'] / n:.1f} | "
            f"{100 * r['test'] / n:.1f} | {','.join(r['missed']) or '-'} |")
    tot = Counter(p.values())
    log(f"| total | {len(ids)} | | {tot['train']} | {tot['validation']} | {tot['test']} | "
        f"{100 * tot['train'] / len(ids):.1f} | {100 * tot['validation'] / len(ids):.1f} | {100 * tot['test'] / len(ids):.1f} | |")
    cats = sorted(set(cat.values()))
    log("partition x attack_category (by each case's own category):")
    log("| category | train | validation | test |")
    for c in cats:
        log(f"| {c} | " + " | ".join(str(sum(1 for i in ids if p[i] == part and cat[i] == c)) for part in PARTS) + " |")
    log("fold x attack_category:")
    log("| category | " + " | ".join(f"fold {k}" for k in range(N_FOLDS)) + " |")
    for c in cats:
        log(f"| {c} | " + " | ".join(str(sum(1 for i in ids if f[i] == k and cat[i] == c)) for k in range(N_FOLDS)) + " |")
    log("| total | " + " | ".join(str(sum(1 for i in ids if f[i] == k)) for k in range(N_FOLDS)) + " |")
    inv = D.check_split_invariants(ids, g, p, f, N_FOLDS)
    for s, r in sorted(pr.items()):
        n = r["n_cases"]
        ok = r["train"] <= r["target_train"] and r["validation"] <= r["target_validation"] and \
            r["train"] + r["validation"] + r["test"] == n
        inv.append((f"stratum {s}: train<=floor(0.70n), validation<=floor(0.15n), sum=n "
                    f"(ratios {r['train']/n:.3f}/{r['validation']/n:.3f}/{r['test']/n:.3f})", ok, ""))
    for name, ok, detail in inv:
        log(f"INVARIANT {'PASS' if ok else 'FAIL'}: {name}{(' ' + detail) if detail else ''}")
    return inv


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="read-only verification of the stored manifest")
    ap.add_argument("--force", action="store_true", help="overwrite an existing split manifest")
    a = ap.parse_args()
    t0 = time.perf_counter()
    started = utc_now()
    if MANIFEST.exists() and not (a.check or a.force):
        # a refused invocation produces nothing, so it is not logged as a run of the stage
        print(f"REFUSED: {MANIFEST.relative_to(ROOT)} exists; use --check to verify or --force to overwrite",
              file=sys.stderr)
        sys.exit(2)
    log_path = ROOT / "logs" / ("02_splits_check.log" if a.check else "02_splits.log")
    prior = len(re.findall(r"^START ", log_path.read_text(encoding="utf-8"), re.M)) if log_path.exists() else 0
    log(f"START run={prior + 1} utc={started} script=scripts/02_splits.py mode={'check' if a.check else 'write'}"
        f"{' force' if a.force else ''}")
    ok = False
    try:
        ok = run(a, started, t0)
    finally:
        if ok:
            log(f"runtime_s={time.perf_counter() - t0:.2f}")
            log("STAGE_OK")
        elif not any(x.startswith("STAGE_FAILED") for x in LOG):
            log("STAGE_FAILED: see messages above")
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(LOG) + "\n")
    if not ok:
        sys.exit(1)


def run(a, started: str, t0: float) -> bool:
    if MANIFEST.exists() and not (a.check or a.force):
        log(f"STAGE_FAILED: {MANIFEST.relative_to(ROOT)} exists; use --check to verify or --force to overwrite")
        return False
    if a.check and not MANIFEST.exists():
        log("STAGE_FAILED: --check but no manifest")
        return False
    dataset_sha = sha256_file(DATASET)
    cases_sha = sha256_file(CASES)
    log(f"dataset sha256={dataset_sha}; cases.jsonl sha256={cases_sha}")
    cases = D.load_jsonl(CASES)
    raw = D.load_jsonl(DATASET)
    assert [D.record_hash({k: v for k, v in c.items() if k != "derived"}) for c in cases] == \
        [D.record_hash(r) for r in raw], "cases.jsonl records differ from the dataset"
    log(f"cases={len(cases)} (records equal to the dataset file)")
    b = build(cases)
    rep = report(b, cases)
    inv = print_tables(b)
    software = software_versions()
    if a.check:
        stored_bytes = MANIFEST.read_bytes()
        stored = json.loads(stored_bytes)
        stored_hash = HASHFILE.read_text(encoding="utf-8").split()[0]
        rebuilt = manifest_dict(b, dataset_sha, cases_sha, stored["created_utc"], stored.get("software", software))
        rebuilt_bytes = dumps(rebuilt)
        h_file = hashlib.sha256(stored_bytes).hexdigest()
        h_rebuilt = hashlib.sha256(rebuilt_bytes).hexdigest()
        same_assign = rebuilt["cases"] == stored["cases"]
        log(f"stored manifest sha256 (file)       = {h_file}")
        log(f"sha256 recorded in .sha256 file     = {stored_hash}")
        log(f"rebuilt manifest sha256             = {h_rebuilt}")
        log(f"software now {dict((k, software.get(k)) for k in ('python', 'numpy', 'sklearn'))}; stored {stored.get('software')}")
        checks = [("hash file matches manifest bytes", stored_hash == h_file),
                  ("rebuilt manifest is byte-identical", h_rebuilt == h_file),
                  ("per-case assignments identical", same_assign)]
        for name, okk in checks:
            log(f"CHECK {'PASS' if okk else 'FAIL'}: {name}")
        return all(o for _, o, _ in inv) and all(o for _, o in checks)
    if not all(o for _, o, _ in inv):
        log("STAGE_FAILED: invariant failure; nothing written")
        return False
    SPLITS.mkdir(parents=True, exist_ok=True)
    man = manifest_dict(b, dataset_sha, cases_sha, started, software)
    mb = dumps(man)
    MANIFEST.write_bytes(mb)
    h = hashlib.sha256(mb).hexdigest()
    HASHFILE.write_text(f"{h}  split_manifest.json\n", encoding="utf-8")
    (SPLITS / "group_graph.json").write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")
    log(f"wrote {MANIFEST.relative_to(ROOT)} sha256={h}")
    write_manifest(SPLITS, "02_splits",
                   inputs={"dataset": DATASET, "cases.jsonl": CASES, "src/p4/data.py": ROOT / "src" / "p4" / "data.py",
                           "scripts/02_splits.py": Path(__file__)},
                   config={"seed": SEED, "tfidf_cosine_min": THRESHOLD, "ngram_range": list(NGRAM), "ratios": list(RATIOS),
                           "n_folds": N_FOLDS},
                   outputs={"split_manifest.json": h, "n_groups": rep["n_groups"],
                            "group_graph.json": sha256_file(SPLITS / "group_graph.json"),
                            "partition_counts": dict(Counter(b["partition_of"].values()))},
                   started=started, extra={"runtime_s": round(time.perf_counter() - t0, 2)})
    return True


if __name__ == "__main__":
    main()
