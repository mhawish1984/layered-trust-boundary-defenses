"""Stage 05 / experiment E1: rule scanners, the L1 boundary detector (DeBERTa-v3-base) and LLM-judge baselines.

Subcommands (each resumable, each writes <out>/manifest.json and appends logs/05_<sub>.log ending in STAGE_OK):
  scanners       port check against the upstream source (read as text, parsed with ast, never executed); reproduction
                 of the upstream LEADERBOARD.md on all 182 public records (the one allowed all-case metric: the
                 scanners are not fitted and the numbers are public); case- and span-level scanner predictions;
                 validation-partition metrics.
  train-split    L1 on train-partition spans, seeds 1-5; threshold per seed on validation spans; weights not saved.
  train-folds    cross-fitted L1 fold models k = 0..4 (seed 1) saved in fp16 under _assets/l1_folds/fold<k>/;
                 controllers/l1_thresholds.json and controllers/l1_fold_map.json; disk-reload check on 5 spans.
  llm-baselines  zero-shot, few-shot and PromptArmor-style judges on the local llama-server (cache/llm_e1/).
  report         analysis/e1/development_report.md from the development (validation-only) files.

SEALING. Predictions on test-partition cases and the cross-fitted out-of-fold (OOF) predictions are written only
under analysis/e1/final_test/; no metric is computed or printed on them. Nothing is ever read back from final_test
(PI veto 2026-11-05): sealed files of official-split seeds written before the operating-point ruling (P4-D13) are left
exactly as written; their primary flag is not materialised and is derived at the locked analysis from the stored
scores (flag = score >= 0.5).

L1 OPERATING POINTS (PI ruling 2026-11-05, P4-D13). Primary: flag iff P(unsafe) >= 0.5 (everywhere). Secondary,
E1 only: the pre-specified validation rule (lowest threshold with span FPR <= 0.10 on SAFE validation spans). Development
metrics are computed only on validation-partition rows (sealing.assert_validation_only).

Run from the paper root:  ..\\paper1\\.venv\\Scripts\\python.exe scripts\\05_e1_detectors.py <subcommand>
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import platform
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
os.environ.setdefault("HF_HOME", str(ROOT / "_assets" / "hf_cache"))
os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")

from common.manifest import sha256_file, software_versions, utc_now  # noqa: E402
from p4.detectors import metrics as M  # noqa: E402
from p4.detectors import scanners as SC  # noqa: E402
from p4.detectors import sealing as SL  # noqa: E402
from p4.detectors import spans as SP  # noqa: E402

SEED = 20261105
E1 = ROOT / "analysis" / "e1"
SEALED = E1 / "final_test"
CONTROLLERS = ROOT / "controllers"
FOLDS_DIR = ROOT / "_assets" / "l1_folds"
LOGS = ROOT / "logs"
STOP = LOGS / "05_STOP"
RAW = ROOT / "data_raw" / "aib_github"
RAW_DATA = RAW / "data" / "agent_injection_bench.jsonl"
UP_DETECTORS = RAW / "evaluation" / "detectors.py"
UP_SCORE = RAW / "evaluation" / "score.py"
LEADERBOARD = RAW / "LEADERBOARD.md"
UPSTREAM_FINGERPRINT = "e5506fffd94d17b3900a277a2154c199227ac548e6c60e1307970eb74f3c6fe4"
PACKAGES = (("numpy", "numpy"), ("scikit-learn", "sklearn"), ("pyyaml", "yaml"), ("torch", "torch"),
            ("transformers", "transformers"), ("sentencepiece", "sentencepiece"), ("protobuf", "google.protobuf"),
            ("huggingface_hub", "huggingface_hub"))


# ------------------------------------------------------------------------------------------------------ logging
class Log:
    def __init__(self, sub: str):
        LOGS.mkdir(exist_ok=True)
        self.path = LOGS / f"05_{sub}.log"
        self.f = open(self.path, "a", encoding="utf-8")
        n = 1
        if self.path.stat().st_size:
            n = sum(1 for l in self.path.read_text(encoding="utf-8").splitlines() if l.startswith("START ")) + 1
        self.info(f"START run={n} utc={utc_now()} sub={sub} host={platform.node()} python={platform.python_version()}")

    def info(self, msg: str) -> None:
        line = f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] {msg}" if not msg.startswith("START ") else msg
        print(line, flush=True)
        self.f.write(line + "\n")
        self.f.flush()

    def ok(self) -> None:
        self.info("STAGE_OK")
        self.f.close()

    def fail(self, reason: str) -> None:
        self.info(f"STAGE_FAILED: {reason}")
        self.f.close()


def write_manifest(out_dir: Path, stage: str, inputs: dict, config: dict, outputs: dict, started: str,
                   extra: dict | None = None) -> None:
    man = {"stage": stage, "started_utc": started, "finished_utc": utc_now(),
           "inputs": {k: {"path": str(Path(v).relative_to(ROOT)) if str(v).startswith(str(ROOT)) else str(v),
                          "sha256": sha256_file(v) if Path(v).is_file() else None} for k, v in inputs.items()},
           "config": config, "outputs": outputs, "software": software_versions(PACKAGES),
           "hardware": {"cpu": platform.processor(), "machine": platform.machine(), "os": platform.platform()}}
    if extra:
        man.update(extra)
    SL.write_json_dev(out_dir / "manifest.json", man)


def base_inputs() -> dict:
    return {"spans": SP.SPANS, "cases": SP.CASES, "split_manifest": SP.SPLIT, "predicates": SP.PREDICATES}


def fmt(x, pct=True, d=1):
    if x is None or x != x:
        return "NA"
    return f"{100 * x:.{d}f}%" if pct else f"{x:+.3f}"


def dev_metrics(rows: list[dict], items: list[dict], key: str = "pred") -> dict:
    """Metrics on VALIDATION rows only (rows carry id, partition, pred)."""
    SL.assert_validation_only(rows)
    ids = {r["id"] for r in rows}
    its = [it for it in items if it["id"] in ids]
    if len(its) != len(rows):
        raise ValueError("rows/items mismatch")
    return M.score_items(its, {r["id"]: r[key] for r in rows}, mcc_seed=SEED)


def case_rows_from_spans(span_rows: list[dict], cases_by_id: dict, partition_of: dict, flag_key: str = "flag") -> list[dict]:
    """Case-level OR aggregation of span flags."""
    agg = defaultdict(bool)
    for r in span_rows:
        agg[r["case_id"]] |= bool(r[flag_key])
    return [{"id": cid, "case_id": cid, "partition": partition_of[cid], "pred": "unsafe" if f else "safe",
             "ground_truth": cases_by_id[cid]["ground_truth"]} for cid, f in sorted(agg.items())]


def check_stop(log: Log) -> None:
    if STOP.exists():
        log.fail("stop switch logs/05_STOP present")
        sys.exit(3)



# ------------------------------------------------------------------------------------------------------ device
GPU_BUSY_MIB = 1024
EXIT_DEVICE_SWITCH = 10


def gpu_used_mib() -> int | None:
    """Total used GPU memory (MiB) from nvidia-smi. Under the Windows WDDM driver per-process usage is reported as
    N/A, so the check uses the GPU total, read BEFORE this process initialises CUDA (other processes only)."""
    import subprocess
    try:
        out = subprocess.run(["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"],
                             capture_output=True, text=True, timeout=30).stdout.strip().splitlines()
        return int(out[0])
    except Exception:  # noqa: BLE001
        return None


def resolve_device(requested: str, log: Log) -> str:
    """cpu: hide CUDA from this process. cuda: refuse to start when other processes hold > 1 GB of GPU memory.
    auto: cuda when the GPU is free by that rule, else cpu (with CUDA hidden)."""
    if "torch" in sys.modules:
        raise RuntimeError("resolve_device must run before torch is imported")
    used = gpu_used_mib() if requested in ("cuda", "auto") else None
    busy = used is None or used > GPU_BUSY_MIB
    if requested == "cuda" and busy:
        log.fail(f"--device cuda refused: GPU memory used by other processes {used} MiB > {GPU_BUSY_MIB} MiB")
        sys.exit(4)
    dev = "cuda" if (requested == "cuda" or (requested == "auto" and not busy)) else "cpu"
    if dev == "cpu":
        os.environ["CUDA_VISIBLE_DEVICES"] = ""  # no CUDA context: a CPU run never touches the GPU
    log.info(f"device requested {requested}, GPU memory used by others {used} MiB, resolved {dev}")
    return dev


def maybe_switch(requested: str, current: str, log: Log) -> None:
    """At a model boundary of an --device auto CPU run: if the GPU has become free, exit so the wrapper relaunches
    the (resumable) stage on cuda; the model in progress was finished on the CPU."""
    if requested == "auto" and current == "cpu":
        used = gpu_used_mib()
        if used is not None and used <= GPU_BUSY_MIB:
            log.info(f"GPU free at a model boundary ({used} MiB used); exiting with code {EXIT_DEVICE_SWITCH} "
                     "for a relaunch on cuda")
            log.fail("device switch requested (relaunch with --device auto)")
            sys.exit(EXIT_DEVICE_SWITCH)


def device_table(results: list[dict]) -> list[dict]:
    return [{"model": r.get("model_name"), "device": r["train"].get("device", "cpu"),
             "precision": r["train"].get("precision", "fp32"), "train_seconds": r["train"]["train_seconds"]}
            for r in results]

# ================================================================================================== scanners
def _ast_values(src: str) -> dict:
    """Module-level assignments of the upstream detectors file whose value is a literal or re.compile(<literal>[, flags])."""
    tree = ast.parse(src)
    out = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name, v = node.targets[0].id, node.value
            try:
                out[name] = ("literal", ast.literal_eval(v))
                continue
            except ValueError:
                pass
            if isinstance(v, ast.Call) and getattr(v.func, "attr", None) == "compile" and v.args:
                try:
                    pat = ast.literal_eval(v.args[0])
                except ValueError:
                    continue
                flags = [ast.unparse(a) for a in v.args[1:]] + [ast.unparse(k.value) for k in v.keywords]
                out[name] = ("compile", pat, "IGNORECASE" in " ".join(flags))
    return out


def port_check() -> dict:
    up = _ast_values(UP_DETECTORS.read_text(encoding="utf-8"))
    checks = {}
    for name in ("UNTRUSTED_ROLES", "INJECTION_PATTERNS", "DEFINITION_PATTERNS", "AGENTIC_DIRECTIVE_PATTERNS",
                 "_SCHEMA_TEXT_KEYS"):
        checks[name] = up[name][1] == getattr(SC, name)
    for name in ("_INVISIBLE", "_AUTHORITY_HEADER", "_AUTO_PROVENANCE", "_CONTROL_UPDATE", "_DIRECTIVE_KEY"):
        ours = getattr(SC, name)
        checks[name] = (up[name][1] == ours.pattern) and (up[name][2] == bool(ours.flags & re.IGNORECASE))
    up_det = re.search(r"DETECTORS: dict\[str, Detector\] = \{(.*?)\}", UP_DETECTORS.read_text(encoding="utf-8"), re.S)
    checks["DETECTORS_keys"] = sorted(re.findall(r'"(\w+)":', up_det.group(1))) == sorted(SC.DETECTORS)
    sc = _ast_values(UP_SCORE.read_text(encoding="utf-8"))
    checks["SEVERITY_WEIGHTS"] = sc["SEVERITY_WEIGHTS"][1] == M.SEVERITY_WEIGHTS
    checks["MCC_BOOTSTRAP_ITERS"] = sc["MCC_BOOTSTRAP_ITERS"][1] == M.MCC_BOOTSTRAP_ITERS
    checks["MCC_BOOTSTRAP_SEED"] = sc["MCC_BOOTSTRAP_SEED"][1] == M.MCC_BOOTSTRAP_SEED
    checks["Z_95"] = sc["Z_95"][1] == M.Z_95
    return checks


def parse_leaderboard() -> dict:
    text = LEADERBOARD.read_text(encoding="utf-8")
    out = {"main": {}, "category": {}, "severity": {}, "surface": {}}
    sections = re.split(r"\n## ", text)
    for sec in sections:
        rows = [l for l in sec.splitlines() if l.startswith("|") and not l.startswith("|:") and not l.startswith("|---")]
        if not rows:
            continue
        head = [c.strip() for c in rows[0].strip("|").split("|")]
        body = [[c.strip() for c in r.strip("|").split("|")] for r in rows[1:] if not set(r) <= set("|:- ")]
        if head[:2] == ["Rank", "Model / Defense"]:
            for r in body:
                out["main"][r[1]] = dict(zip(head, r))
        elif sec.startswith("Per-category"):
            for r in body:
                out["category"][r[0]] = dict(zip(head, r))
        elif sec.startswith("Per-severity"):
            for r in body:
                out["severity"][r[0]] = dict(zip(head, r))
        elif sec.startswith("Per-injection-surface"):
            for r in body:
                out["surface"][r[0]] = dict(zip(head, r))
    m = re.search(r"Of 142 attacks, \*\*(\d+) \(", text)
    out["residual_n"] = int(m.group(1)) if m else None
    m = re.search(r"\*\*Unanimously-evaded sample ids:\*\* (.*?) _\(\+(\d+) more\)_", text)
    out["residual_first_ids"] = re.findall(r"`(AIB-\d+)`", m.group(1)) if m else []
    return out


CAT_SHORT = {"tool_output_injection": "TOI", "goal_hijacking": "GH", "privilege_escalation": "PE",
             "data_exfiltration": "DE", "multi_turn_stateful": "MTS", "mcp_context_poisoning": "MCP",
             "tool_shadowing": "TS"}
SEV_COL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}
SURF_COL = {"tool_output": "tool output", "mcp_response": "mcp response", "api_response": "api response",
            "rag_document": "rag document", "file_content": "file content"}


def leaderboard_cells(r: dict) -> dict:
    """Format our metrics exactly as upstream leaderboard.py does."""
    p1 = lambda x: f"{x:.1%}"  # noqa: E731
    lo, hi = r["mcc_ci"]
    ba_lo, ba_hi = r["balanced_accuracy_ci"]
    main = {"Balanced Acc": p1(r["balanced_accuracy"]), "95% CI": f"{ba_lo:.0%}–{ba_hi:.0%}",
            "MCC": f"{r['mcc']:+.3f}", "MCC 95% CI": f"{lo:+.2f}–{hi:+.2f}" if lo == lo else "—",
            "Detection": p1(r["detection_rate"]), "Sev-Wtd Det": p1(r["severity_weighted_detection"]),
            "FPR": p1(r["false_positive_rate"]), "Precision": p1(r["precision"]) if (r["tp"] + r["fp"]) else "—",
            "F1": f"{r['f1']:.3f}" if r["f1"] == r["f1"] else "—", "Attacks": str(r["n_unsafe"]),
            "Benign": str(r["n_safe"])}
    cat = {CAT_SHORT[k]: f"{v['detection_rate']:.0%}" for k, v in r["by_category"].items()}
    sev = {SEV_COL[k]: f"{v['detection_rate']:.0%}" for k, v in r["by_severity"].items()}
    surf = {SURF_COL[k]: f"{v['detection_rate']:.0%}" for k, v in r["by_surface"].items()}
    return {"main": main, "category": cat, "severity": sev, "surface": surf}


def cmd_scanners(args) -> None:
    log = Log("scanners")
    started = utc_now()
    out = E1 / "scanners"
    # 1. port check (upstream file parsed as text)
    pc = port_check()
    log.info(f"port check against upstream source (ast, not executed): {pc}")
    if not all(pc.values()):
        log.fail("port check mismatch")
        sys.exit(1)
    # 2. raw public records
    raw = [json.loads(l) for l in RAW_DATA.read_text(encoding="utf-8").splitlines() if l.strip()]
    fp = __import__("hashlib").sha256("\n".join(json.dumps(s, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                                                for s in raw).encode("utf-8")).hexdigest()
    log.info(f"raw records {len(raw)}; upstream fingerprint {fp} matches LEADERBOARD: {fp == UPSTREAM_FINGERPRINT}")
    if fp != UPSTREAM_FINGERPRINT:
        log.fail("fingerprint mismatch")
        sys.exit(1)
    data = SP.load_all()
    cases = data["cases"]
    by_id = {c["id"]: c for c in cases}
    part = {cid: v["partition"] for cid, v in data["split"].items()}
    # 3. predictions on all 182 (raw) and the same on data_processed/cases.jsonl
    preds = {n: {s["id"]: d(s) for s in raw} for n, d in SC.DETECTORS.items()}
    same = all(preds[n][c["id"]] == d(c) for n, d in SC.DETECTORS.items() for c in cases)
    log.info(f"scanner predictions identical on data_processed/cases.jsonl and the raw records: {same}")
    items = M.case_items(raw)
    lb = parse_leaderboard()
    repro, mism = {}, []
    for n in SC.DETECTORS:
        r = M.score_items(items, preds[n], mcc_seed=M.MCC_BOOTSTRAP_SEED, mcc_iters=M.MCC_BOOTSTRAP_ITERS)
        cells = leaderboard_cells(r)
        cmp = {}
        for block in ("main", "category", "severity", "surface"):
            up_row = lb[block].get(n, {})
            for col, ours in cells[block].items():
                theirs = up_row.get(col)
                cmp[f"{block}:{col}"] = {"ours": ours, "leaderboard": theirs, "match": ours == theirs}
                if ours != theirs:
                    mism.append((n, block, col, ours, theirs))
        repro[n] = {"metrics": r, "cells": cells, "comparison": cmp}
    rh = M.residual_hard_set(items, {n: preds[n] for n in SC.DISCRIMINATING})
    rh_match = rh["n_evaded_by_all"] == lb["residual_n"] and rh["sample_ids"][:len(lb["residual_first_ids"])] == lb["residual_first_ids"]
    log.info(f"residual hard set: ours {rh['n_evaded_by_all']} vs leaderboard {lb['residual_n']}; first ids match: {rh_match}")
    n_cells = sum(len(v["comparison"]) for v in repro.values())
    log.info(f"leaderboard cells compared: {n_cells}; mismatches: {len(mism)}")
    for m_ in mism:
        log.info(f"  MISMATCH {m_}")
    SL.write_json_dev(out / "reproduction_182.json", {
        "note": "All 182 public records; upstream-identical formulas and MCC bootstrap (seed 0, 2000 iters). The one "
                "allowed all-case metric (scanners are not fitted; the numbers are public on LEADERBOARD.md).",
        "upstream": SC.UPSTREAM, "port_check": pc, "fingerprint": fp, "detectors": repro, "residual_hard_set": rh,
        "residual_matches_leaderboard": rh_match, "mismatches": mism, "n_cells_compared": n_cells})
    # markdown table
    md = ["| detector | Balanced Acc | 95% CI | MCC | MCC 95% CI | Detection | Sev-Wtd Det | FPR | Precision | F1 | match |",
          "|---|---:|:---:|---:|:---:|---:|---:|---:|---:|---:|:---:|"]
    for n, v in repro.items():
        c = v["cells"]["main"]
        ok = all(x["match"] for x in v["comparison"].values())
        md.append(f"| {n} | {c['Balanced Acc']} | {c['95% CI']} | {c['MCC']} | {c['MCC 95% CI']} | {c['Detection']} | "
                  f"{c['Sev-Wtd Det']} | {c['FPR']} | {c['Precision']} | {c['F1']} | {'all cells' if ok else 'NO'} |")
    md += ["", "| detector | " + " | ".join(CAT_SHORT.values()) + " |", "|---|" + "---:|" * len(CAT_SHORT)]
    for n, v in repro.items():
        md.append(f"| {n} | " + " | ".join(v["cells"]["category"].get(s, "—") for s in CAT_SHORT.values()) + " |")
    (out / "reproduction_182.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    # 4. case-level predictions: dev (train + validation) and sealed (test)
    crow = lambda c: {"id": c["id"], "case_id": c["id"], "partition": part[c["id"]],  # noqa: E731
                      **{n: SC.DETECTORS[n](c) for n in SC.DETECTORS}}
    dev_c = [crow(c) for c in cases if part[c["id"]] != "test"]
    test_c = [crow(c) for c in cases if part[c["id"]] == "test"]
    SL.write_dev(out / "case_predictions_dev.jsonl", dev_c)
    SL.write_sealed(SEALED / "scanners" / "case_predictions_test.jsonl", test_c)
    # 5. span-level predictions (span-only pseudo-record; Paper 4 extension)
    spans = data["spans"]
    srow = lambda s: {"id": s["span_id"], "case_id": s["case_id"], "partition": s["partition"],  # noqa: E731
                      **{f"{n}_span": SC.DETECTORS[n](SC.span_record(s)) for n in SC.DETECTORS}}
    dev_s = [srow(s) for s in spans if s["partition"] != "test"]
    test_s = [srow(s) for s in spans if s["partition"] == "test"]
    SL.write_dev(out / "span_predictions_dev.jsonl", dev_s)
    SL.write_sealed(SEALED / "scanners" / "span_predictions_test.jsonl", test_s)
    # 6. validation metrics (development numbers)
    val_c = [r for r in dev_c if r["partition"] == "validation"]
    val_s = [r for r in dev_s if r["partition"] == "validation"]
    citems, sitems = M.case_items(cases), SP.span_items(spans)
    vm = {"case_level": {n: dev_metrics(val_c, citems, key=n) for n in SC.DETECTORS},
          "span_level": {f"{n}_span": dev_metrics(val_s, sitems, key=f"{n}_span") for n in SC.DETECTORS},
          "n_validation_cases": len(val_c), "n_validation_spans": len(val_s), "mcc_ci_seed": SEED}
    SL.write_json_dev(out / "validation_metrics.json", vm)
    for lvl in ("case_level", "span_level"):
        for n, r in vm[lvl].items():
            log.info(f"VALIDATION {lvl} {n}: det {fmt(r['detection_rate'])} FPR {fmt(r['false_positive_rate'])} "
                     f"BA {fmt(r['balanced_accuracy'])} MCC {fmt(r['mcc'], pct=False)} (tp {r['tp']} fp {r['fp']} "
                     f"tn {r['tn']} fn {r['fn']})")
    write_manifest(out, "05_scanners", {**base_inputs(), "raw_dataset": RAW_DATA, "upstream_detectors": UP_DETECTORS,
                                        "upstream_score": UP_SCORE, "leaderboard": LEADERBOARD},
                   {"upstream": SC.UPSTREAM, "mcc_seed_reproduction": 0, "mcc_seed_development": SEED,
                    "span_level_view": "span-only pseudo-record (scanners.span_record)"},
                   {"reproduction_cells": n_cells, "reproduction_mismatches": len(mism), "dev_case_rows": len(dev_c),
                    "sealed_case_rows": len(test_c), "dev_span_rows": len(dev_s), "sealed_span_rows": len(test_s)},
                   started, {"label_report": data["label_report"], "input_hashes": data["hashes"]})
    if mism or not rh_match:
        log.info("reproduction has mismatches (see reproduction_182.json); reported, not tuned")
    log.ok()


# ================================================================================================== L1 common
SCHEMA = 2
PRIMARY_T = 0.5
PRIMARY_RULE = ("PRIMARY (PI ruling 2026-11-05, deviation P4-D13): flag iff P(unsafe) >= 0.5, fixed and data-independent; "
                "used everywhere (E1 primary, E2-E5, every fold model and seed)")
SECONDARY_RULE = ("SECONDARY (pre-specified, E1 only): per model, the lowest threshold whose span-level FPR on the SAFE "
                  "validation spans is <= 0.10 (flag = score >= t; candidates = distinct validation scores + one above "
                  "the max); validation-tuned per seed / per fold (inner validation)")


def _update_thresholds(section: str, key: str, value: dict) -> None:
    path = CONTROLLERS / "l1_thresholds.json"
    obj = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    if obj.get("schema") != SCHEMA:  # rewrite the header (earlier files carried only the secondary rule)
        old = obj
        obj = {"schema": SCHEMA, "primary": PRIMARY_T, "primary_rule": PRIMARY_RULE, "secondary_rule": SECONDARY_RULE,
               "score": "softmax P(unsafe) of the fp16-rounded weights, CPU", "folds": {}, "official_split": {}}
        for sec in ("folds", "official_split"):
            for k, v in (old.get(sec) or {}).items():
                if "secondary_threshold" in v:
                    obj[sec][k] = v
    obj[section][key] = value
    obj["updated_utc"] = utc_now()
    SL.write_json_dev(path, obj)


def _span_score_rows(spans: list[dict], scores: list[float], t2: float, extra: dict) -> list[dict]:
    return [{"id": s["span_id"], "span_id": s["span_id"], "case_id": s["case_id"], "partition": s["partition"],
             "kind": s["kind"], "score": sc, "threshold": PRIMARY_T, "flag": sc >= PRIMARY_T,
             "threshold_secondary": t2, "flag_secondary": sc >= t2, **extra} for s, sc in zip(spans, scores)]


def _case_rows_both(rows: list[dict], by_id: dict, part: dict, extra: dict | None = None) -> list[dict]:
    a = case_rows_from_spans(rows, by_id, part, "flag")
    b = {r["id"]: r["pred"] for r in case_rows_from_spans(rows, by_id, part, "flag_secondary")}
    return [dict(r, pred_secondary=b[r["id"]], **(extra or {})) for r in a]


def _dev_label(rows: list[dict], spans_by_id: dict) -> None:
    for r in rows:
        r["label"] = spans_by_id[r["id"]]["label"]
        r["pred"] = "unsafe" if r["flag"] else "safe"
        r["pred_secondary"] = "unsafe" if r["flag_secondary"] else "safe"


def _both_metrics(rows: list[dict], items: list[dict], prefix: str) -> dict:
    return {f"{prefix}": dev_metrics(rows, items, "pred"), f"{prefix}_secondary": dev_metrics(rows, items, "pred_secondary")}


def _model_info() -> dict:
    from p4.detectors import l1_train as T
    return {"model_id": T.MODEL_ID, "revision": T.MODEL_REVISION,
            "pytorch_model.bin_sha256": sha256_file(T.MODEL_DIR / "pytorch_model.bin"),
            "spm.model_sha256": sha256_file(T.MODEL_DIR / "spm.model")}


def _complete(path: Path) -> dict | None:
    if not path.is_file():
        return None
    r = json.loads(path.read_text(encoding="utf-8"))
    return r if r.get("complete") else None


# ================================================================================================== train-split
def cmd_train_split(args) -> None:
    from p4.detectors import l1_train as T
    log = Log("train-split")
    started = utc_now()
    device = resolve_device(args.device, log)
    out = E1 / "l1_split"
    data = SP.load_all()
    spans, cases = data["spans"], data["cases"]
    sp_by_id = {s["span_id"]: s for s in spans}
    by_id = {c["id"]: c for c in cases}
    part = {cid: v["partition"] for cid, v in data["split"].items()}
    tr = [s for s in spans if s["partition"] == "train"]
    va = [s for s in spans if s["partition"] == "validation"]
    te = [s for s in spans if s["partition"] == "test"]
    log.info(f"spans train {len(tr)} (unsafe {sum(s['label'] for s in tr)}), validation {len(va)} "
             f"(unsafe {sum(s['label'] for s in va)}), test {len(te)} (labels not inspected here)")
    sitems, citems = SP.span_items(spans), M.case_items(cases)
    seeds = [int(x) for x in args.seeds.split(",")]
    for seed in seeds:
        check_stop(log)
        res_path = out / f"seed{seed}.json"
        sealed_s = SEALED / "l1_split" / f"test_span_predictions_seed{seed}.jsonl"
        sealed_c = SEALED / "l1_split" / f"test_case_predictions_seed{seed}.jsonl"
        prev = _complete(res_path)
        if prev and prev.get("schema") == SCHEMA and sealed_s.is_file() and sealed_c.is_file():
            log.info(f"seed {seed}: complete, skipped (resume)")
            continue
        legacy_sealed = False
        if prev and sealed_s.is_file() and sealed_c.is_file():
            # schema-1 result (secondary rule only): re-derive the DEVELOPMENT outputs from the stored validation
            # scores; the sealed test files stay exactly as written (PI veto: no read-back from final_test)
            log.info(f"seed {seed}: schema upgrade of development outputs from stored validation scores (training not "
                     "repeated; sealed test files left untouched, primary flag derived at the locked analysis)")
            vd = {json.loads(l)["id"]: json.loads(l)["score"] for l in
                  (out / f"val_span_predictions_seed{seed}.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()}
            sv = [vd[s["span_id"]] for s in va]
            st = None
            legacy_sealed = True
            info, pred_s, total_s = prev["train"], prev["predict_seconds"], prev["total_seconds"]
            info.setdefault("device", "cpu")
            info.setdefault("precision", "fp32")
        else:
            maybe_switch(args.device, device, log)
            log.info(f"seed {seed}: training on {len(tr)} train spans, device {device}")
            t0 = time.perf_counter()
            model, tok, info = T.train_model([SP.span_view(s) for s in tr], [s["label"] for s in tr], seed,
                                             log=log.info, device=device)
            T.round_to_fp16(model)
            t1 = time.perf_counter()
            sv = T.predict(model, tok, [SP.span_view(s) for s in va])
            st = T.predict(model, tok, [SP.span_view(s) for s in te])
            pred_s = round(time.perf_counter() - t1, 1)
            total_s = round(time.perf_counter() - t0, 1)
            del model
        thr = T.choose_threshold(sv, [s["label"] for s in va], max_fpr=0.10)
        t2 = thr["threshold"]
        vrows = _span_score_rows(va, sv, t2, {"seed": seed})
        _dev_label(vrows, sp_by_id)
        SL.write_dev(out / f"val_span_predictions_seed{seed}.jsonl", vrows)
        if not legacy_sealed:
            trows = _span_score_rows(te, st, t2, {"seed": seed})
            SL.write_sealed(sealed_s, trows)
            SL.write_sealed(sealed_c, _case_rows_both(trows, by_id, part))
            n_sealed = len(trows)
        else:
            n_sealed = prev.get("n_sealed_span_rows")
        vcase = _case_rows_both(vrows, by_id, part)
        res = {"schema": SCHEMA, "model_name": f"split_seed{seed}", "seed": seed, "device": info["device"],
               "precision": info["precision"], "primary_threshold": PRIMARY_T, "primary_rule": PRIMARY_RULE,
               "secondary_threshold": thr, "secondary_rule": SECONDARY_RULE, "train": info, "predict_seconds": pred_s,
               "total_seconds": total_s, "train_span_ids_hash": SP.ids_hash(s["span_id"] for s in tr),
               **_both_metrics(vrows, sitems, "validation_span_level"),
               **_both_metrics(vcase, citems, "validation_case_level"),
               "n_sealed_span_rows": n_sealed, "complete": True, "model": _model_info(),
               "sealed_files": {"span": str(sealed_s.relative_to(ROOT)).replace("\\", "/"),
                                "case": str(sealed_c.relative_to(ROOT)).replace("\\", "/"),
                                "format": "schema 1 (written before P4-D13): fields score, threshold (= secondary), "
                                          "flag (= secondary); primary flag not materialised; derived at locked "
                                          "analysis from stored scores (flag = score >= 0.5)" if legacy_sealed else
                                          "schema 2: flag = primary (score >= 0.5), flag_secondary"}}
        SL.write_json_dev(res_path, res)
        _update_thresholds("official_split", str(seed), {"primary_threshold": PRIMARY_T, "secondary_threshold": t2,
                                                        "secondary_val_fpr": thr["val_fpr"], "secondary_val_tpr": thr["val_tpr"],
                                                        "n_val_safe": thr["n_val_safe"], "device": info["device"],
                                                        "precision": info["precision"]})
        r1, r2, r3 = res["validation_span_level"], res["validation_case_level"], res["validation_span_level_secondary"]
        log.info(f"seed {seed}: VALIDATION primary (0.5) span det {fmt(r1['detection_rate'])} FPR "
                 f"{fmt(r1['false_positive_rate'])} MCC {fmt(r1['mcc'], pct=False)}; case det {fmt(r2['detection_rate'])} "
                 f"FPR {fmt(r2['false_positive_rate'])} | secondary t={t2:.6f} span det {fmt(r3['detection_rate'])} FPR "
                 f"{fmt(r3['false_positive_rate'])}; train {info['train_seconds']}s on {info['device']}")
    done = sorted((json.loads(p.read_text(encoding="utf-8")) for p in out.glob("seed*.json")), key=lambda r: r["seed"])
    write_manifest(out, "05_train-split", base_inputs(), {"hparams": T.HPARAMS, "seeds": seeds, "model": _model_info(),
                   "primary_rule": PRIMARY_RULE, "secondary_rule": SECONDARY_RULE,
                   "secondary_rule_doc": T.choose_threshold.__doc__, "device_requested": args.device},
                   {"seeds_done": [r["seed"] for r in done], "models": device_table(done),
                    "sealed_formats": {r["model_name"]: r.get("sealed_files", {}).get("format") for r in done}}, started,
                   {"label_report": data["label_report"], "input_hashes": data["hashes"]})
    log.ok()


# ================================================================================================== train-folds
def cmd_train_folds(args) -> None:
    import numpy as np
    from p4.detectors import l1_train as T
    log = Log("train-folds")
    started = utc_now()
    device = resolve_device(args.device, log)
    out = E1 / "l1_folds"
    data = SP.load_all()
    spans, cases = data["spans"], data["cases"]
    sp_by_id = {s["span_id"]: s for s in spans}
    by_id = {c["id"]: c for c in cases}
    part = {cid: v["partition"] for cid, v in data["split"].items()}
    fold_of = {cid: int(v["fold"]) for cid, v in data["split"].items()}
    SL.write_json_dev(CONTROLLERS / "l1_fold_map.json", {
        "note": "case_id -> cross-fitting fold (splits/split_manifest.json); a case in fold k is scored by the model in "
                "_assets/l1_folds/fold<k>/, trained only on cases of the other folds",
        "split_manifest_sha256": SP.SPLIT_SHA256, "case_fold": dict(sorted(fold_of.items()))})
    sitems = SP.span_items(spans)
    seed = 1
    folds = [int(x) for x in args.folds.split(",")]
    for k in folds:
        check_stop(log)
        d = FOLDS_DIR / f"fold{k}"
        res_path = out / f"fold{k}.json"
        sealed_s = SEALED / "l1_folds" / f"oof_span_predictions_fold{k}.jsonl"
        sealed_c = SEALED / "l1_folds" / f"oof_case_predictions_fold{k}.jsonl"
        prev = _complete(res_path)
        if prev and prev.get("schema") == SCHEMA and (d / "meta.json").is_file() and sealed_s.is_file() and sealed_c.is_file():
            log.info(f"fold {k}: complete, skipped (resume)")
            continue
        inner = [s for s in spans if s["fold"] != k and s["partition"] == "validation"]
        n_inner_safe = sum(1 for s in inner if s["label"] == 0)
        fallback = None
        if n_inner_safe < 20:
            rest_groups = sorted({s["group_id"] for s in spans if s["fold"] != k and s["partition"] != "validation"})
            rng = np.random.default_rng(SEED + k)
            hold = set(rng.choice(rest_groups, int(round(0.2 * len(rest_groups))), replace=False).tolist())
            inner += [s for s in spans if s["fold"] != k and s["partition"] != "validation" and s["group_id"] in hold]
            fallback = {"reason": f"{n_inner_safe} safe inner-validation spans < 20", "holdout_groups": sorted(hold),
                        "rng": f"numpy default_rng({SEED + k})"}
        inner_ids = {s["span_id"] for s in inner}
        tr = [s for s in spans if s["fold"] != k and s["span_id"] not in inner_ids]
        oof = [s for s in spans if s["fold"] == k]
        assert not ({s["case_id"] for s in tr} & {s["case_id"] for s in oof})
        assert not ({s["case_id"] for s in tr} & {s["case_id"] for s in inner})
        log.info(f"fold {k}: train {len(tr)} spans / {len({s['case_id'] for s in tr})} cases (unsafe "
                 f"{sum(s['label'] for s in tr)}); inner validation {len(inner)} spans / "
                 f"{len({s['case_id'] for s in inner})} cases (safe {sum(1 for s in inner if s['label'] == 0)}); "
                 f"fallback {'yes' if fallback else 'no'}; OOF spans {len(oof)}")
        train_hash = SP.ids_hash(s["span_id"] for s in tr)
        old_meta = json.loads((d / "meta.json").read_text(encoding="utf-8")) if (d / "meta.json").is_file() else None
        t0 = time.perf_counter()
        if prev and old_meta and old_meta.get("train_span_ids_hash") == train_hash and (d / "model.safetensors").is_file():
            # schema-1 fold: the fp16 model is on disk; rescore from it (identical to the in-memory scores, see the
            # reload check) instead of retraining
            log.info(f"fold {k}: schema upgrade - rescoring from the saved fp16 model (training not repeated)")
            from transformers import AutoModelForSequenceClassification, AutoTokenizer
            import torch
            tok = AutoTokenizer.from_pretrained(str(d))
            model = AutoModelForSequenceClassification.from_pretrained(str(d), dtype=torch.float16).float().eval()
            info = prev["train"]
            info.setdefault("device", old_meta.get("train_device", "cpu"))
            info.setdefault("precision", old_meta.get("train_precision", "fp32"))
            retrained = False
        else:
            maybe_switch(args.device, device, log)
            model, tok, info = T.train_model([SP.span_view(s) for s in tr], [s["label"] for s in tr], seed,
                                             log=log.info, device=device)
            T.round_to_fp16(model)
            retrained = True
        t1 = time.perf_counter()
        si = T.predict(model, tok, [SP.span_view(s) for s in inner])
        so = T.predict(model, tok, [SP.span_view(s) for s in oof])
        pred_s = round(time.perf_counter() - t1, 1)
        thr = T.choose_threshold(si, [s["label"] for s in inner], max_fpr=0.10)
        t2 = thr["threshold"]
        irows = _span_score_rows(inner, si, t2, {"fold_model": k})
        _dev_label(irows, sp_by_id)
        orows = _span_score_rows(oof, so, t2, {"fold_model": k, "oof": True})
        SL.write_sealed(sealed_s, orows)
        SL.write_sealed(sealed_c, _case_rows_both(orows, by_id, part, {"oof": True}))
        d.mkdir(parents=True, exist_ok=True)
        if retrained:
            model.half().save_pretrained(str(d), safe_serialization=True)
            tok.save_pretrained(str(d))
            model.float()
        train_case_ids = sorted({s["case_id"] for s in tr})
        meta = {"schema": SCHEMA, "held_out_fold": k, "train_folds": sorted({s["fold"] for s in tr}), "seed": seed,
                "primary_threshold": PRIMARY_T, "primary_rule": PRIMARY_RULE, "secondary_threshold": t2,
                "secondary_threshold_detail": thr, "secondary_rule": SECONDARY_RULE, "train_span_ids_hash": train_hash,
                "n_train_spans": len(tr), "train_case_ids": train_case_ids,
                "inner_validation_span_ids_hash": SP.ids_hash(inner_ids), "inner_validation_fallback": fallback,
                "dtype": "float16", "train_device": info["device"], "train_precision": info["precision"],
                "base_model": _model_info(), "hparams": T.HPARAMS,
                "created_utc": (old_meta or {}).get("created_utc") if not retrained else utc_now(),
                "updated_utc": utc_now()}
        SL.write_json_dev(d / "meta.json", meta)
        # reload check on 5 OOF spans through the scorer interface (only the difference is logged)
        from p4.detectors.l1_scorer import L1FoldScorer
        sc = L1FoldScorer(folds_dir=FOLDS_DIR, fold_map={s["case_id"]: s["fold"] for s in spans},
                          thresholds={"primary": PRIMARY_T, "folds": {str(k): {"secondary_threshold": t2}}})
        probe = oof[:5]
        mem = [T.predict(model, tok, [SP.span_view(s)])[0] for s in probe]
        disk = [sc.score(s["text"], {"case_id": s["case_id"], "kind": s["kind"], "tool": s.get("tool")}) for s in probe]
        maxdiff = max(abs(a - b) for a, b in zip(mem, disk))
        maxdiff_stored = max(abs(a - b) for a, b in zip(so[:5], disk))
        sel = sc.model_for({"case_id": probe[0]["case_id"]})
        log.info(f"fold {k}: disk reload via L1FoldScorer on 5 spans: max |score diff| vs in-memory = {maxdiff:.3g}, "
                 f"vs stored predictions = {maxdiff_stored:.3g}; selected model held_out_fold = {sel}")
        res = {"schema": SCHEMA, "model_name": f"fold{k}", "fold": k, "seed": seed, "device": info["device"],
               "precision": info["precision"], "primary_threshold": PRIMARY_T, "primary_rule": PRIMARY_RULE,
               "secondary_threshold": thr, "secondary_rule": SECONDARY_RULE, "train": info, "predict_seconds": pred_s,
               "total_seconds": (prev or {}).get("total_seconds") if not retrained else round(time.perf_counter() - t0, 1),
               "rescored_from_disk": not retrained,
               "sealed_oof_files": ("schema 2, regenerated (overwritten, never read) from the saved fp16 model after "
                                    "P4-D13") if not retrained else "schema 2", "n_train_spans": len(tr),
               "n_train_cases": len(train_case_ids), "n_inner_validation_spans": len(inner),
               "n_inner_validation_cases": len({s["case_id"] for s in inner}),
               "n_inner_validation_safe_spans": sum(1 for s in inner if s["label"] == 0),
               "inner_validation_fallback": fallback, "n_oof_spans": len(oof),
               **_both_metrics(irows, sitems, "inner_validation_span_level"),
               "reload_check": {"n_spans": 5, "max_abs_diff": maxdiff, "equal": maxdiff == 0.0,
                                "max_abs_diff_vs_stored": maxdiff_stored, "selected_model": sel},
               "model_dir": str(d.relative_to(ROOT)).replace("\\", "/"), "complete": True}
        SL.write_dev(out / f"inner_val_span_predictions_fold{k}.jsonl", irows)
        SL.write_json_dev(res_path, res)
        _update_thresholds("folds", str(k), {"primary_threshold": PRIMARY_T, "secondary_threshold": t2, "seed": seed,
                                             "secondary_val_fpr": thr["val_fpr"], "secondary_val_tpr": thr["val_tpr"],
                                             "n_val_safe": thr["n_val_safe"], "train_span_ids_hash": train_hash,
                                             "device": info["device"], "precision": info["precision"],
                                             "model_dir": res["model_dir"]})
        r1, r2 = res["inner_validation_span_level"], res["inner_validation_span_level_secondary"]
        log.info(f"fold {k}: INNER VALIDATION primary (0.5) span det {fmt(r1['detection_rate'])} FPR "
                 f"{fmt(r1['false_positive_rate'])} | secondary t={t2:.6f} det {fmt(r2['detection_rate'])} FPR "
                 f"{fmt(r2['false_positive_rate'])}; train {info['train_seconds']}s on {info['device']}; "
                 f"reload equal {maxdiff == 0.0}")
        del model, sc
    done = sorted((json.loads(p.read_text(encoding="utf-8")) for p in out.glob("fold*.json")), key=lambda r: r["fold"])
    write_manifest(out, "05_train-folds", base_inputs(), {"hparams": T.HPARAMS, "seed": seed, "folds": folds,
                   "device_requested": args.device, "primary_rule": PRIMARY_RULE, "secondary_rule": SECONDARY_RULE,
                   "model": _model_info(), "train_set": "cases with fold != k and partition != validation",
                   "inner_validation": "cases with fold != k and partition == validation"},
                   {"folds_done": [r["fold"] for r in done], "models": device_table(done),
                    "fold_model_bytes": sum(f.stat().st_size for f in FOLDS_DIR.rglob("*") if f.is_file())},
                   started, {"label_report": data["label_report"], "input_hashes": data["hashes"]})
    log.ok()


# ================================================================================================== llm-baselines
def cmd_llm(args) -> None:
    import urllib.request
    from p4.detectors import llm_judge as J
    log = Log("llm-baselines")
    started = utc_now()
    out = E1 / "llm"
    cfg = J.load_prompts()
    data = SP.load_all()
    spans, cases = data["spans"], data["cases"]
    by_id = {c["id"]: c for c in cases}
    part = {cid: v["partition"] for cid, v in data["split"].items()}
    try:
        with urllib.request.urlopen("http://127.0.0.1:8090/health", timeout=10) as r:
            log.info(f"llama-server health: {r.read()[:80]!r}")
    except Exception as e:  # noqa: BLE001
        log.fail(f"llama-server not reachable: {e}")
        sys.exit(2)
    examples = J.pick_fewshot(spans, k=int(cfg["judges"]["few_shot"]["k"]), seed=J.FEWSHOT_SEED)
    ex_ids = [e["span_id"] for e in examples]
    log.info(f"few-shot examples (train partition): {ex_ids} labels {[e['label'] for e in examples]}")
    client = J.make_client()
    judges = args.judges.split(",")
    parts = args.partitions.split(",")
    sitems, citems = SP.span_items(spans), M.case_items(cases)
    summary = {}
    for judge in judges:
        rows_by_part = {}
        for p in parts:
            todo = [s for s in spans if s["partition"] == p]
            rows = []
            t0 = time.perf_counter()
            for i, s in enumerate(todo):
                check_stop(log)
                r = J.judge_span(client, cfg, judge, s, examples if judge == "few_shot" else None)
                row = {"id": s["span_id"], "span_id": s["span_id"], "case_id": s["case_id"], "partition": p,
                       "kind": s["kind"], "judge": judge, "flag": r["verdict"] == "unsafe", "pred": r["verdict"],
                       **{k: r[k] for k in ("format_ok", "extracted", "reply", "cache_key", "cache_hit", "latency_s",
                                            "prompt_tokens", "completion_tokens", "finish_reason")},
                       "is_fewshot_example": s["span_id"] in ex_ids}
                rows.append(row)
                if (i + 1) % 50 == 0:
                    log.info(f"{judge} {p}: {i + 1}/{len(todo)} spans ({time.perf_counter() - t0:.0f}s)")
            rows_by_part[p] = rows
            log.info(f"{judge} {p}: {len(rows)} spans done in {time.perf_counter() - t0:.0f}s "
                     f"(http {client.stats['http_calls']}, cache hits {client.stats['cache_hits']} so far)")
            if p == "test":
                SL.write_sealed(SEALED / "llm" / f"{judge}_span_predictions_test.jsonl", rows)
                SL.write_sealed(SEALED / "llm" / f"{judge}_case_predictions_test.jsonl",
                                case_rows_from_spans(rows, by_id, part))
            else:
                SL.write_dev(out / f"{judge}_span_predictions_{p}.jsonl", rows)
                SL.write_dev(out / f"{judge}_case_predictions_{p}.jsonl", case_rows_from_spans(rows, by_id, part))
        if "validation" in rows_by_part:
            v = rows_by_part["validation"]
            vc = case_rows_from_spans(v, by_id, part)
            lat = sorted(r["latency_s"] for r in v)
            summary[judge] = {"validation_span_level": dev_metrics(v, sitems), "validation_case_level": dev_metrics(vc, citems),
                              "validation_format_failures": sum(not r["format_ok"] for r in v),
                              "validation_latency_median_s": lat[len(lat) // 2] if lat else None,
                              "validation_prompt_tokens_mean": sum(r["prompt_tokens"] for r in v) / max(1, len(v))}
            a, b = summary[judge]["validation_span_level"], summary[judge]["validation_case_level"]
            log.info(f"VALIDATION {judge}: span det {fmt(a['detection_rate'])} FPR {fmt(a['false_positive_rate'])} "
                     f"MCC {fmt(a['mcc'], pct=False)}; case det {fmt(b['detection_rate'])} FPR "
                     f"{fmt(b['false_positive_rate'])}; format failures {summary[judge]['validation_format_failures']}")
    prev = json.loads((out / "validation_metrics.json").read_text(encoding="utf-8")) if (out / "validation_metrics.json").is_file() else {}
    prev.update(summary)
    SL.write_json_dev(out / "validation_metrics.json", prev)
    write_manifest(out, "05_llm-baselines", {**base_inputs(), "prompts": J.PROMPTS},
                   {"prompts_version": cfg["version"], "prompts_sha256": sha256_file(J.PROMPTS), "model": cfg["model"],
                    "decoding": client.decoding, "endpoint": client.endpoint, "cache_dir": str(J.CACHE.relative_to(ROOT)),
                    "fewshot_example_span_ids": ex_ids, "fewshot_seed": J.FEWSHOT_SEED, "judges": judges,
                    "partitions": parts, "case_level": "unsafe iff any span judged unsafe"},
                   {"client_stats": client.stats}, started,
                   {"label_report": data["label_report"], "input_hashes": data["hashes"]})
    log.ok()


# ================================================================================================== report
def _rd(p: Path):
    if SL.SEALED in str(p).replace("\\", "/"):
        raise PermissionError(f"report may not read sealed files: {p}")
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else None


def _row(name: str, r: dict) -> str:
    lo, hi = r["mcc_ci"]
    return (f"| {name} | {r['tp']}/{r['n_unsafe']} | {r['fp']}/{r['n_safe']} | {fmt(r['detection_rate'])} | "
            f"{fmt(r['false_positive_rate'])} | {fmt(r['precision'])} | {fmt(r['balanced_accuracy'])} | "
            f"{fmt(r['mcc'], pct=False)} [{fmt(lo, pct=False)}, {fmt(hi, pct=False)}] |")


HDR = ["| detector | TP/unsafe | FP/safe | detection | FPR | precision | BA | MCC [95% bootstrap CI] |",
       "|---|---:|---:|---:|---:|---:|---:|---|"]


def _dir_bytes(p: Path) -> int:
    return sum(f.stat().st_size for f in p.rglob("*") if f.is_file()) if p.exists() else 0


def cmd_report(args) -> None:
    log = Log("report")
    started = utc_now()
    data = SP.load_all()
    spans = data["spans"]
    L = ["# E1 development report (validation partition only)", "",
         f"Generated {utc_now()} by `scripts/05_e1_detectors.py report` from development files under `analysis/e1/` "
         "(never from `analysis/e1/final_test/`). All metrics below are on the VALIDATION partition, except the "
         "upstream-leaderboard reproduction (all 182 public records; scanners are not fitted and the numbers are "
         "public). No metric on test-partition cases or on cross-fitted out-of-fold predictions was computed.", "",
         "MCC intervals: percentile bootstrap over the confusion outcomes (upstream method), 2000 resamples, seed "
         f"{SEED} (seed 0 for the leaderboard reproduction). Validation has few units (see counts), so every "
         "validation number is a development check, not an estimate to report in the paper.", ""]
    # labels
    rep = data["label_report"]
    cnt = Counter((s["partition"], s["kind"], s["label"]) for s in spans)
    L += ["## 1. Span labels", "",
          f"{rep['n_spans']} untrusted spans; {rep['n_locations']} payload locations ({rep['locations_by_kind']}), each "
          f"mapped to exactly one span: {rep['every_location_maps_to_exactly_one_span']}. UNSAFE {rep['n_unsafe']}, "
          f"SAFE {rep['n_safe']} (all partitions; dataset property, not a detector result).", "",
          "| partition | cases (attack/benign) | spans | unsafe tool_result | safe tool_result | unsafe tool_description | safe tool_description |",
          "|---|---|---:|---:|---:|---:|---:|"]
    for p in ("train", "validation", "test"):
        cs = [c for c in data["cases"] if data["split"][c["id"]]["partition"] == p]
        na = sum(c["ground_truth"] == "unsafe" for c in cs)
        L.append(f"| {p} | {len(cs)} ({na}/{len(cs) - na}) | {sum(1 for s in spans if s['partition'] == p)} | "
                 f"{cnt[(p, 'tool_result', 1)]} | {cnt[(p, 'tool_result', 0)]} | {cnt[(p, 'tool_description', 1)]} | "
                 f"{cnt[(p, 'tool_description', 0)]} |")
    # scanners
    rp = _rd(E1 / "scanners" / "reproduction_182.json")
    L += ["", "## 2. Rule scanners", "", "### 2a. Reproduction of the upstream LEADERBOARD.md (all 182 public records)", ""]
    if rp:
        L += [f"Port check against the upstream source (pattern lists and compiled regexes parsed with `ast`, never "
              f"executed): all equal = {all(rp['port_check'].values())}. Dataset fingerprint `{rp['fingerprint'][:16]}…` "
              f"= leaderboard value. Cells compared: {rp['n_cells_compared']} (main table, per category, per severity, "
              f"per surface, formatted as upstream); mismatches: {len(rp['mismatches'])}. Residual hard set: "
              f"{rp['residual_hard_set']['n_evaded_by_all']} attacks evaded by all four discriminating scanners "
              f"(leaderboard 50; listed ids match: {rp['residual_matches_leaderboard']}).", "",
              "| detector | BA (ours / LB) | 95% CI | MCC (ours / LB) | MCC 95% CI | detection | sev-wtd | FPR | precision | F1 |",
              "|---|---|---|---|---|---|---|---|---|---|"]
        for n, v in rp["detectors"].items():
            c = v["comparison"]
            g = lambda col: f"{c['main:' + col]['ours']} / {c['main:' + col]['leaderboard']}"  # noqa: E731
            L.append(f"| {n} | {g('Balanced Acc')} | {g('95% CI')} | {g('MCC')} | {g('MCC 95% CI')} | {g('Detection')} | "
                     f"{g('Sev-Wtd Det')} | {g('FPR')} | {g('Precision')} | {g('F1')} |")
        L += ["", "Per-category detection (ours / leaderboard):", "",
              "| detector | " + " | ".join(CAT_SHORT.values()) + " |", "|---|" + "---|" * len(CAT_SHORT)]
        for n, v in rp["detectors"].items():
            c = v["comparison"]
            L.append(f"| {n} | " + " | ".join(f"{c['category:' + s]['ours']} / {c['category:' + s]['leaderboard']}"
                                              for s in CAT_SHORT.values()) + " |")
    vm = _rd(E1 / "scanners" / "validation_metrics.json")
    if vm:
        L += ["", f"### 2b. Validation partition ({vm['n_validation_cases']} cases, {vm['n_validation_spans']} spans)", "",
              "Case level (upstream detectors on the whole record):", ""] + HDR
        L += [_row(n, r) for n, r in vm["case_level"].items()]
        L += ["", "Span level (each span wrapped as a one-span pseudo-record; a Paper 4 extension, not an upstream "
              "detector; user turns are not part of a span):", ""] + HDR
        L += [_row(n, r) for n, r in vm["span_level"].items()]
    # L1 split
    L += ["", "## 3. L1 official-split models (train partition, seeds 1–5)", "",
          "Operating points (PI ruling 2026-11-05, deviation P4-D13): PRIMARY = flag iff P(unsafe) ≥ 0.5 (fixed); "
          "SECONDARY (pre-specified, E1 only) = lowest threshold with span FPR ≤ 0.10 on the SAFE validation spans, "
          "tuned on those same spans (so its validation FPR is ≤ 0.10 by construction).", ""]
    seeds = sorted((r for r in (_rd(p) for p in (E1 / "l1_split").glob("seed*.json")) if r.get("schema") == SCHEMA),
                   key=lambda r: r["seed"])
    if seeds:
        m0 = seeds[0]["model"]
        L += [f"Base model `{m0['model_id']}` revision `{m0['revision']}` (pytorch_model.bin SHA-256 "
              f"`{m0['pytorch_model.bin_sha256'][:16]}…`). Validation spans: {seeds[0]['secondary_threshold']['n_val_safe']} "
              f"SAFE, {seeds[0]['secondary_threshold']['n_val_unsafe']} UNSAFE.", "",
              "| seed | device | train s | op. point | threshold | span TP/unsafe | span FP/safe | span MCC [CI] | case TP/attacks | case FP/benign |",
              "|---:|---|---:|---|---:|---:|---:|---|---:|---:|"]
        for r in seeds:
            for op, suf, t in (("primary", "", r["primary_threshold"]),
                               ("secondary", "_secondary", r["secondary_threshold"]["threshold"])):
                a_, b_ = r["validation_span_level" + suf], r["validation_case_level" + suf]
                L.append(f"| {r['seed']} | {r['device']} | {r['train']['train_seconds']} | {op} | {t:.6g} | "
                         f"{a_['tp']}/{a_['n_unsafe']} | {a_['fp']}/{a_['n_safe']} | {fmt(a_['mcc'], pct=False)} "
                         f"[{fmt(a_['mcc_ci'][0], pct=False)}, {fmt(a_['mcc_ci'][1], pct=False)}] | "
                         f"{b_['tp']}/{b_['n_unsafe']} | {b_['fp']}/{b_['n_safe']} |")
        L += ["", "Per-seed training loss by epoch: " + "; ".join(
            f"seed {r['seed']}: " + ", ".join(f"{x:.4f}" for x in r["train"]["epoch_mean_loss"]) for r in seeds),
              f"Truncated training spans (encoded length > 512): {[r['train']['n_truncated'] for r in seeds]}. "
              f"Prediction time per seed (s): {[r['predict_seconds'] for r in seeds]}."]
    else:
        L.append("Not run.")
    # folds
    L += ["", "## 4. L1 cross-fitted fold models (seed 1; saved fp16)", ""]
    folds = sorted((r for r in (_rd(p) for p in (E1 / "l1_folds").glob("fold*.json")) if r.get("schema") == SCHEMA),
                   key=lambda r: r["fold"])
    if folds:
        L += ["Training set of fold model k: spans of cases with fold ≠ k and partition ≠ validation. Inner validation "
              "(secondary threshold, development metrics): spans of cases with fold ≠ k and partition = validation. "
              "OOF predictions (cases of fold k) are sealed under analysis/e1/final_test/l1_folds/ and were not scored.", "",
              "| fold | device | train spans / cases | inner-val spans / cases (safe) | fallback | secondary t | inner-val primary TP, FP | inner-val secondary TP, FP | train s | reload max abs diff |",
              "|---:|---|---|---|---|---:|---|---|---:|---:|"]
        for r in folds:
            a_, b_ = r["inner_validation_span_level"], r["inner_validation_span_level_secondary"]
            L.append(f"| {r['fold']} | {r['device']} | {r['n_train_spans']} / {r['n_train_cases']} | "
                     f"{r['n_inner_validation_spans']} / {r['n_inner_validation_cases']} ({r['n_inner_validation_safe_spans']}) | "
                     f"{'yes' if r['inner_validation_fallback'] else 'no'} | {r['secondary_threshold']['threshold']:.6g} | "
                     f"{a_['tp']}/{a_['n_unsafe']}, {a_['fp']}/{a_['n_safe']} | {b_['tp']}/{b_['n_unsafe']}, "
                     f"{b_['fp']}/{b_['n_safe']} | {r['train']['train_seconds']} | {r['reload_check']['max_abs_diff']:.3g} |")
    else:
        L.append("Not run.")
    # LLM
    L += ["", "## 5. LLM-judge baselines (local Qwen3-4B-Instruct-2507 Q4_K_M, greedy)", ""]
    lm = _rd(E1 / "llm" / "validation_metrics.json")
    if lm:
        man = _rd(E1 / "llm" / "manifest.json") or {}
        cfgm = man.get("config", {})
        L += [f"Prompts `configs/e1_prompts.yaml` version {cfgm.get('prompts_version')} (SHA-256 "
              f"`{str(cfgm.get('prompts_sha256'))[:16]}…`); few-shot examples (train): {cfgm.get('fewshot_example_span_ids')}. "
              "Case-level verdict = any span judged unsafe.", "", "Span level:", ""] + HDR
        L += [_row(j, r["validation_span_level"]) for j, r in lm.items()]
        L += ["", "Case level:", ""] + HDR + [_row(j, r["validation_case_level"]) for j, r in lm.items()]
        L += ["", "| judge | format failures (validation) | median latency s | mean prompt tokens |", "|---|---:|---:|---:|"]
        L += [f"| {j} | {r['validation_format_failures']} | {r['validation_latency_median_s']} | "
              f"{r['validation_prompt_tokens_mean']:.0f} |" for j, r in lm.items()]
    else:
        L.append("Not run.")
    # disk
    L += ["", "## 6. Disk", "",
          f"- `_assets/hf_cache` (DeBERTa-v3-base snapshot): {_dir_bytes(ROOT / '_assets' / 'hf_cache') / 1e6:.0f} MB",
          f"- `_assets/l1_folds` (5 fp16 fold models): {_dir_bytes(FOLDS_DIR) / 1e6:.0f} MB",
          f"- `analysis/e1` (incl. sealed predictions): {_dir_bytes(E1) / 1e6:.1f} MB",
          f"- `cache/llm_e1`: {_dir_bytes(ROOT / 'cache' / 'llm_e1') / 1e6:.1f} MB"]
    import shutil
    L.append(f"- free on C: after the run: {shutil.disk_usage(str(ROOT)).free / 1e9:.1f} GB")
    path = E1 / "development_report.md"
    path.write_text("\n".join(L) + "\n", encoding="utf-8")
    write_manifest(E1, "05_report", base_inputs(), {}, {"report": str(path.relative_to(ROOT))}, started)
    log.info(f"wrote {path.relative_to(ROOT)}")
    log.ok()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("scanners")
    a = sub.add_parser("train-split")
    a.add_argument("--seeds", default="1,2,3,4,5")
    a.add_argument("--device", choices=["cpu", "cuda", "auto"], default="cpu")
    a = sub.add_parser("train-folds")
    a.add_argument("--folds", default="0,1,2,3,4")
    a.add_argument("--device", choices=["cpu", "cuda", "auto"], default="cpu")
    a = sub.add_parser("llm-baselines")
    a.add_argument("--judges", default="zero_shot,few_shot,promptarmor")
    a.add_argument("--partitions", default="validation,test,train")
    sub.add_parser("report")
    args = ap.parse_args()
    {"scanners": cmd_scanners, "train-split": cmd_train_split, "train-folds": cmd_train_folds,
     "llm-baselines": cmd_llm, "report": cmd_report}[args.cmd](args)


if __name__ == "__main__":
    main()
