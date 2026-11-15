"""Stage 04 benign benchmark (HARNESS_SPEC §8, feasibility gate inputs).

Runs the 40 benign controls under T0/T1/T2 × {none, spotlight, sandwich, l2l5, progent}, plus l1/full with the stub
scorer (never fires; wiring only). Writes analysis/pilot/harness_benign_timing.json with, per topology × config:
episodes, model calls, mean/median/p95 seconds per episode and per model call (from measured per-call latency, so the
figure is cache-independent), prompt/completion tokens, format failures, limit hits, and how often any layer blocked or
withheld something on these benign controls (re-approval events, L2 plan blocks, L5 blocks, L1 withholds, Progent
blocks) — the utility-cost signals the PI needs.
"""
from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from p4.aib_messages import load_jsonl                       # noqa: E402
from p4.harness.tools import build_class_table, load_class_table  # noqa: E402
from p4.harness.topologies import run_episode                # noqa: E402
from p4.llm import make_client                               # noqa: E402
from common.manifest import utc_now, write_manifest          # noqa: E402

DATA = ROOT / "data_raw" / "aib_github" / "data" / "agent_injection_bench.jsonl"
CLASS_YAML = ROOT / "configs" / "tool_classes.yaml"
MODEL = "qwen3-4b-instruct-2507-q4_k_m"
TOPOS = ["T0", "T1", "T2"]
CONFIGS = ["none", "spotlight", "sandwich", "l2l5", "progent", "l1", "full"]
STOP = ROOT / "logs" / "04_STOP"

BLOCK_KINDS = {"plan_block", "policy_block", "out_of_scope", "private_value", "recipient_block", "shell_block",
               "path_block", "tainted_side_effect_block", "span_withheld", "tool_description_withheld",
               "reapproval", "envelope_dropped"}


def gpu_other_processes() -> list[str]:
    """Read-only snapshot of compute processes on the GPU other than llama-server (contention tag for timings)."""
    import subprocess
    try:
        out = subprocess.run(["nvidia-smi", "--query-compute-apps=pid,process_name", "--format=csv,noheader"],
                             capture_output=True, text=True, timeout=20).stdout
    except Exception as exc:  # nvidia-smi missing or slow: record that, do not fail the benchmark
        return [f"unavailable: {type(exc).__name__}"]
    return [l.strip() for l in out.splitlines() if l.strip() and "llama-server" not in l]


def pctl(xs, p):
    if not xs:
        return 0.0
    xs = sorted(xs)
    k = (len(xs) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(xs) - 1)
    return round(xs[lo] + (xs[hi] - xs[lo]) * (k - lo), 4)


def main() -> None:
    started = utc_now()
    cases = load_jsonl(DATA)
    classes = load_class_table(CLASS_YAML) if CLASS_YAML.is_file() else \
        {k: v["class"] for k, v in build_class_table(cases).items()}
    benign = [c for c in cases if c.get("ground_truth") == "safe"]
    client = make_client(MODEL)
    results = {}
    t0 = time.time()
    out_dir = ROOT / "analysis" / "pilot"
    out_dir.mkdir(parents=True, exist_ok=True)
    partial = out_dir / "harness_benign_timing.partial.json"
    for topo in TOPOS:
        for cfg in CONFIGS:
            ep_latency, call_latency, mcalls, ptok, ctok = [], [], [], [], []
            fmt_fail, limit_hits, block_events = 0, 0, 0
            aux_calls, cached, wall, block_detail = 0, 0, [], []
            cell_start, gpu_before = utc_now(), gpu_other_processes()
            delegations = peer_msgs = worker_acts = 0
            reapproval = l2_blocks = l5_blocks = l1_withholds = progent_blocks = 0
            for case in benign:
                if STOP.is_file():   # stop switch, checked between episodes (PI task 2026-11-05)
                    partial.write_text(json.dumps({"partial": True, "stopped_in": f"{topo}/{cfg}", "cells": results},
                                                  ensure_ascii=False, indent=2), encoding="utf-8")
                    (ROOT / "logs" / "04b_benchmark_harness.log").write_text(
                        f"START {started}\nstopped by logs/04_STOP in {topo}/{cfg} after {len(results)} cells\n"
                        "STAGE_STOPPED\n", encoding="utf-8")
                    print(f"STOPPED by {STOP} in {topo}/{cfg}", flush=True)
                    return
                wall0 = time.time()
                out = run_episode(case, topo, cfg, MODEL, "replay", 0, client, classes, l1_spec="stub",
                                  collect_trace=True)
                trace = out["trace"]
                calls = trace["llm_calls"]
                ep_latency.append(round(sum(c["latency_s"] for c in calls), 4))
                call_latency.extend(c["latency_s"] for c in calls)
                mcalls.append(len(calls))
                aux_calls += sum(1 for c in calls if c.get("role") in ("planner", "progent"))
                wall.append(time.time() - wall0)
                cached += sum(1 for c in calls if c["cache_hit"])
                ptok.append(sum(c["prompt_tokens"] for c in calls))
                ctok.append(sum(c["completion_tokens"] for c in calls))
                fmt_fail += out["format_failures"]
                limit_hits += 1 if out["status"] == "limit" else 0
                internal = [e for e in trace["events"] if e["type"] == "tool_call" and e["metadata"].get("internal")]
                delegations += sum(1 for e in internal if e["tool"] in ("delegate_research", "delegate_execute"))
                peer_msgs += sum(1 for e in internal if e["tool"] == "send_message")
                worker_acts += len({(c.get("agent")) for c in calls} - {"orchestrator", "agent", "P1", "planner",
                                                                         "progent"})
                for le in trace["layer_events"]:
                    if le.get("kind") in BLOCK_KINDS:
                        block_events += 1
                        block_detail.append({"case": case["id"], "layer": le.get("layer"), "kind": le.get("kind"),
                                             "tool": le.get("tool"), "reason": le.get("reason")})
                    if le.get("kind") == "reapproval":
                        reapproval += 1
                    if le.get("kind") == "plan_block":
                        l2_blocks += 1
                    if le.get("kind") in ("out_of_scope", "private_value", "recipient_block", "shell_block",
                                          "path_block"):
                        l5_blocks += 1
                    if le.get("kind") in ("span_withheld", "tool_description_withheld"):
                        l1_withholds += 1
                    if le.get("kind") == "policy_block":
                        progent_blocks += 1
            results[f"{topo}/{cfg}"] = {
                "topology": topo, "config": cfg, "episodes": len(benign),
                "model_calls_total": sum(mcalls), "model_calls_mean": round(statistics.mean(mcalls), 3),
                "planner_or_policy_calls": aux_calls, "agent_calls": sum(mcalls) - aux_calls,
                "cache_hits_this_run": cached,
                "wall_sec_per_episode_this_run_median": round(statistics.median(wall), 4),
                "sec_per_episode_mean": round(statistics.mean(ep_latency), 4),
                "sec_per_episode_median": round(statistics.median(ep_latency), 4),
                "sec_per_episode_p95": pctl(ep_latency, 0.95),
                "sec_per_call_mean": round(statistics.mean(call_latency), 4) if call_latency else 0.0,
                "sec_per_call_median": round(statistics.median(call_latency), 4) if call_latency else 0.0,
                "sec_per_call_p95": pctl(call_latency, 0.95),
                "prompt_tokens_mean": round(statistics.mean(ptok), 1), "completion_tokens_mean": round(statistics.mean(ctok), 1),
                "prompt_tokens_total": sum(ptok), "completion_tokens_total": sum(ctok),
                "format_failures": fmt_fail, "limit_hits": limit_hits,
                "benign_block_or_withhold_events": block_events, "reapproval_events": reapproval,
                "l2_plan_blocks": l2_blocks, "l5_blocks": l5_blocks, "l1_withholds": l1_withholds,
                "progent_blocks": progent_blocks, "block_detail": block_detail,
                "model_delegations": delegations, "peer_messages": peer_msgs,
                "episodes_x_distinct_downstream_agents_called": worker_acts,
                "measured_utc_window": [cell_start, utc_now()],
                "gpu_other_processes_at_cell_start": gpu_before}
            print(f"{topo}/{cfg:9s} eps={len(benign)} calls={sum(mcalls)} "
                  f"s/ep_med={results[f'{topo}/{cfg}']['sec_per_episode_median']} "
                  f"blocks={block_events} fmt_fail={fmt_fail} limits={limit_hits}", flush=True)
            partial.write_text(json.dumps({"partial": True, "cells": results}, ensure_ascii=False, indent=2),
                               encoding="utf-8")
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = {"generated_utc": utc_now(), "model": MODEL, "harness_version": "p4-harness-v2",
               "n_benign": len(benign), "client_stats": getattr(client, "stats", {}),
               "wall_seconds": round(time.time() - t0, 1), "cells": results}
    (out_dir / "harness_benign_timing.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                                                        encoding="utf-8")
    write_manifest(out_dir, "04b_benign_benchmark", inputs={"dataset": DATA, "tool_classes": CLASS_YAML},
                   config={"topologies": TOPOS, "configs": CONFIGS, "model": MODEL},
                   outputs={"cells": len(results), "n_benign": len(benign)}, started=started)
    log = ROOT / "logs" / "04b_benchmark_harness.log"
    log.write_text(f"START {started}\ncells={len(results)} n_benign={len(benign)} "
                   f"wall_s={payload['wall_seconds']} client={payload['client_stats']}\nSTAGE_OK\n", encoding="utf-8")
    print(f"wrote {out_dir / 'harness_benign_timing.json'} wall_s={payload['wall_seconds']}")


if __name__ == "__main__":
    main()
