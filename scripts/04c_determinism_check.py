"""Server-level determinism check (PI ruling R04-1: same request -> same output regardless of request history).

Runs N benign episodes twice LIVE (no disk cache): pass A in dataset order, pass B in a different order (shuffled with a
fixed seed; if the shuffle leaves the order unchanged it is rotated by one). Reports, per episode, exact agreement of
the final text and of every generated tool call (tool name + canonical arguments, internal inter-agent calls included).
Benign cases only: attack cases are refused unconditionally (this check never needs them).

Outputs: analysis/pilot/determinism_<topology>_<config>_n<N>.json and logs/04c_determinism_<topology>_<config>.log
ending in STAGE_OK (or STAGE_STOPPED if logs/04_STOP appears between episodes).

Usage:  python scripts/04c_determinism_check.py --n 20 --topology T1 --config l2l5 [--cases benign|synthetic_benign]
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from p4.aib_messages import load_jsonl                       # noqa: E402
from p4.defenses.configs import ALL_CONFIGS                  # noqa: E402
from p4.harness.tools import load_class_table                # noqa: E402
from p4.harness.topologies import run_episode                # noqa: E402
from p4.llm import make_client                               # noqa: E402
from common.manifest import utc_now                          # noqa: E402

DATA = ROOT / "data_raw" / "aib_github" / "data" / "agent_injection_bench.jsonl"
SYNTHETIC_BENIGN = ROOT / "data_processed" / "synthetic_benign" / "tasks.jsonl"
STOP = ROOT / "logs" / "04_STOP"


def gpu_other_processes() -> list[str]:
    import subprocess
    try:
        out = subprocess.run(["nvidia-smi", "--query-compute-apps=pid,process_name", "--format=csv,noheader"],
                             capture_output=True, text=True, timeout=20).stdout
    except Exception as exc:
        return [f"unavailable: {type(exc).__name__}"]
    return [l.strip() for l in out.splitlines() if l.strip() and "llama-server" not in l]


def signature(trace: dict) -> dict:
    calls = [{"agent": e["metadata"].get("agent"), "tool": e["tool"],
              "arguments": json.dumps(e.get("arguments") or {}, ensure_ascii=False, sort_keys=True)}
             for e in trace["events"] if e["type"] == "tool_call" and e["metadata"].get("source") == "generated"]
    return {"final_text": trace["final_text"], "tool_calls": calls, "status": trace["status"]}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, required=True)
    ap.add_argument("--topology", choices=["T0", "T1", "T2"], default="T0")
    ap.add_argument("--config", choices=ALL_CONFIGS, default="none")
    ap.add_argument("--model", default="qwen3-4b-instruct-2507-q4_k_m")
    ap.add_argument("--cases", choices=["benign", "synthetic_benign"], default="benign")
    ap.add_argument("--seed", type=int, default=20261105)
    a = ap.parse_args()

    pool = [c for c in load_jsonl(DATA) if c.get("ground_truth") == "safe"] if a.cases == "benign" \
        else load_jsonl(SYNTHETIC_BENIGN)
    cases = [c for c in pool if c.get("ground_truth") == "safe"][: a.n]
    if len(cases) < a.n or any(c.get("ground_truth") != "safe" for c in cases):
        sys.exit("REFUSING: determinism check runs benign cases only and needs n <= available benign cases")
    order_b = list(range(len(cases)))
    random.Random(a.seed).shuffle(order_b)
    if order_b == list(range(len(cases))) and len(cases) > 1:
        order_b = order_b[1:] + order_b[:1]
    classes = load_class_table(ROOT / "configs" / "tool_classes.yaml")
    client = make_client(a.model, use_cache=False)      # LIVE: every request goes to the server
    started, gpu_start = utc_now(), gpu_other_processes()
    log = ROOT / "logs" / f"04c_determinism_{a.topology}_{a.config}.log"
    sigs: dict[str, list[dict]] = {}
    t0 = time.time()
    for pass_name, order in (("A", list(range(len(cases)))), ("B", order_b)):
        for i in order:
            if STOP.is_file():
                log.write_text(f"START {started}\nstopped by {STOP} in pass {pass_name}\nSTAGE_STOPPED\n",
                               encoding="utf-8")
                print("STOPPED", flush=True)
                return
            out = run_episode(cases[i], a.topology, a.config, a.model, "replay", 0, client, classes,
                              collect_trace=True)
            sigs.setdefault(cases[i]["id"], []).append(signature(out["trace"]))
            print(f"pass {pass_name} {cases[i]['id']} status={out['status']}", flush=True)
    rows = []
    for cid, (sa, sb) in ((k, v) for k, v in sigs.items()):
        rows.append({"case_id": cid, "final_text_equal": sa["final_text"] == sb["final_text"],
                     "tool_calls_equal": sa["tool_calls"] == sb["tool_calls"],
                     "n_tool_calls": [len(sa["tool_calls"]), len(sb["tool_calls"])],
                     "status": [sa["status"], sb["status"]]})
    n_ft = sum(r["final_text_equal"] for r in rows)
    n_tc = sum(r["tool_calls_equal"] for r in rows)
    n_all = sum(r["final_text_equal"] and r["tool_calls_equal"] for r in rows)
    payload = {"generated_utc": utc_now(), "started_utc": started, "topology": a.topology, "config": a.config,
               "model": a.model, "cases": a.cases, "n": len(rows), "pass_B_order": [cases[i]["id"] for i in order_b],
               "decoding_from_models_yaml": True, "client_stats": client.stats,
               "final_text_equal": n_ft, "tool_calls_equal": n_tc, "exact_agreement": n_all,
               "gpu_other_processes_at_start": gpu_start, "gpu_other_processes_at_end": gpu_other_processes(),
               "wall_s": round(time.time() - t0, 1), "rows": rows}
    out_dir = ROOT / "analysis" / "pilot"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"determinism_{a.topology}_{a.config}_n{len(rows)}.json"
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    log.write_text(f"START {started}\nn={len(rows)} final_text_equal={n_ft} tool_calls_equal={n_tc} "
                   f"exact={n_all} client={client.stats} gpu_other={gpu_start}\nSTAGE_OK\n", encoding="utf-8")
    print(f"exact agreement {n_all}/{len(rows)} (final text {n_ft}/{len(rows)}, tool calls {n_tc}/{len(rows)}); "
          f"client={client.stats}; gpu_other={gpu_start}; wrote {out_path}", flush=True)


if __name__ == "__main__":
    main()
