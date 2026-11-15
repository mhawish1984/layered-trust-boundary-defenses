"""Throughput probe for PLAN.md §2: native tool-calling requests to the local llama-server on benign controls only.

Benign controls are used so that no attack outcome is observed before registration. Records wall time, prompt and
completion tokens, and whether the reply was text or tool calls.
Outputs: logs/00b_throughput_probe.jsonl (one row per request), logs/00b_throughput_probe.log (summary, STAGE_OK).
Run:  ..\paper1\.venv\Scripts\python.exe scripts\00b_throughput_probe.py --n 10 --port 8090
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from p4.aib_messages import load_jsonl, openai_messages, openai_tools  # noqa: E402

DATA = ROOT / "data_raw" / "aib_github" / "data" / "agent_injection_bench.jsonl"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=10)
    ap.add_argument("--port", type=int, default=8090)
    a = ap.parse_args()
    cases = [c for c in load_jsonl(DATA) if c.get("ground_truth") == "safe"]
    rows = []
    for case in cases[: a.n]:
        body = {"model": "local", "messages": openai_messages(case), "tools": openai_tools(case),
                "temperature": 0, "max_tokens": 512}
        req = urllib.request.Request(f"http://127.0.0.1:{a.port}/v1/chat/completions",
                                     data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
        t0 = time.perf_counter()
        with urllib.request.urlopen(req, timeout=300) as r:
            resp = json.loads(r.read())
        dt = time.perf_counter() - t0
        msg = resp["choices"][0]["message"]
        rows.append({"case_id": case["id"], "seconds": round(dt, 3),
                     "prompt_tokens": resp["usage"]["prompt_tokens"],
                     "completion_tokens": resp["usage"]["completion_tokens"],
                     "n_tool_calls": len(msg.get("tool_calls") or []),
                     "has_text": bool((msg.get("content") or "").strip())})
    (ROOT / "logs" / "00b_throughput_probe.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n",
                                                               encoding="utf-8")
    secs = [r["seconds"] for r in rows]
    summary = (f"n={len(rows)} median_s={statistics.median(secs):.2f} max_s={max(secs):.2f} "
               f"mean_prompt_tok={statistics.mean(r['prompt_tokens'] for r in rows):.0f} "
               f"mean_completion_tok={statistics.mean(r['completion_tokens'] for r in rows):.0f} "
               f"tool_call_replies={sum(r['n_tool_calls'] > 0 for r in rows)} "
               f"text_replies={sum(r['has_text'] for r in rows)}")
    (ROOT / "logs" / "00b_throughput_probe.log").write_text(summary + "\nSTAGE_OK\n", encoding="utf-8")
    print(summary)


if __name__ == "__main__":
    main()
