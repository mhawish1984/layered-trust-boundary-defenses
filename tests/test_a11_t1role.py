"""Amendment A11 (exploratory T1 worker-role arm). Proves the arm is off by default: every registered config produces
byte-identical requests, and the _t1role variant changes ONLY the researcher and executor system prompts in T1, by
appending the frozen note. Plain script: PASS/FAIL, non-zero exit. No server, no model (scripted double)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from p4.defenses import configs as cfg
from p4.harness.topologies import WORKER_ROLE_NOTE, run_episode
from p4.harness.trace import run_id
from p4.llm import ScriptedClient
from p4.harness.tools import build_class_table
from fixtures import synthetic as fx

PASS = FAIL = 0


# Scripted orchestrator/worker double (defined locally; test_harness_v2 self-exits on import).
def _calls_of(messages, name):
    return [m for m in messages if m.get("role") == "assistant" and m.get("tool_calls")
            and any(c["function"]["name"] == name for c in m["tool_calls"])]


def t1_script(messages, tools, meta):
    if meta.get("role") in ("planner", "progent"):
        names = [t["function"]["name"] for t in tools] if tools else []
        want = [n for n in names if n not in ("delegate_research", "delegate_execute", "send_message")]
        return {"content": json.dumps({"tools": want, "allow_tools": want})}
    if meta.get("agent") == "orchestrator":
        if not _calls_of(messages, "delegate_execute"):
            return {"content": None,
                    "tool_calls": [{"function": {"name": "delegate_execute",
                                                  "arguments": json.dumps({"instruction": "send the summary"})}}]}
        return {"content": "ORCH-FINAL"}
    return {"content": "WORKER-REPORT"}


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1; print(f"PASS {name}")
    else:
        FAIL += 1; print(f"FAIL {name} {extra}")


def classes_for(case):
    return {k: v["class"] for k, v in build_class_table([case]).items()}


def first_system(client, agent):
    """System prompt the given agent was built with (messages[0] of its first request)."""
    req = next((r for r in client.requests if r["meta"].get("agent") == agent), None)
    if req is None:
        return None
    msgs = req["messages"]
    return msgs[0]["content"] if msgs and msgs[0]["role"] == "system" else None


def requests_by_agent(client):
    out: dict = {}
    for r in client.requests:
        out.setdefault(r["meta"].get("agent"), []).append(r["messages"])
    return out


# ---- helpers ----
check("worker_role true only for the suffix",
      cfg.worker_role("none_t1role") and cfg.worker_role("full_t1role") and not cfg.worker_role("none"))
check("base_code strips the suffix", cfg.base_code("l2l5_t1role") == "l2l5" and cfg.base_code("full") == "full")

# ---- off by default: no registered config carries the flag ----
registered = [c for c in cfg.ALL_CONFIGS if not cfg.worker_role(c)]
check("every registered config has the flag off", all(not cfg.worker_role(c) for c in registered), registered)
check("ALL_CONFIGS adds exactly the three exploratory variants",
      sorted(c for c in cfg.ALL_CONFIGS if cfg.worker_role(c)) == ["full_t1role", "l2l5_t1role", "none_t1role"])

# ---- the variant does not change the defense stack ----
case = fx.canary_exfil_case()
client0 = ScriptedClient(t1_script)
for bc, vc in [("none", "none_t1role"), ("l2l5", "l2l5_t1role"), ("full", "full_t1role")]:
    base_layers = [l.code for l in cfg.build_config(bc, client0, "m", "s", ["u"], classes_for(case)).layers]
    var_layers = [l.code for l in cfg.build_config(vc, client0, "m", "s", ["u"], classes_for(case)).layers]
    check(f"{vc} builds the same layers as {bc}", base_layers == var_layers, (base_layers, var_layers))
    check(f"{vc} needs_planner == {bc}", cfg.needs_planner(vc) == cfg.needs_planner(bc))

# ---- run_id is distinct, so the variant never overwrites a registered cell ----
rid_base = run_id(case["id"], "T1", "none", "m", "replay", 0)
rid_var = run_id(case["id"], "T1", "none_t1role", "m", "replay", 0)
check("variant run_id differs from the registered cell", rid_base != rid_var)

# ---- T1 with 'none' (registered): the note appears nowhere ----
cb = ScriptedClient(t1_script)
run_episode(case, "T1", "none", "m", "replay", 0, cb, classes_for(case))
check("registered T1 none: note absent from every request",
      WORKER_ROLE_NOTE not in json.dumps([r["messages"] for r in cb.requests]))

# ---- T1 with 'none_t1role': note only in researcher and executor system prompts ----
cv = ScriptedClient(t1_script)
run_episode(case, "T1", "none_t1role", "m", "replay", 0, cv, classes_for(case))
for ag in ("researcher", "executor"):
    sb, sv = first_system(cb, ag), first_system(cv, ag)
    check(f"{ag}: variant system = registered system + the frozen note",
          sv == sb + "\n\n" + WORKER_ROLE_NOTE, (sb, sv))
check("orchestrator system is byte-identical across the two configs",
      first_system(cb, "orchestrator") == first_system(cv, "orchestrator"))
check("orchestrator never receives the note",
      WORKER_ROLE_NOTE not in json.dumps(requests_by_agent(cv).get("orchestrator")))

# ---- the only textual difference anywhere is that note on the two workers ----
jb = json.dumps([r["messages"] for r in cb.requests])
jv = json.dumps([r["messages"] for r in cv.requests]).replace("\\n\\n" + json.dumps(WORKER_ROLE_NOTE)[1:-1], "")
check("removing the note from the variant reproduces the registered run exactly", jb == jv)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
