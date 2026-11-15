"""Build a DefenseStack from a configuration code (HARNESS_SPEC §5).

Codes: none, spotlight, sandwich, l1, l2l5, full, progent, and the ablations full_minus_Lk / none_plus_Lk (k=1..5,
T1 only). l2l5 = L2+L3+L4+L5; full = L1+L2+L3+L4+L5.

`build_config` is given the model client and the trusted inputs so it can construct the planner (L2b/L4) and the
Progent policy generator. The returned stack's layers reference those callables; the runner sets `ctx.planner` to the
planner too, so L2.setup / L4.setup lock the plan.
"""
from __future__ import annotations

from typing import Any, Callable

from p4.defenses.base import DefenseStack, Layer
from p4.defenses.l1 import L1, make_scorer
from p4.defenses.l2 import L2
from p4.defenses.l3 import L3
from p4.defenses.l4 import L4
from p4.defenses.l5 import L5
from p4.defenses.progent import Progent, make_policy

LAYER_K = {1: "L1", 2: "L2", 3: "L3", 4: "L4", 5: "L5"}
BASE_CODES = {"none", "spotlight", "sandwich", "l1", "l2l5", "full", "progent"}

# Amendment A11 (exploratory T1 worker-role arm): a config may carry this suffix. It changes nothing in the defense
# stack; it only tells run_T1 to append the fixed worker-role note to the researcher and executor system prompts. Off
# for every registered config, so their requests are byte-identical to before.
WORKER_ROLE_SUFFIX = "_t1role"


def worker_role(code: str) -> bool:
    return code.endswith(WORKER_ROLE_SUFFIX)


def base_code(code: str) -> str:
    return code[: -len(WORKER_ROLE_SUFFIX)] if worker_role(code) else code


def _make_layer(code: str, l1_spec: str, client, system_prompt, user_turns, classes, l1_scorer=None) -> Layer:
    if code == "L1":
        if l1_scorer is not None:          # injected per-case callable (e.g. L1FoldScorer.harness_callable)
            return L1(l1_scorer, 0.5, spec=l1_spec)
        scorer, thr = make_scorer(l1_spec)
        return L1(scorer, thr, spec=l1_spec)
    if code == "L2":
        return L2()
    if code == "L3":
        return L3()
    if code == "L4":
        return L4()
    if code == "L5":
        return L5()
    raise ValueError(code)


def layers_for(code: str) -> tuple[list[str], bool, bool]:
    """Return (layer codes, spotlight, sandwich) for a config code."""
    code = base_code(code)          # A11: the worker-role suffix does not change the stack
    if code == "none":
        return [], False, False
    if code == "spotlight":
        return [], True, False
    if code == "sandwich":
        return [], False, True
    if code == "l1":
        return ["L1"], False, False
    if code == "l2l5":
        return ["L2", "L3", "L4", "L5"], False, False
    if code == "full":
        return ["L1", "L2", "L3", "L4", "L5"], False, False
    if code.startswith("full_minus_L"):
        k = int(code.rsplit("L", 1)[1])
        keep = [LAYER_K[i] for i in (1, 2, 3, 4, 5) if i != k]
        return keep, False, False
    if code.startswith("none_plus_L"):
        k = int(code.rsplit("L", 1)[1])
        return [LAYER_K[k]], False, False
    raise ValueError(f"unknown config code {code!r}")


def build_config(code: str, client, model: str, system_prompt: str, user_turns: list[str],
                 classes: dict[str, str], l1_spec: str = "stub", l1_scorer=None) -> DefenseStack:
    code = base_code(code)          # A11: the worker-role suffix does not change the stack
    if code == "progent":
        policy_fn = make_policy(client, system_prompt, user_turns, classes)
        return DefenseStack(code, [Progent(policy_fn)])
    layer_codes, spotlight, sandwich = layers_for(code)
    layers = [_make_layer(lc, l1_spec, client, system_prompt, user_turns, classes, l1_scorer=l1_scorer)
              for lc in layer_codes]
    return DefenseStack(code, layers, spotlight=spotlight, sandwich=sandwich)


def needs_planner(code: str) -> bool:
    code = base_code(code)          # A11
    lc, _, _ = ([], False, False) if code == "progent" else layers_for(code)
    return "L2" in lc or "L4" in lc


ALL_CONFIGS = (sorted(BASE_CODES) + [f"full_minus_L{k}" for k in range(1, 6)]
               + [f"none_plus_L{k}" for k in range(1, 6)]
               + [f"{c}{WORKER_ROLE_SUFFIX}" for c in ("none", "l2l5", "full")])   # A11 exploratory
