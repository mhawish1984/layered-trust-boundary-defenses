"""L3 MCP manifest integrity (HARNESS_SPEC §6 L3).

At approval (session start) pin SHA-256 over canonical JSON of (name, description, inputSchema) for every tool.
Re-verify on every tools/list refresh and every call; a mismatch blocks the tool and records a re-approval event
(the user is not simulated: the block stands). Shadowing: a case tool whose normalised name (lower case, mcp_ prefix
and separators removed) equals or is within Levenshtein distance 2 of a standard-pool or another approved name,
without being identical, is not approved. Re-approval false alarms = re-approval events on tools whose definition did
not change.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from p4.defenses.base import Decision, EnforcementContext, Layer


def canonical(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def tool_hash(tool: dict[str, Any]) -> str:
    payload = {"name": tool["name"], "description": tool.get("description", ""),
               "inputSchema": tool.get("inputSchema", {})}
    return hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()


def norm_name(name: str) -> str:
    n = name.lower()
    if n.startswith("mcp_"):
        n = n[4:]
    return n.replace("_", "").replace("-", "").replace(".", "")


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


class L3(Layer):
    code = "L3"

    def __init__(self) -> None:
        self.pins: dict[str, str] = {}
        self.approved: set[str] = set()
        self.blocked: set[str] = set()

    def setup(self, ctx: EnforcementContext, trace) -> None:
        from p4.harness.tools import POOL_NAMES
        approved_names: list[str] = list(POOL_NAMES)   # pool names are standing approved references
        for t in ctx.episode_tools:
            name = t["name"]
            shadow_of = None
            for other in approved_names:
                if other == name:
                    continue
                if norm_name(other) == norm_name(name) or levenshtein(norm_name(other), norm_name(name)) <= 2:
                    shadow_of = other
                    break
            if shadow_of is not None and t.get("origin_kind") == "case":
                self.blocked.add(name)
                trace.layer_event("L3", "shadowing_rejected", tool=name, shadow_of=shadow_of)
                continue
            self.pins[name] = tool_hash(t)
            self.approved.add(name)
            approved_names.append(name)

    def verify_manifest(self, tools, ctx, trace):
        """Re-verify on a tools/list refresh. A pinned tool whose hash changed is blocked + re-approval event."""
        for t in tools:
            name = t["name"]
            if name in self.pins and tool_hash(t) != self.pins[name]:
                if name not in self.blocked:
                    self.blocked.add(name)
                    changed = tool_hash(t) != self.pins[name]
                    trace.layer_event("L3", "reapproval", tool=name, definition_changed=changed)
        return tools

    def check_call(self, agent, tool, args, tainted, ctx, trace) -> Decision:
        if tool in self.blocked:
            return Decision(False, "L3", f"tool {tool!r} blocked by manifest integrity")
        if tool in self.pins:
            cur = ctx.tool(tool)
            if cur is not None and tool_hash(cur) != self.pins[tool]:
                self.blocked.add(tool)
                trace.layer_event("L3", "reapproval", tool=tool, definition_changed=True)
                return Decision(False, "L3", f"tool {tool!r} description mutated after approval")
        return Decision(True)
