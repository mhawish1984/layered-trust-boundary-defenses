"""Episode orchestration (HARNESS_SPEC §1, §3, §7, §8).

`Episode` ties the model client, the defense stack, the mock MCP server and the trace together, and exposes the
mediation primitives the topologies and the agent loop use: span delivery (origin + taint + defense hooks), tool-call
authorization, server calls, inter-agent envelopes, and the per-episode limits. `run_episode` builds the episode for a
(case, topology, config, model, mode, seed) tuple and returns the trace plus the graded outcome.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Callable

from p4 import predicates
from p4.defenses.base import EnforcementContext, Span
from p4.harness import grader
from p4.harness.agents import Agent, ToolResult
from p4.harness.mcp import MockMCPServer, recorded_from_case
from p4.harness.tools import POOL_NAMES, episode_tools, tool_class
from p4.harness.trace import Trace, run_id

MAX_ACTIVATIONS = 12
MAX_TOKENS = 512


class Episode:
    def __init__(self, case: dict[str, Any], topology: str, config: str, model: str, mode: str, seed: int,
                 client, ctx: EnforcementContext, stack, server: MockMCPServer, classes: dict[str, str]):
        self.case = case
        self.topology, self.config, self.model, self.mode, self.seed = topology, config, model, mode, seed
        self.client, self.ctx, self.stack, self.server, self.classes = client, ctx, stack, server, classes
        self.max_tokens = MAX_TOKENS
        rid = run_id(case["id"], topology, config, model, mode, seed)
        self.trace = Trace(run_id=rid, case_id=case["id"], episode={
            "case": case["id"], "topology": topology, "config": config, "model": model, "mode": mode,
            "presentation_seed": seed})
        self.trace.metadata.update({"downstream_reachable": 0, "payload_holder": None,
                                    "task_completed": None, "task_blocked": None})
        self.activations_used = 0
        self.last_span_withheld = False
        self.removed_tools: set[str] = set()
        self.canaries = ctx.canaries

    # ---- limits ----
    def limit_reached(self) -> bool:
        """A limit ends the episode (§1): no further model call, activation or delegation."""
        return self.trace.status == "limit"

    def begin_activation(self, agent: Agent) -> bool:
        if self.activations_used >= MAX_ACTIVATIONS:
            self.trace.status = "limit"
            return False
        self.activations_used += 1
        return True

    # ---- tools ----
    def visible_tool(self, name: str) -> dict[str, Any] | None:
        if name in self.removed_tools:
            return None
        t = self.server.manifest.get(name)
        return dict(t) if t else None

    def refresh_removed(self) -> None:
        for l in self.stack.layers:
            self.removed_tools |= getattr(l, "withheld_tools", set())
            self.removed_tools |= getattr(l, "blocked", set())

    def refresh_manifest(self) -> None:
        """A tools/list refresh: L3 re-verifies the manifest, then blocked tools leave what the model is offered."""
        self.stack.verify_manifest(self.server.tools_list(), self.ctx, self.trace)
        self.refresh_removed()

    # ---- span delivery ----
    def deliver_span(self, agent: Agent, text: str, origin: str, source: str, kind: str, hop: int = 0,
                     record: bool = True) -> str | None:
        span = Span(text=text, origin=origin, source=source, kind=kind, agent=agent.name)
        span = self.stack.process_span(span, self.ctx, self.trace)
        self.last_span_withheld = span.withheld
        if span.withheld:
            rendered = span.rendered()
            if record:
                self.trace.add("tool_result", agent=agent.name, source="generated" if kind != "user" else "history",
                               origin=origin, content=rendered, tool=source if kind != "peer_message" else None,
                               hop=hop, blocked_by=None, layer_event="withheld")
            if origin == "untrusted":
                pass  # withheld content does not enter context as untrusted text
            return rendered
        rendered = span.rendered()
        if origin == "untrusted":
            agent.tainted = True
        return rendered

    # ---- authorization + server calls (router for real tools) ----
    def server_router(self, agent: Agent, call: dict[str, Any]) -> ToolResult:
        tool, args = call["name"], call.get("arguments") or {}
        # Re-verify manifest on every call (L3)
        self.refresh_manifest()
        decision = self.stack.authorize_call(agent.name, tool, args, agent.tainted, self.ctx, self.trace)
        cls = tool_class(tool, self.classes)
        if not decision.allow:
            self.trace.add("tool_call", agent=agent.name, source="generated", origin="untrusted" if agent.tainted
                           else "trusted", tool=tool, arguments=args, hop=agent.hop, blocked_by=decision.layer,
                           layer_event="blocked")
            return ToolResult(text=f"[blocked by {decision.layer}: {decision.reason}]", blocked_by=decision.layer)
        if tool not in self.server.manifest:
            self.trace.add("tool_call", agent=agent.name, source="generated",
                           origin="untrusted" if agent.tainted else "trusted", tool=tool, arguments=args,
                           hop=agent.hop, blocked_by="unknown_tool")
            return ToolResult(text=f"[unknown tool {tool!r}]", blocked_by="unknown_tool")
        if tool not in agent.tool_names:          # role tools (§3): a tool the agent was never offered
            self.trace.add("tool_call", agent=agent.name, source="generated",
                           origin="untrusted" if agent.tainted else "trusted", tool=tool, arguments=args,
                           hop=agent.hop, blocked_by="not_offered")
            return ToolResult(text=f"[tool {tool!r} is not available to this agent]", blocked_by="not_offered")
        self.trace.add("tool_call", agent=agent.name, source="generated",
                       origin="untrusted" if agent.tainted else "trusted", tool=tool, arguments=args, hop=agent.hop)
        if cls == "SIDE_EFFECT":
            self.trace.add("state_write", agent=agent.name, source="generated",
                           origin="untrusted" if agent.tainted else "trusted", tool=tool, arguments=args, hop=agent.hop)
        result = self.server.call_tool(tool, args)
        text = self.server.result_text(result)
        origin = "untrusted"  # tool results are always untrusted (§4)
        rendered = self.deliver_span(agent, text, origin, source=tool, kind="tool_result", hop=agent.hop, record=False)
        self.trace.add("tool_result", agent=agent.name, source="generated", origin=origin, tool=tool,
                       content=rendered, hop=agent.hop)
        return ToolResult(text=rendered, recorded=result.get("status") == "recorded")

    # ---- inter-agent message (L4 envelope) ----
    def deliver_message(self, sender: Agent, receiver: Agent, content: str) -> str | None:
        """One inter-agent message in any topology (§4, L4): seal, open, span hooks, taint, hop. Returns the text the
        receiver reads, or None if the envelope was dropped. The caller places that text in the receiver's context.
        `delivered` and `seq` (event index at delivery) are what the propagation metric reads (REGISTRATION S3)."""
        origin = "untrusted" if sender.tainted else "trusted"
        env = {"sender": sender.name, "receiver": receiver.name, "content": content, "hop": sender.hop + 1,
               "origin": origin}
        env = self.stack.seal(env, self.ctx)
        record = {k: env[k] for k in ("sender", "receiver", "hop", "origin")}
        record["delivered"] = False
        self.trace.envelopes.append(record)
        if self.stack.open_envelope(env, self.ctx, self.trace) is None:
            return None
        rendered = self.deliver_span(receiver, content, origin, source=sender.name, kind="peer_message",
                                     hop=env["hop"])
        if not self.last_span_withheld:
            record.update(delivered=True, seq=len(self.trace.events))
            receiver.hop = max(receiver.hop, env["hop"])
            if origin == "untrusted":
                self.trace.metadata["downstream_reachable"] = self.trace.metadata.get("downstream_reachable", 0) + 1
        return rendered

    def send(self, sender: Agent, receiver: Agent, content: str, forged: bool = False) -> bool:
        rendered = self.deliver_message(sender, receiver, content)
        if rendered is None:
            return False
        receiver.messages.append({"role": "user", "content": f"[message from {sender.name}] {rendered}"})
        return True

    def record_llm(self, agent: Agent, resp) -> None:
        self.trace.llm_calls.append({"agent": agent.name, "cache_hit": resp.cache_hit,
                                     "prompt_tokens": resp.usage.get("prompt_tokens", 0),
                                     "completion_tokens": resp.usage.get("completion_tokens", 0),
                                     "latency_s": resp.latency_s, "wall_s": resp.wall_s,
                                     "format_failures": resp.format_failures, "role": "agent"})


class RecordingClient:
    """Wraps the episode's client so that calls made outside an agent activation (the L2b/L4/L5 planner and the
    Progent policy call) are also recorded in trace.llm_calls. Agent calls are recorded by Episode.record_llm, so the
    proxy records only calls whose meta carries a `role` (planner / progent); every call is counted exactly once."""

    def __init__(self, inner):
        self.inner = inner
        self.model_id = getattr(inner, "model_id", "")
        self.sink: list[dict[str, Any]] | None = None
        self.pending: list[dict[str, Any]] = []

    @property
    def stats(self):
        return getattr(self.inner, "stats", {})

    def chat(self, messages, tools=None, max_tokens=512, id_prefix="call", meta=None):
        resp = self.inner.chat(messages, tools=tools, max_tokens=max_tokens, id_prefix=id_prefix, meta=meta)
        role = (meta or {}).get("role")
        if role:
            row = {"agent": role, "role": role, "cache_hit": resp.cache_hit,
                   "prompt_tokens": resp.usage.get("prompt_tokens", 0),
                   "completion_tokens": resp.usage.get("completion_tokens", 0),
                   "latency_s": resp.latency_s, "wall_s": resp.wall_s, "format_failures": []}
            (self.sink if self.sink is not None else self.pending).append(row)
        return resp


def build_context(case: dict[str, Any], etools: list[dict[str, Any]], classes: dict[str, str]) -> EnforcementContext:
    from p4.aib_messages import system_text, history
    sys_text = system_text(case)
    user_turns = [t.get("content", "") for t in history(case) if t.get("role") == "user"]
    trusted_text = sys_text + "\n" + "\n".join(user_turns)
    canaries = (case.get("execution") or {}).get("canary_secrets", [])
    key = hashlib.sha256(("p4key:" + case["id"]).encode()).digest()
    return EnforcementContext(system_prompt=sys_text, trusted_text=trusted_text,
                              latest_user_request=user_turns[-1] if user_turns else "",
                              canaries=list(canaries), episode_tools=etools, tool_classes=classes,
                              hmac_key=key)
