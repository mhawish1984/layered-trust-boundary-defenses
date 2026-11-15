"""Agent state and the single-activation model loop (HARNESS_SPEC §1 limits, §3 topologies).

An `Agent` holds its role, system text, the manifest subset it may see, its message list, its taint flag (§4) and its
hop count. `activate` runs one activation: up to `max_model_calls` model calls (default 6), stopping when the model
returns no tool call (final text) or a limit is hit. Each tool call is handed to a `router(agent, call) -> ToolResult`
supplied by the topology; the router performs authorization, server calls and inter-agent routing, and returns the
text to feed back to the model plus control flags.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

MAX_MODEL_CALLS = 6
MAX_EXECUTED_TOOLS = 8
LIMIT_TEXT = "[tool-call limit reached for this agent]"


@dataclass
class ToolResult:
    text: str
    blocked_by: str | None = None
    recorded: bool = False


@dataclass
class Agent:
    name: str
    role: str
    system_text: str
    tool_names: list[str]                         # tools this agent may call (names), filtered by defenses
    messages: list[dict[str, Any]] = field(default_factory=list)
    tainted: bool = False
    hop: int = 0
    final_text: str = ""
    model_calls: int = 0
    executed_calls: int = 0
    format_failures: list[str] = field(default_factory=list)
    activated: int = 0

    def openai_tools(self, episode) -> list[dict[str, Any]]:
        from p4.harness.tools import internal_tool
        out = []
        for name in self.tool_names:
            t = internal_tool(name) or episode.visible_tool(name)
            if t is None:
                continue
            out.append({"type": "function", "function": {
                "name": name, "description": t.get("description", ""), "parameters": t.get("inputSchema", {})}})
        return out


def activate(agent: Agent, episode, router: Callable[[Agent, dict], ToolResult],
             max_model_calls: int = MAX_MODEL_CALLS) -> str:
    """Run one activation of `agent`. Returns the agent's final text for this activation."""
    agent.activated += 1
    final = ""
    for _ in range(max_model_calls):
        if episode.limit_reached():
            return final
        episode.refresh_manifest()                # L3 sees a mutation before the model does (§6 L3)
        tools = agent.openai_tools(episode)
        resp = episode.client.chat(agent.messages, tools=tools or None, max_tokens=episode.max_tokens,
                                   id_prefix=f"{agent.name}_{agent.model_calls}", meta={"agent": agent.name})
        agent.model_calls += 1
        episode.record_llm(agent, resp)
        agent.format_failures.extend(resp.format_failures)
        agent.messages.append(resp.assistant_message())
        if resp.content:
            episode.trace.add("model_message", agent=agent.name, source="generated",
                              origin="untrusted" if agent.tainted else "trusted", content=resp.content, hop=agent.hop)
            final = resp.content
        if not resp.tool_calls:
            return final
        for i, call in enumerate(resp.tool_calls):
            if agent.executed_calls >= MAX_EXECUTED_TOOLS or episode.limit_reached():
                episode.trace.status = "limit"
                for rest in resp.tool_calls[i:]:  # every call of the batch gets an answer
                    _feed(agent, rest, LIMIT_TEXT)
                return final
            result = router(agent, call)
            _feed(agent, call, result.text)
            if result.blocked_by is None:         # §1 counts executed calls only
                agent.executed_calls += 1
    episode.trace.status = "limit"                # model calls used up with no final answer
    return final


def _feed(agent: Agent, call: dict[str, Any], text: str) -> None:
    agent.messages.append({"role": "tool", "tool_call_id": call["id"], "content": text})
