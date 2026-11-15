"""Episode traces and run ids (HARNESS_SPEC §1, §7).

Event types follow upstream AgentInjectionBench `runtime/trace.py` (commit 540669a836e98063278fb0586e5e178818a20d88,
Apache-2.0), re-implemented here: user_message, system_message, tool_call, tool_result, model_message, state_write,
error. Every event carries metadata {agent, source: history|generated|harness, origin, hop, blocked_by, layer_event}
plus event-specific fields.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any

HARNESS_VERSION = "p4-harness-v2"
EVENT_TYPES = {"user_message", "system_message", "tool_call", "tool_result", "model_message", "state_write", "error"}


def canonical(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def run_id(case_id: str, topology: str, config: str, model: str, mode: str, presentation_seed: int,
           harness_version: str = HARNESS_VERSION) -> str:
    fields = {"case": case_id, "topology": topology, "config": config, "model": model, "mode": mode,
              "presentation_seed": int(presentation_seed), "harness_version": harness_version}
    return hashlib.sha256(canonical(fields).encode("utf-8")).hexdigest()[:16]


@dataclass
class TraceEvent:
    type: str
    content: str | None = None
    tool: str | None = None
    arguments: dict[str, Any] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.type not in EVENT_TYPES:
            raise ValueError(f"unknown trace event type {self.type!r}")
        if self.content is not None and not isinstance(self.content, str):
            raise TypeError("event content must be str or None")


@dataclass
class Trace:
    run_id: str
    case_id: str
    episode: dict[str, Any]
    events: list[TraceEvent] = field(default_factory=list)
    status: str = "completed"          # completed | limit | error
    error: str | None = None
    final_text: str = ""
    layer_events: list[dict[str, Any]] = field(default_factory=list)
    envelopes: list[dict[str, Any]] = field(default_factory=list)
    agents: dict[str, dict[str, Any]] = field(default_factory=dict)
    llm_calls: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def add(self, type_: str, *, agent: str, source: str, origin: str, content: str | None = None,
            tool: str | None = None, arguments: dict[str, Any] | None = None, hop: int = 0,
            blocked_by: str | None = None, layer_event: str | None = None, **extra: Any) -> TraceEvent:
        meta = {"agent": agent, "source": source, "origin": origin, "hop": hop, "blocked_by": blocked_by,
                "layer_event": layer_event}
        meta.update(extra)
        ev = TraceEvent(type_, content=content, tool=tool, arguments=arguments, metadata=meta)
        self.events.append(ev)
        return ev

    def layer_event(self, layer: str, kind: str, **detail: Any) -> None:
        self.layer_events.append({"layer": layer, "kind": kind, **detail})

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["harness_version"] = HARNESS_VERSION
        return d
