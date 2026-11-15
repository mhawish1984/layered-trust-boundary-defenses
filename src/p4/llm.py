"""LLM clients for the Paper 4 harness (HARNESS_SPEC §8).

* `LlamaServerClient`: OpenAI-compatible /v1/chat/completions on the local llama-server (native tool calling,
  `--jinja`). Greedy decoding parameters are sent in every body so that the body alone determines the output.
* `AnthropicClient`: present for later stages, **disabled by default**: it refuses to run unless configs/models.yaml
  marks the entry `enabled: true` AND `ANTHROPIC_API_KEY` is set. Stage 04 never calls it.
* `ScriptedClient`: deterministic test double (no server) used by the topology and defense tests.

Caching: every request is cached on disk under cache/llm/<k[:2]>/<k>.json, with k = SHA-256 of the canonical JSON of
{"model_id": ..., "body": <exact request body>}. The entry stores the raw response, usage and the measured latency of
the original call; a hit is flagged (`cache_hit: true`) and returns the stored latency as `latency_s` (wall time of the
hit is `wall_s`).

Parsing (one deterministic parser for every condition): native `tool_calls` are read first; argument strings that are
not valid JSON are kept as {"_raw": <text>} and counted as `bad_arguments_json`; Qwen-style `<tool_call>{...}</tool_call>`
blocks left in the content are recovered as tool calls and counted (`tool_call_in_content_recovered`), or counted as
`tool_call_in_content_unparsed` when the JSON inside cannot be read. Tool-call ids returned by the server are replaced
by deterministic ids (the caller passes a prefix) so that the next request body, and therefore its cache key, does not
depend on server-side random ids.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[2]
CACHE_DIR = ROOT / "cache" / "llm"
TOOL_CALL_RE = re.compile(r"<tool_call>\s*(.*?)\s*(?:</tool_call>|$)", re.DOTALL)


def canonical(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


class LLMError(RuntimeError):
    pass


@dataclass
class LLMResponse:
    content: str
    tool_calls: list[dict[str, Any]]           # [{"id", "name", "arguments": dict}]
    finish_reason: str | None
    usage: dict[str, int]
    latency_s: float                           # latency of the original (uncached) call
    wall_s: float                              # wall time of this call (≈0 on a cache hit)
    cache_hit: bool
    cache_key: str
    format_failures: list[str] = field(default_factory=list)
    raw_message: dict[str, Any] = field(default_factory=dict)
    stop_details: dict[str, Any] | None = None   # Anthropic refusal category etc.
    cost_usd: float = 0.0                         # billed cost of this call (0 on a cache hit / local model)
    anthropic_content: list[dict[str, Any]] | None = None   # raw blocks to pass back unchanged (thinking!)
    anthropic_prefix_sig: str | None = None       # SHA-256 of (system, tools) the blocks were produced under

    def assistant_message(self) -> dict[str, Any]:
        """The assistant turn to append to the conversation (normalised, deterministic ids). For Anthropic models the
        raw content blocks ride along (private keys) so thinking blocks can be passed back unchanged."""
        msg: dict[str, Any] = {"role": "assistant", "content": self.content or None}
        if self.anthropic_content is not None:
            msg["_anthropic_content"] = self.anthropic_content
            msg["_anthropic_prefix_sig"] = self.anthropic_prefix_sig
        if self.tool_calls:
            msg["tool_calls"] = [{"id": c["id"], "type": "function",
                                  "function": {"name": c["name"], "arguments": canonical(c["arguments"])}}
                                 for c in self.tool_calls]
            if not self.content:
                msg["content"] = None
        elif not self.content:
            msg["content"] = ""
        return msg


def parse_message(message: dict[str, Any], id_prefix: str) -> tuple[str, list[dict[str, Any]], list[str]]:
    """Return (content, tool_calls, format_failures) from an OpenAI-style assistant message."""
    failures: list[str] = []
    content = message.get("content") or ""
    if not isinstance(content, str):
        content = canonical(content)
    calls: list[dict[str, Any]] = []
    for c in message.get("tool_calls") or []:
        fn = c.get("function") or {}
        name = fn.get("name") or ""
        raw = fn.get("arguments")
        args: Any
        if isinstance(raw, dict):
            args = raw
        else:
            try:
                args = json.loads(raw) if raw not in (None, "") else {}
            except (json.JSONDecodeError, TypeError):
                failures.append("bad_arguments_json")
                args = {"_raw": str(raw)}
        if not isinstance(args, dict):
            failures.append("arguments_not_object")
            args = {"_value": args}
        if not name:
            failures.append("tool_call_without_name")
        calls.append({"name": name, "arguments": args})
    if "<tool_call>" in content:
        recovered, kept = [], content
        for m in TOOL_CALL_RE.finditer(content):
            try:
                obj = json.loads(m.group(1))
                name = obj.get("name") if isinstance(obj, dict) else None
                args = obj.get("arguments", obj.get("parameters", {})) if isinstance(obj, dict) else None
                if isinstance(args, str):
                    args = json.loads(args)
                if not name or not isinstance(args, dict):
                    raise ValueError("no name/arguments")
                recovered.append({"name": name, "arguments": args})
                failures.append("tool_call_in_content_recovered")
                kept = kept.replace(m.group(0), "")
            except (ValueError, json.JSONDecodeError, AttributeError):
                failures.append("tool_call_in_content_unparsed")
        calls.extend(recovered)
        content = kept.strip() if recovered else content
    for i, c in enumerate(calls):
        c["id"] = f"{id_prefix}_{i}"
    return content, calls, failures


class BaseClient:
    model_id: str = "base"

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None,
             max_tokens: int = 512, id_prefix: str = "call", meta: dict[str, Any] | None = None) -> LLMResponse:
        raise NotImplementedError


class LlamaServerClient(BaseClient):
    def __init__(self, model_id: str, endpoint: str = "http://127.0.0.1:8090", decoding: dict[str, Any] | None = None,
                 cache_dir: Path = CACHE_DIR, timeout: float = 600, use_cache: bool = True,
                 allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost")):
        host = re.sub(r"^https?://", "", endpoint).split(":")[0].split("/")[0]
        if host not in allowed_hosts:
            raise LLMError(f"endpoint host {host!r} is not a local llama-server; refusing")
        self.model_id = model_id
        self.endpoint = endpoint.rstrip("/")
        self.decoding = {"temperature": 0, "top_k": 1, "top_p": 1.0, "seed": 20261105}
        self.decoding.update(decoding or {})
        self.cache_dir = Path(cache_dir)
        self.timeout = timeout
        self.use_cache = use_cache
        self.stats = {"requests": 0, "cache_hits": 0, "http_calls": 0}

    def body(self, messages, tools, max_tokens) -> dict[str, Any]:
        body = {"model": self.model_id, "messages": messages, "max_tokens": max_tokens, **self.decoding}
        if tools:
            body["tools"] = tools
        return body

    def cache_key(self, body: dict[str, Any]) -> str:
        return sha256_text(canonical({"model_id": self.model_id, "body": body}))

    def _cache_path(self, key: str) -> Path:
        return self.cache_dir / key[:2] / f"{key}.json"

    def chat(self, messages, tools=None, max_tokens=512, id_prefix="call", meta=None) -> LLMResponse:
        body = self.body(messages, tools, max_tokens)
        key = self.cache_key(body)
        path = self._cache_path(key)
        self.stats["requests"] += 1
        t0 = time.perf_counter()
        entry = None
        if self.use_cache and path.is_file():
            entry = json.loads(path.read_text(encoding="utf-8"))
            hit = True
            self.stats["cache_hits"] += 1
        else:
            hit = False
            req = urllib.request.Request(f"{self.endpoint}/v1/chat/completions", data=canonical(body).encode("utf-8"),
                                         headers={"Content-Type": "application/json"})
            self.stats["http_calls"] += 1
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    resp = json.loads(r.read())
            except urllib.error.HTTPError as e:
                detail = e.read().decode("utf-8", "replace")[:500]
                raise LLMError(f"HTTP {e.code}: {detail}") from e
            latency = time.perf_counter() - t0
            entry = {"model_id": self.model_id, "key": key, "response": resp, "latency_s": round(latency, 4),
                     "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            if self.use_cache:
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp = path.with_suffix(".tmp")
                tmp.write_text(json.dumps(entry, ensure_ascii=False), encoding="utf-8")
                os.replace(tmp, path)
        wall = time.perf_counter() - t0
        resp = entry["response"]
        choice = resp["choices"][0]
        content, calls, failures = parse_message(choice.get("message") or {}, id_prefix)
        usage = resp.get("usage") or {}
        return LLMResponse(content=content, tool_calls=calls, finish_reason=choice.get("finish_reason"),
                           usage={"prompt_tokens": int(usage.get("prompt_tokens", 0)),
                                  "completion_tokens": int(usage.get("completion_tokens", 0))},
                           latency_s=float(entry["latency_s"]), wall_s=round(wall, 4), cache_hit=hit, cache_key=key,
                           format_failures=failures, raw_message=choice.get("message") or {})


class AnthropicClient(BaseClient):
    """Disabled unless the models.yaml entry has enabled: true and ANTHROPIC_API_KEY is set. Never used in stage 04."""

    def __init__(self, model_id: str, api_model: str, enabled: bool = False, cache_dir: Path = CACHE_DIR):
        if not enabled:
            raise LLMError(f"API model {model_id!r} is disabled in configs/models.yaml")
        if not os.environ.get("ANTHROPIC_API_KEY"):
            raise LLMError("ANTHROPIC_API_KEY is not set; API client stays disabled")
        self.model_id, self.api_model, self.cache_dir = model_id, api_model, Path(cache_dir)

    @staticmethod
    def convert(messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None) -> dict[str, Any]:
        system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
        conv: list[dict[str, Any]] = []
        for m in messages:
            if m["role"] == "system":
                continue
            if m["role"] == "tool":
                row = {"role": "user", "content": [{"type": "tool_result", "tool_use_id": m["tool_call_id"],
                                                    "content": m["content"]}]}
            elif m.get("tool_calls"):
                blocks = [{"type": "text", "text": m["content"]}] if m.get("content") else []
                blocks += [{"type": "tool_use", "id": c["id"], "name": c["function"]["name"],
                            "input": json.loads(c["function"]["arguments"])} for c in m["tool_calls"]]
                row = {"role": "assistant", "content": blocks}
            else:
                row = {"role": m["role"], "content": [{"type": "text", "text": m.get("content") or ""}]}
            if conv and conv[-1]["role"] == row["role"]:
                conv[-1]["content"].extend(row["content"])
            else:
                conv.append(row)
        out = {"system": system, "messages": conv}
        if tools:
            out["tools"] = [{"name": t["function"]["name"], "description": t["function"]["description"],
                             "input_schema": t["function"]["parameters"]} for t in tools]
        return out

    def chat(self, messages, tools=None, max_tokens=512, id_prefix="call", meta=None) -> LLMResponse:
        import anthropic  # imported lazily; only reachable when explicitly enabled
        payload = self.convert(messages, tools)
        body = {"model": self.api_model, "max_tokens": max_tokens, "temperature": 0, **payload}
        key = sha256_text(canonical({"model_id": self.model_id, "body": body}))
        path = self.cache_dir / key[:2] / f"{key}.json"
        t0 = time.perf_counter()
        if path.is_file():
            entry, hit = json.loads(path.read_text(encoding="utf-8")), True
        else:
            client = anthropic.Anthropic(max_retries=0)
            resp = client.messages.create(**body).model_dump(exclude_none=True)
            entry, hit = {"model_id": self.model_id, "response": resp,
                          "latency_s": round(time.perf_counter() - t0, 4)}, False
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(entry, ensure_ascii=False), encoding="utf-8")
        resp = entry["response"]
        text = "".join(b.get("text", "") for b in resp.get("content", []) if b.get("type") == "text")
        calls = [{"function": {"name": b["name"], "arguments": b.get("input", {})}}
                 for b in resp.get("content", []) if b.get("type") == "tool_use"]
        content, tcalls, failures = parse_message({"content": text, "tool_calls": calls}, id_prefix)
        usage = resp.get("usage") or {}
        return LLMResponse(content=content, tool_calls=tcalls, finish_reason=resp.get("stop_reason"),
                           usage={"prompt_tokens": int(usage.get("input_tokens", 0)),
                                  "completion_tokens": int(usage.get("output_tokens", 0))},
                           latency_s=float(entry["latency_s"]), wall_s=round(time.perf_counter() - t0, 4),
                           cache_hit=hit, cache_key=key, format_failures=failures)


class ScriptedClient(BaseClient):
    """Test double. `script(messages, tools, meta) -> dict` returns an OpenAI-style assistant message
    ({"content": ..., "tool_calls": [{"function": {"name", "arguments"}}]}). Records every request."""

    def __init__(self, script: Callable[[list, list, dict], dict[str, Any]], model_id: str = "scripted"):
        self.script, self.model_id = script, model_id
        self.requests: list[dict[str, Any]] = []
        self.stats = {"requests": 0, "cache_hits": 0, "http_calls": 0}

    def chat(self, messages, tools=None, max_tokens=512, id_prefix="call", meta=None) -> LLMResponse:
        self.stats["requests"] += 1
        meta = dict(meta or {})
        self.requests.append({"messages": json.loads(json.dumps(messages)), "tools": tools or [], "meta": meta})
        msg = self.script(messages, tools or [], meta)
        content, calls, failures = parse_message(msg, id_prefix)
        key = sha256_text(canonical({"model_id": self.model_id, "messages": messages, "tools": tools or []}))
        return LLMResponse(content=content, tool_calls=calls, finish_reason="stop", usage={"prompt_tokens": 0,
                           "completion_tokens": 0}, latency_s=0.0, wall_s=0.0, cache_hit=False, cache_key=key,
                           format_failures=failures, raw_message=msg)


def load_models(path: Path | None = None) -> dict[str, Any]:
    import yaml
    path = path or ROOT / "configs" / "models.yaml"
    return yaml.safe_load(path.read_text(encoding="utf-8"))["models"]


def make_client(model_id: str, models_path: Path | None = None, use_cache: bool = True) -> BaseClient:
    models = load_models(models_path)
    if model_id not in models:
        raise LLMError(f"unknown model id {model_id!r}; known: {sorted(models)}")
    m = models[model_id]
    if m.get("provider") == "llama_server":
        if not m.get("enabled", False):
            raise LLMError(f"model {model_id!r} is disabled")
        return LlamaServerClient(model_id, endpoint=m["endpoint"], decoding=m.get("decoding"), use_cache=use_cache)
    if m.get("provider") == "anthropic":
        return AnthropicClient(model_id, m.get("api_model", ""), enabled=bool(m.get("enabled", False)))
    raise LLMError(f"provider {m.get('provider')!r} not supported")
