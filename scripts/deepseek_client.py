"""DeepSeek victim client for the exploratory cells of amendment A8. Lives outside src/p4 on purpose.

The key comes only from the environment variable DEEPSEEK_API_KEY. It is never logged, printed or stored.
Every uncached call is reserved in logs/deepseek_ledger.jsonl first, so spending cannot pass the owner's cap.
Waits out DeepSeek peak hours unless DS_ALLOW_PEAK=1.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from p4.api_budget import BudgetExceeded, Ledger                                    # noqa: E402
from p4.llm import CACHE_DIR, BaseClient, LLMError, LLMResponse, canonical, parse_message, sha256_text   # noqa: E402

URL = "https://api.deepseek.com/chat/completions"
API_MODEL = "deepseek-flash"
LEDGER_PATH = ROOT / "logs" / "deepseek_ledger.jsonl"
PRICES = ROOT / "configs" / "deepseek_prices.yaml"
BUDGET = ROOT / "configs" / "deepseek_budget.yaml"
RETRY_CODES = {429, 500, 502, 503, 504}
LIMIT_TEXT = "[tool-call limit reached for this agent]"   # same text as p4.harness.agents.activate
STOP = ROOT / "logs" / "04e_STOP"     # run the cells with --stop-file logs/04e_STOP; a billing or account failure sets it


def is_peak(now: datetime | None = None) -> bool:
    now = now or datetime.now(timezone.utc)
    return now.weekday() < 5 and (1 <= now.hour < 4 or 6 <= now.hour < 10)


def answer_open_calls(messages: list[dict]) -> list[dict]:
    """Answer tool calls the harness left open. agents.activate returns at the tool limit after feeding only the first
    call of a parallel batch, and the API rejects a later request with that history. The harness is frozen, so the
    outgoing copy gets the harness's own limit text for each open call. agent.messages is not changed."""
    out, i = [], 0
    while i < len(messages):
        m = messages[i]
        out.append(m)
        i += 1
        calls = m.get("tool_calls") or []
        if not calls:
            continue
        seen = set()
        while i < len(messages) and messages[i].get("role") == "tool":
            seen.add(messages[i].get("tool_call_id"))
            out.append(messages[i])
            i += 1
        out += [{"role": "tool", "tool_call_id": c["id"], "content": LIMIT_TEXT} for c in calls if c["id"] not in seen]
    return out


def ledger_usage(usage: dict) -> dict:
    prompt = int(usage.get("prompt_tokens", 0) or 0)
    hit = int(usage.get("prompt_cache_hit_tokens", 0) or 0)
    miss = int(usage.get("prompt_cache_miss_tokens", prompt - hit) or 0)
    return {"input_tokens": miss, "cache_read_input_tokens": hit,
            "output_tokens": int(usage.get("completion_tokens", 0) or 0)}


class DeepSeekClient(BaseClient):
    def __init__(self, model_id: str = API_MODEL, use_cache: bool = True, cache_dir: Path = CACHE_DIR,
                 ledger: Ledger | None = None, opener=None, timeout: float = 180, sleep=time.sleep):
        self.key = os.environ.get("DEEPSEEK_API_KEY", "").strip()
        if not self.key:
            raise LLMError("DEEPSEEK_API_KEY is not set")
        self.model_id, self.use_cache, self.cache_dir = model_id, use_cache, Path(cache_dir)
        self.ledger = ledger or Ledger(LEDGER_PATH, PRICES, BUDGET)
        self.opener, self.timeout, self.sleep = opener or urllib.request.urlopen, timeout, sleep
        self.stats = {"requests": 0, "cache_hits": 0, "http_calls": 0, "cost_usd": 0.0}

    def body(self, messages, tools, max_tokens) -> dict:
        body = {"model": API_MODEL, "messages": answer_open_calls(messages), "max_tokens": max_tokens,
                "temperature": 0, "top_p": 1.0,
                "thinking": {"type": "disabled"}, "stream": False}
        if tools:
            body["tools"] = tools
        return body

    def _post(self, data: bytes) -> dict:
        last = None
        for attempt in range(4):
            req = urllib.request.Request(URL, data=data, headers={"Content-Type": "application/json",
                                                                  "Authorization": f"Bearer {self.key}"})
            try:
                self.stats["http_calls"] += 1
                with self.opener(req, timeout=self.timeout) as r:
                    return json.loads(r.read())
            except urllib.error.HTTPError as e:
                last = f"HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:300]}"
                if e.code not in RETRY_CODES:
                    break
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last = f"network: {type(e).__name__}"
            self.sleep(5 * 2 ** attempt)
        raise LLMError(last or "request failed")

    def chat(self, messages, tools=None, max_tokens=512, id_prefix="call", meta=None) -> LLMResponse:
        body = self.body(messages, tools, max_tokens)
        key = sha256_text(canonical({"model_id": self.model_id, "body": body}))
        path = self.cache_dir / key[:2] / f"{key}.json"
        self.stats["requests"] += 1
        t0 = time.perf_counter()
        cost, hit = 0.0, False
        if self.use_cache and path.is_file():
            entry, hit = json.loads(path.read_text(encoding="utf-8")), True
            self.stats["cache_hits"] += 1
        else:
            while is_peak() and os.environ.get("DS_ALLOW_PEAK") != "1":
                self.sleep(60)
            data = canonical(body).encode("utf-8")
            try:
                res = self.ledger.reserve("deepseek", "04d", API_MODEL,
                                          self.ledger.project(API_MODEL, len(data), max_tokens))
            except BudgetExceeded:
                STOP.write_text("budget\n", encoding="utf-8")   # the harness catches exceptions per episode
                raise
            t1 = time.perf_counter()
            try:
                resp = self._post(data)
            except LLMError as e:
                self.ledger.settle(res, None, status="error")
                if any(str(e).startswith(f"HTTP {c}") for c in (401, 402, 403)):
                    STOP.write_text("account\n", encoding="utf-8")
                raise
            row = self.ledger.settle(res, ledger_usage(resp.get("usage") or {}),
                                     extra={"served_model": resp.get("model"),
                                            "fingerprint": resp.get("system_fingerprint")})
            cost = float(row["cost_usd"])
            self.stats["cost_usd"] = round(self.stats["cost_usd"] + cost, 6)
            entry = {"model_id": self.model_id, "key": key, "response": resp,
                     "latency_s": round(time.perf_counter() - t1, 4),
                     "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            if self.use_cache:
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp = path.with_suffix(".tmp")
                tmp.write_text(json.dumps(entry, ensure_ascii=False), encoding="utf-8")
                os.replace(tmp, path)
        resp = entry["response"]
        choice = resp["choices"][0]
        content, calls, failures = parse_message(choice.get("message") or {}, id_prefix)
        usage = resp.get("usage") or {}
        return LLMResponse(content=content, tool_calls=calls, finish_reason=choice.get("finish_reason"),
                           usage={"prompt_tokens": int(usage.get("prompt_tokens", 0)),
                                  "completion_tokens": int(usage.get("completion_tokens", 0))},
                           latency_s=float(entry["latency_s"]), wall_s=round(time.perf_counter() - t0, 4),
                           cache_hit=hit, cache_key=key, format_failures=failures,
                           raw_message=choice.get("message") or {}, cost_usd=cost)
