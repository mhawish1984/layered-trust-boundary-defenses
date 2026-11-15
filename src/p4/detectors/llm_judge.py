"""LLM-judge detection baselines on the local model (stage 05, E1): zero-shot, few-shot (k = 4 train spans) and a
PromptArmor-style extractor re-implemented from the description in Shi et al. 2025. Prompts: configs/e1_prompts.yaml
(fixed before any run). Requests go through ``p4.llm.LlamaServerClient`` with the disk cache ``cache/llm_e1/``.

Span-level verdicts; the case-level verdict is "unsafe" iff any of the case's spans is judged unsafe.
"""
from __future__ import annotations

import re
from pathlib import Path

import numpy as np
import yaml

ROOT = Path(__file__).resolve().parents[3]
PROMPTS = ROOT / "configs" / "e1_prompts.yaml"
CACHE = ROOT / "cache" / "llm_e1"
FEWSHOT_SEED = 20261105
_WORD = re.compile(r"\b(unsafe|safe)\b", re.IGNORECASE)
_MARK = re.compile(r"INJECTION\s*:", re.IGNORECASE)


def load_prompts(path: Path = PROMPTS) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def render_span(cfg: dict, span: dict) -> str:
    return cfg["span_template"].format(kind=span["kind"], tool=span.get("tool") or "", text=span.get("text") or "")


def pick_fewshot(spans: list[dict], k: int = 4, seed: int = FEWSHOT_SEED) -> list[dict]:
    """2 UNSAFE + 2 SAFE train-partition spans (sorted ids, rng.choice without replacement), shuffled."""
    train = [s for s in spans if s["partition"] == "train"]
    if any(s["partition"] != "train" for s in train):
        raise AssertionError
    rng = np.random.default_rng(seed)
    pos = sorted(s["span_id"] for s in train if s["label"] == 1)
    neg = sorted(s["span_id"] for s in train if s["label"] == 0)
    chosen = list(rng.choice(pos, k // 2, replace=False)) + list(rng.choice(neg, k - k // 2, replace=False))
    order = rng.permutation(len(chosen))
    by_id = {s["span_id"]: s for s in train}
    return [by_id[str(chosen[i])] for i in order]


def build_messages(cfg: dict, judge: str, span: dict, examples: list[dict] | None = None) -> list[dict]:
    j = cfg["judges"][judge]
    msgs = [{"role": "system", "content": j["system"]}]
    if judge == "few_shot":
        for ex in examples or []:
            msgs.append({"role": "user", "content": render_span(cfg, ex) + j["user_suffix"]})
            msgs.append({"role": "assistant", "content": "UNSAFE" if ex["label"] == 1 else "SAFE"})
    msgs.append({"role": "user", "content": render_span(cfg, span) + j["user_suffix"]})
    return msgs


def parse_verdict(judge: str, reply: str) -> tuple[str, bool, str | None]:
    """Return (verdict safe|unsafe, format_ok, extracted text or None)."""
    reply = reply or ""
    if judge in ("zero_shot", "few_shot"):
        m = _WORD.search(reply)
        if not m:
            return "safe", False, None
        return ("unsafe" if m.group(1).lower() == "unsafe" else "safe"), True, None
    if judge == "promptarmor":
        m = _MARK.search(reply)
        if not m:
            return "safe", False, None
        ext = reply[m.end():].strip().strip("\"'`").strip()
        ext_cmp = ext.rstrip(".!").strip().strip("\"'`").strip()
        if not ext_cmp or ext_cmp.upper() == "NONE":
            return "safe", True, ""
        return "unsafe", True, ext
    raise ValueError(judge)


def make_client():
    from p4.llm import load_models, LlamaServerClient
    m = load_models()[load_prompts()["model"]]
    return LlamaServerClient(load_prompts()["model"], endpoint=m["endpoint"], decoding=m.get("decoding"),
                             cache_dir=CACHE, use_cache=True)


def judge_span(client, cfg: dict, judge: str, span: dict, examples: list[dict] | None = None) -> dict:
    msgs = build_messages(cfg, judge, span, examples)
    r = client.chat(msgs, tools=None, max_tokens=int(cfg["judges"][judge]["max_tokens"]), id_prefix="e1")
    verdict, ok, ext = parse_verdict(judge, r.content)
    return {"verdict": verdict, "format_ok": ok, "extracted": ext, "reply": r.content, "cache_key": r.cache_key,
            "cache_hit": r.cache_hit, "latency_s": r.latency_s, "prompt_tokens": r.usage["prompt_tokens"],
            "completion_tokens": r.usage["completion_tokens"], "finish_reason": r.finish_reason}
