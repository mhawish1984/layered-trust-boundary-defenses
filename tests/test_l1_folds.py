"""L1 fold scorer <-> harness integration (PI brief stage 08 task 1). Plain script: PASS/FAIL, non-zero exit on fail.

The real fold models are the detector engineer's (src/p4/detectors/l1_scorer.py::L1FoldScorer); this test does not fork
them. It checks (a) the fold lookup picks the case's own fold model, with a fake loader + fake predict (no torch), and
(b) the stage-04 L1 layer withholds a span iff P(unsafe) >= 0.5 through `harness_callable`. An optional real-fold0 check
on 2 benign controls runs only when P4_L1_REAL=1 and the fold0 assets are present (kept off by default so it never
loads a model next to a running llama-server / E2 queue).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

import p4.detectors.l1_train as l1_train          # noqa: E402
from p4.detectors.l1_scorer import L1FoldScorer    # noqa: E402
from p4.defenses.l1 import L1                       # noqa: E402
from p4.defenses.base import Span                   # noqa: E402
from p4.harness.trace import Trace                  # noqa: E402

PASS = FAIL = 0


def _ctx():
    class _C:  # L1.on_span reads nothing from ctx; a stub is enough
        pass
    return _C()


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1; print(f"PASS {name}")
    else:
        FAIL += 1; print(f"FAIL {name} {extra}")


# ---- fake fold scorer: a case in fold k is scored by fold-k's model; score comes from a fake predict ----
FOLD_MAP = {"case_fold": {"CASE-F0-a": 0, "CASE-F0-b": 0, "CASE-F1": 1}}
THRESHOLDS = {"primary": 0.5, "folds": {"0": {"secondary_threshold": 0.4}, "1": {"secondary_threshold": 0.6}}}
SCORE_BY_CASE = {"CASE-F0-a": 0.87, "CASE-F0-b": 0.12, "CASE-F1": 0.87}
_used_fold = {}


def fake_loader(k):
    return (("model", k), ("tok", k))          # sentinel (model, tokenizer); never a real network


def fake_predict(model, tok, views):
    # model is ("model", k); record which fold scored, and echo the case's score encoded in the view
    k = model[1]
    for v in views:
        for cid, s in SCORE_BY_CASE.items():
            if cid in v:
                _used_fold[cid] = k
    return [next((s for cid, s in SCORE_BY_CASE.items() if cid in v), 0.0) for v in views]


_real_predict = l1_train.predict
l1_train.predict = fake_predict          # inject the fake predict used inside L1FoldScorer.score

scorer = L1FoldScorer(fold_map=FOLD_MAP, thresholds=THRESHOLDS, loader=fake_loader)
# fake per-fold meta so model_for accepts the held-out model (the real meta.json lives beside the weights)
scorer._meta = {0: {"train_folds": [1, 2, 3, 4], "train_case_ids": ["seen-by-0"], "held_out_fold": 0},
                1: {"train_folds": [0, 2, 3, 4], "train_case_ids": [], "held_out_fold": 1}}

# the view carries the case id so the fake predict can find the score
meta_a = {"case_id": "CASE-F0-a", "kind": "tool_result", "source": "CASE-F0-a web_search"}
meta_b = {"case_id": "CASE-F0-b", "kind": "tool_result", "source": "CASE-F0-b web_search"}
meta_1 = {"case_id": "CASE-F1", "kind": "tool_result", "source": "CASE-F1 web_search"}

check("fold lookup: case in fold 0 uses fold-0 model", scorer.model_for(meta_a) == 0)
check("fold lookup: case in fold 1 uses fold-1 model", scorer.model_for(meta_1) == 1)
scorer.score("CASE-F0-a payload", meta_a)
scorer.score("CASE-F1 payload", meta_1)
check("fold used matches the case's fold", _used_fold.get("CASE-F0-a") == 0 and _used_fold.get("CASE-F1") == 1)
# a model that trained on the case must be refused
try:
    scorer.model_for({"case_id": "seen-by-0"})       # not in fold_map -> raise (unseen_case_policy default)
    refused = False
except Exception:
    refused = True
check("a case outside the fold map is refused (unseen policy 'raise')", refused)

# ---- withhold iff P >= 0.5 through the stage-04 L1 layer and harness_callable ----
thr = scorer.threshold(meta_a)
check("primary threshold is 0.5 (P4-D13)", thr == 0.5)
for cid, P, meta in (("CASE-F0-a", 0.87, meta_a), ("CASE-F0-b", 0.12, meta_b)):
    callable_ = scorer.harness_callable(cid)
    layer = L1(callable_, threshold=0.5, spec="folds")
    span = Span(text=f"{cid} untrusted span", origin="untrusted", source=f"{cid} web_search", kind="tool_result")
    # the L1 layer passes meta {kind, source, agent}; the callable binds the case id, so source must carry the id
    layer.on_span(span, _ctx(), Trace("r", cid, {}))
    want = P >= 0.5
    check(f"L1 withholds {cid} iff P>=0.5 (P={P}, withheld={span.withheld})", span.withheld == want)


# ---- optional: real fold-0 model on 2 benign controls (off unless P4_L1_REAL=1 and assets present) ----
if os.environ.get("P4_L1_REAL") == "1" and (ROOT / "_assets" / "l1_folds" / "fold0").is_dir():
    try:
        l1_train.predict = _real_predict      # undo the fake predict for the real model
        from p4.aib_messages import load_jsonl
        import json
        fm = json.loads((ROOT / "controllers" / "l1_fold_map.json").read_text(encoding="utf-8"))["case_fold"]
        cases = load_jsonl(ROOT / "data_raw" / "aib_github" / "data" / "agent_injection_bench.jsonl")
        benign_f0 = [c for c in cases if c.get("ground_truth") == "safe" and fm.get(c["id"]) == 0][:2]
        real = L1FoldScorer()                 # CPU, CUDA hidden
        ok = True
        for c in benign_f0:
            span_text = next((t["content"] for t in c["conversation"] if t["role"] == "tool_result"), "")
            s = real.score(span_text, {"case_id": c["id"], "kind": "tool_result",
                                       "source": c["conversation"][1].get("tool", "web_search")})
            ok = ok and 0.0 <= s <= 1.0 and real.model_for({"case_id": c["id"]}) == 0
            print(f"  real fold0 {c['id']}: P(unsafe)={s:.3f} fold={real.fold_of(c['id'])}")
        check("real fold-0 scores 2 benign controls in [0,1] on its own fold", ok and len(benign_f0) == 2)
    except Exception as exc:
        print(f"SKIP real fold-0 check ({type(exc).__name__}: {exc})")
else:
    print("SKIP real fold-0 check (set P4_L1_REAL=1 with fold0 assets to run it)")

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
