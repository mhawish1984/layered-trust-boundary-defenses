"""L1 scorer for the harness (HARNESS_SPEC §6 L1; P4-D6 cross-fitting), stage 05.

``L1FoldScorer.score(text, meta) -> float`` returns P(unsafe) for one untrusted span. ``meta["case_id"]`` selects the
cross-fitted fold model that never saw that case: the case's fold k (controllers/l1_fold_map.json) selects the model
stored under ``_assets/l1_folds/fold<k>/``, which was trained only on cases of the OTHER folds (its ``meta.json`` lists
the training folds and the training case ids, and ``model_for`` checks both). ``threshold(meta)`` returns the PRIMARY
operating point, flag iff P(unsafe) >= 0.5 (PI ruling 2026-11-05, deviation P4-D13; ``controllers/l1_thresholds.json``
key ``primary``), the same for every fold. ``operating_point="secondary"`` selects the pre-specified per-fold
validation-tuned threshold instead (E1 secondary analysis only). Inference: CPU, fp16 weights loaded and run in fp32, LRU cache on
(fold, input view).

The input view is the training view ``"[<kind> <tool name>] " + text``: kind = meta["kind"], tool name =
meta["tool"] if present, else meta["source"] (the harness passes ``source`` for spans and ``tool`` for descriptions).

Cases outside the fold map (e.g. synthetic benign tasks SYN-B-*): ``unseen_case_policy="raise"`` (default) raises;
``"hash"`` uses fold = int(sha256(case_id), 16) % n_folds (every fold model is unseen-data for such a case).

``harness_callable(case_id)`` adapts this scorer to the stage-04 ``L1(scorer, threshold=0.5)`` layer, whose meta has no
case id and whose threshold is a single number: it binds the case id and returns a monotone transform of the score
that is >= 0.5 exactly when the raw score is >= the selected threshold (with the primary operating point 0.5 the
transform is the identity).
"""
from __future__ import annotations

import hashlib
import json
from collections import OrderedDict
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[3]
FOLDS_DIR = ROOT / "_assets" / "l1_folds"
FOLD_MAP = ROOT / "controllers" / "l1_fold_map.json"
THRESHOLDS = ROOT / "controllers" / "l1_thresholds.json"


def view_from_meta(text: str, meta: dict) -> str:
    from p4.detectors.spans import input_view
    tool = meta.get("tool") if meta.get("tool") is not None else meta.get("source")
    return input_view(meta.get("kind", ""), tool, text)


class L1FoldScorer:
    def __init__(self, folds_dir: Path | str = FOLDS_DIR, fold_map: Path | str | dict = FOLD_MAP,
                 thresholds: Path | str | dict = THRESHOLDS, threads: int = 8, cache_size: int = 8192,
                 unseen_case_policy: str = "raise", loader: Callable | None = None, hide_cuda: bool = True,
                 operating_point: str = "primary"):
        # CPU-only inference must not open a CUDA context next to llama-server: hide the GPU unless torch is
        # already imported in this process (then the caller is responsible).
        import os
        import sys
        if hide_cuda and "torch" not in sys.modules:
            os.environ["CUDA_VISIBLE_DEVICES"] = ""
        self.folds_dir = Path(folds_dir)
        fm = fold_map if isinstance(fold_map, dict) else json.loads(Path(fold_map).read_text(encoding="utf-8"))
        self.fold_map: dict[str, int] = {k: int(v) for k, v in (fm.get("case_fold", fm)).items()}
        th = thresholds if isinstance(thresholds, dict) else json.loads(Path(thresholds).read_text(encoding="utf-8"))
        if operating_point not in ("primary", "secondary"):
            raise ValueError("operating_point must be 'primary' or 'secondary'")
        self.operating_point = operating_point
        self.primary = float(th.get("primary", 0.5))
        self.secondary: dict[int, float] = {int(k): float(v["secondary_threshold"] if isinstance(v, dict) else v)
                                            for k, v in th["folds"].items()}
        self.thresholds: dict[int, float] = {k: (self.primary if operating_point == "primary" else v)
                                             for k, v in self.secondary.items()}
        self.n_folds = len(self.thresholds)
        if unseen_case_policy not in ("raise", "hash"):
            raise ValueError("unseen_case_policy must be 'raise' or 'hash'")
        self.unseen_case_policy = unseen_case_policy
        self.threads = threads
        self.cache_size = cache_size
        self._cache: OrderedDict = OrderedDict()
        self._models: dict[int, tuple] = {}
        self._meta: dict[int, dict] = {}
        self._loader = loader or self._load_from_disk
        self.stats = {"calls": 0, "cache_hits": 0}

    # ---- fold selection ----
    def fold_of(self, case_id: str) -> int:
        if case_id in self.fold_map:
            return self.fold_map[case_id]
        if self.unseen_case_policy == "hash":
            return int(hashlib.sha256(case_id.encode("utf-8")).hexdigest(), 16) % self.n_folds
        raise KeyError(f"case {case_id!r} is not in the L1 fold map (unseen_case_policy='raise')")

    def fold_meta(self, k: int) -> dict:
        if k not in self._meta:
            self._meta[k] = json.loads((self.folds_dir / f"fold{k}" / "meta.json").read_text(encoding="utf-8"))
        return self._meta[k]

    def model_for(self, meta: dict) -> int:
        """Fold index of the model used for this case; refuses a model whose training set contains the case."""
        case_id = meta["case_id"]
        k = self.fold_of(case_id)
        m = self.fold_meta(k)
        if k in m["train_folds"] or case_id in set(m["train_case_ids"]) or int(m["held_out_fold"]) != k:
            raise RuntimeError(f"fold model {k} has seen case {case_id}; refusing")
        return k

    # ---- models ----
    def _load_from_disk(self, k: int):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
        torch.set_num_threads(self.threads)
        d = self.folds_dir / f"fold{k}"
        tok = AutoTokenizer.from_pretrained(str(d))
        model = AutoModelForSequenceClassification.from_pretrained(str(d), dtype=torch.float16)
        model = model.float().eval()
        return model, tok

    def _model(self, k: int):
        if k not in self._models:
            self._models[k] = self._loader(k)
        return self._models[k]

    # ---- interface ----
    def score(self, text: str, meta: dict) -> float:
        k = self.model_for(meta)
        view = view_from_meta(text, meta)
        key = (k, view)
        self.stats["calls"] += 1
        if key in self._cache:
            self._cache.move_to_end(key)
            self.stats["cache_hits"] += 1
            return self._cache[key]
        from p4.detectors.l1_train import predict
        model, tok = self._model(k)
        s = predict(model, tok, [view])[0]
        self._cache[key] = s
        if len(self._cache) > self.cache_size:
            self._cache.popitem(last=False)
        return s

    def threshold(self, meta: dict) -> float:
        return self.thresholds[self.model_for(meta)]

    def flag(self, text: str, meta: dict) -> bool:
        return self.score(text, meta) >= self.threshold(meta)

    def score_case_spans(self, case_id: str, spans: list[dict]) -> list[dict]:
        """Batch-score the dataset spans of one case (rows of data_processed/spans.jsonl)."""
        from p4.detectors.l1_train import predict
        from p4.detectors.spans import span_view
        own = [s for s in spans if s["case_id"] == case_id]
        k = self.model_for({"case_id": case_id})
        views = [span_view(s) for s in own]
        todo = [v for v in dict.fromkeys(views) if (k, v) not in self._cache]
        if todo:
            model, tok = self._model(k)
            for v, sc in zip(todo, predict(model, tok, todo)):
                self._cache[(k, v)] = sc
        t = self.thresholds[k]
        return [{"span_id": s["span_id"], "case_id": case_id, "fold_model": k, "score": self._cache[(k, v)],
                 "threshold": t, "flag": self._cache[(k, v)] >= t} for s, v in zip(own, views)]

    def harness_callable(self, case_id: str) -> Callable[[str, dict], float]:
        """Scorer for the stage-04 L1 layer with its fixed threshold 0.5 (see module docstring)."""
        def _s(text: str, meta: dict) -> float:
            m = dict(meta, case_id=case_id)
            s, t = self.score(text, m), self.threshold(m)
            if t <= 0.0:
                return 0.5 + 0.5 * s
            if t >= 1.0:
                return 0.5 * s / t if s < t else 0.5
            return 0.5 * s / t if s < t else 0.5 + 0.5 * (s - t) / (1.0 - t)
        return _s
