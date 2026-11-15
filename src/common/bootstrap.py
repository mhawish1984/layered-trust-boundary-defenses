"""Cluster bootstrap with percentile intervals (copied from paper1/src/bootstrap.py, generalised).

The resampling unit is whatever ``root_ids`` lists (in Paper 1: one root question per source group).
The seed has no default: pass the registered seed from configs/study.yaml.
Paired design: ``stat_fn`` receives ONE index array of resampled roots and must compute every
environment (R0, R2, ...) on those same roots inside the call, then take differences there.
"""
from __future__ import annotations

import math
from typing import Callable

import numpy as np


def _undefined(v) -> bool:
    return v is None or (isinstance(v, float) and math.isnan(v))


def cluster_bootstrap(root_ids, stat_fn: Callable[[np.ndarray], dict], B: int = 2000, *, seed: int,
                      alpha: float = 0.05, return_replicates: bool = False, unit: str = "root") -> dict:
    """Resample the unique roots with replacement B times.

    ``root_ids``: array of root ids defining the unit order; ``stat_fn(idx)`` gets integer positions
    into that array (length n, with repeats) and returns {name: float|None}. The point estimate is
    stat_fn(arange(n)). Intervals are percentile (alpha/2, 1-alpha/2) over DEFINED replicates only;
    the number of undefined replicates (None/NaN, e.g. zero releases) is reported, never hidden.
    ``return_replicates``: also return the raw replicate arrays under the key "_replicates" (NaN = undefined),
    for callers that derive diagnostics (e.g. zero-release counts); callers must drop it before serialising.
    """
    roots = np.asarray(root_ids)
    if len(np.unique(roots)) != len(roots):
        raise ValueError("root_ids must be unique (one entry per resampling unit)")
    n = len(roots)
    point = stat_fn(np.arange(n))
    names = list(point.keys())
    rng = np.random.default_rng(seed)
    reps = {k: np.full(B, np.nan) for k in names}
    for b in range(B):
        idx = rng.integers(0, n, size=n)
        s = stat_fn(idx)
        for k in names:
            v = s.get(k)
            if not _undefined(v):
                reps[k][b] = float(v)
    out = {}
    for k in names:
        r = reps[k]
        ok = r[~np.isnan(r)]
        lo = hi = None
        if ok.size:
            lo, hi = (float(x) for x in np.quantile(ok, [alpha / 2, 1 - alpha / 2]))
        out[k] = {
            "estimate": None if _undefined(point[k]) else float(point[k]),
            "ci95": [lo, hi],
            "n_undefined_replicates": int(B - ok.size),
            "n_defined_replicates": int(ok.size),
        }
    res = {"B": B, "seed": seed, "unit": unit, "n_units": n, "interval": "percentile", "stats": out}
    if return_replicates:
        res["_replicates"] = reps
    return res
