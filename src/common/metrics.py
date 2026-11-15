"""Operational, calibration and ranking metrics (copied from paper1/src/metrics.py; § numbers refer to the Paper 1 handbook).

Conventions used throughout:
- ``p`` is the predicted probability of STRICT SUCCESS (label 1 = success, 0 = strict failure).
- A "failure" is ``y == 0``. Selective risk is the failure rate among released answers.
- Nothing is clipped except inside ``nll`` (epsilon rule, §11.2), and that is reported.
- Functions return ``None`` for undefined quantities (never 0 as a stand-in).
"""
from __future__ import annotations

import math

import numpy as np

EPS = 1e-6


def _arr(x, dtype=float) -> np.ndarray:
    return np.asarray(x, dtype=dtype)


# ----------------------------------------------------------------------------------------------
# Operational metrics (§11.1). Inputs are per ELIGIBLE root arrays.
#   released: bool (substantive answer AND p >= t)
#   failure : bool/0-1 (strict failure; only consulted where released)
# ----------------------------------------------------------------------------------------------
def coverage(released) -> float | None:
    r = _arr(released, bool)
    return None if r.size == 0 else float(r.sum() / r.size)


def selective_risk(released, failure) -> float | None:
    r = _arr(released, bool)
    if r.sum() == 0:
        return None  # undefined when nothing is released (§11.1): never replaced by 0
    f = _arr(failure, float)[r]
    if np.isnan(f).any():
        raise ValueError("released answer without a defined strict label")
    return float(f.sum() / r.sum())


def released_error_frequency(released, failure) -> float | None:
    r = _arr(released, bool)
    if r.size == 0:
        return None
    f = np.where(r, _arr(failure, float), 0.0)
    if np.isnan(f).any():
        raise ValueError("released answer without a defined strict label")
    return float(f.sum() / r.size)


def operational(released, failure) -> dict:
    r = _arr(released, bool)
    f = np.where(r, _arr(failure, float), 0.0)
    return {
        "n_roots": int(r.size),
        "n_released": int(r.sum()),
        "n_released_failures": int(np.nansum(f)),
        "coverage": coverage(r),
        "selective_risk": selective_risk(r, failure),
        "released_error_frequency": released_error_frequency(r, failure),
    }


# ----------------------------------------------------------------------------------------------
# Probability calibration (§11.2). Inputs: substantive candidates with defined labels.
# ----------------------------------------------------------------------------------------------
def brier(p, y) -> float | None:
    p, y = _arr(p), _arr(y)
    return None if p.size == 0 else float(np.mean((p - y) ** 2))


def nll(p, y, eps: float = EPS) -> float | None:
    """Binary NLL. Probabilities are clipped to [eps, 1-eps] for this computation ONLY (registered rule)."""
    p, y = _arr(p), _arr(y)
    if p.size == 0:
        return None
    pc = np.clip(p, eps, 1 - eps)
    return float(-np.mean(y * np.log(pc) + (1 - y) * np.log(1 - pc)))


def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float | None, float | None]:
    if n == 0:
        return None, None
    ph = k / n
    den = 1 + z * z / n
    c = (ph + z * z / (2 * n)) / den
    h = z * math.sqrt(ph * (1 - ph) / n + z * z / (4 * n * n)) / den
    # exact endpoints at k = 0 and k = n (c - h / c + h are 0 / 1 analytically; floating point can give +-1e-17,
    # which made the lower bound exceed the observed rate 0 and broke the reliability error bars)
    lo = 0.0 if k == 0 else max(0.0, c - h)
    hi = 1.0 if k == n else min(1.0, c + h)
    return lo, hi


def reliability_bins(p, y, n_bins: int = 10, strategy: str = "width") -> list[dict]:
    """Bins with counts, mean prediction, observed success rate and its Wilson 95% interval.

    width: fixed equal-width bins on [0,1]; bin i = [i/n, (i+1)/n), last bin closed at 1.
    frequency: sorted predictions split into n_bins nearly equal consecutive groups
    (np.array_split on a stable sort; tied predictions may straddle a boundary - documented).
    """
    p, y = _arr(p), _arr(y)
    out = []
    if strategy == "width":
        idx = np.minimum((p * n_bins).astype(int), n_bins - 1) if p.size else np.array([], int)
        groups = [(np.where(idx == b)[0], b / n_bins, (b + 1) / n_bins) for b in range(n_bins)]
    elif strategy == "frequency":
        order = np.argsort(p, kind="stable")
        groups = []
        for part in np.array_split(order, n_bins):
            if part.size:
                groups.append((part, float(p[part].min()), float(p[part].max())))
            else:
                groups.append((part, None, None))
    else:
        raise ValueError(strategy)
    for g, lo, hi in groups:
        n = int(g.size)
        k = int(y[g].sum()) if n else 0
        wl, wh = wilson(k, n)
        out.append({
            "lower": lo, "upper": hi, "count": n,
            "mean_pred": float(p[g].mean()) if n else None,
            "obs_rate": float(k / n) if n else None,
            "obs_ci95": [wl, wh],
        })
    return out


def ece(p, y, n_bins: int = 10, strategy: str = "width") -> dict:
    p, y = _arr(p), _arr(y)
    bins = reliability_bins(p, y, n_bins, strategy)
    if p.size == 0:
        return {"ece": None, "strategy": strategy, "n_bins": n_bins, "bin_counts": [b["count"] for b in bins]}
    tot = sum(b["count"] * abs(b["mean_pred"] - b["obs_rate"]) for b in bins if b["count"])
    return {"ece": float(tot / p.size), "strategy": strategy, "n_bins": n_bins, "bin_counts": [b["count"] for b in bins]}


# ----------------------------------------------------------------------------------------------
# Ranking (§11.3). Failure is the positive class for AUPRC; AUROC is for success vs failure.
# ----------------------------------------------------------------------------------------------
def auroc(p, y) -> float | None:
    """AUROC of p for discriminating success (y=1) from failure (y=0); mid-rank tie handling."""
    from scipy.stats import rankdata
    p, y = _arr(p), _arr(y)
    n1 = int((y == 1).sum())
    n0 = int((y == 0).sum())
    if n1 == 0 or n0 == 0:
        return None
    r = rankdata(p)
    return float((r[y == 1].sum() - n1 * (n1 + 1) / 2) / (n1 * n0))


def auprc_failure(p, y) -> dict:
    """Average precision for detecting FAILURES, scoring = 1 - p (low confidence first).

    Ties are handled as blocks: precision is evaluated only at distinct score boundaries
    (sklearn's average_precision_score convention). Prevalence reported beside it (§11.3).
    """
    from sklearn.metrics import average_precision_score
    p, y = _arr(p), _arr(y)
    fail = (y == 0).astype(int)
    prev = float(fail.mean()) if fail.size else None
    if fail.size == 0 or fail.sum() == 0 or fail.sum() == fail.size:
        return {"auprc_failure": None, "failure_prevalence": prev, "n": int(fail.size)}
    return {"auprc_failure": float(average_precision_score(fail, 1 - p)), "failure_prevalence": prev, "n": int(fail.size)}


def _expected_cum_errors(p, fail):
    """Sort by p descending with tied scores as blocks; return (k, E[cum errors at k], p at k).

    Within a tied block of size n_b holding e_b failures, the expected number of failures among
    the first j items of the block under a uniformly random tie permutation is j*e_b/n_b. Because
    the denominator k is fixed, E[errors_k]/k is the exact permutation-averaged risk at k.
    """
    p = _arr(p)
    fail = _arr(fail, float)
    order = np.argsort(-p, kind="stable")
    ps, fs = p[order], fail[order]
    n = ps.size
    if n == 0:
        return np.arange(1, 1), np.zeros(0), ps
    new_block = np.r_[True, ps[1:] != ps[:-1]]
    starts = np.flatnonzero(new_block)
    sizes = np.diff(np.r_[starts, n])
    errs = np.add.reduceat(fs, starts)
    before = np.r_[0.0, np.cumsum(errs)[:-1]]
    bid = np.cumsum(new_block) - 1
    pos = np.arange(n) - starts[bid] + 1
    cum = before[bid] + errs[bid] * pos / sizes[bid]
    return np.arange(1, n + 1), cum, ps


def aurc(p, y, n_total: int | None = None, max_coverage: float | None = None) -> float | None:
    """Area under the risk-coverage curve, normalised to the coverage range (so AURC is a mean risk in [0,1]).

    Candidates (substantive, labelled) are sorted by p descending, ties as blocks (exact average
    over random tie permutations). Coverage at the k-th release is k / n_total, where n_total
    defaults to the number of candidates (classic AURC) or can be the number of eligible roots
    (coverage in the operational sense). Risk is integrated as a left-Riemann sum over the grid
    k = 1..K with step 1/n_total, up to ``max_coverage`` (common attainable coverage range, §11.3),
    and divided by the covered range.
    """
    p, y = _arr(p), _arr(y)
    n = p.size
    if n == 0:
        return None
    n_total = n if n_total is None else int(n_total)
    k, cum, _ = _expected_cum_errors(p, (y == 0))
    risk = cum / k
    if max_coverage is None:
        K = n
    else:
        K = int(math.floor(max_coverage * n_total + 1e-9))
        K = min(K, n)
    if K <= 0:
        return None
    return float(risk[:K].sum() / K)


def risk_coverage_curve(p, y, n_total: int | None = None) -> list[dict]:
    """Points at the end of every tied block: threshold, k released, coverage = k/n_total, risk."""
    p, y = _arr(p), _arr(y)
    n = p.size
    if n == 0:
        return []
    n_total = n if n_total is None else int(n_total)
    k, cum, ps = _expected_cum_errors(p, (y == 0))
    pts = []
    for i in range(n):
        if i == n - 1 or ps[i + 1] != ps[i]:
            pts.append({"threshold": float(ps[i]), "k": int(k[i]), "coverage": float(k[i] / n_total),
                        "risk": float(cum[i] / k[i])})
    return pts


def calibration_block(p, y, n_bins: int = 10, eps: float = EPS) -> dict:
    p, y = _arr(p), _arr(y)
    ap = auprc_failure(p, y)
    return {
        "n": int(p.size),
        "n_success": int((y == 1).sum()),
        "brier": brier(p, y),
        "nll": nll(p, y, eps),
        "nll_eps_rule": f"p clipped to [{eps}, 1-{eps}] for NLL only",
        "ece_width": ece(p, y, n_bins, "width"),
        "ece_frequency": ece(p, y, n_bins, "frequency"),
        "auroc": auroc(p, y),
        "auprc_failure": ap["auprc_failure"],
        "failure_prevalence": ap["failure_prevalence"],
        "aurc": aurc(p, y),
    }
