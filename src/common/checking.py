"""Finite-grid threshold checking with Bonferroni-allocated exact binomial bounds (copied from paper1/src/checking.py).

Rule: for each threshold t on a grid of at most J values, release = available AND p >= t; the one-sided exact
(Clopper-Pearson) upper bound of the released failure rate at level 1 - delta/J must be <= the risk target; the passing
threshold with the highest check coverage is chosen; when none passes the status is "no_feasible_source_policy" and the
minimum-bound row is returned as a descriptive fallback (never a guarantee).

ORDERING RULE (grid before labels): ``write_grid`` must be called for a (generator, family) before any check labels are
loaded; ``GridLock.require`` is called by the check-label loader and raises if the grid has not been frozen. The grid uses
only fitting-partition probabilities (no labels).
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
from scipy.stats import beta

try:  # package import (<paper>/src/common/checking.py)
    from .config import assert_sealed
    from .manifest import sha256_file, utc_now
except ImportError:  # flat import (templates/src_common on sys.path)
    from config import assert_sealed
    from manifest import sha256_file, utc_now

QUANTILE_LEVELS = [round(0.05 * i, 2) for i in range(1, 21)]  # 0.05 ... 1.00


def threshold_grid(probs_fit, J: int = 20) -> list[float]:
    """Sorted unique quantiles 1/J..1 (numpy 'linear' interpolation) of fitting-partition probabilities.
    Fewer than J values are returned when quantiles coincide (e.g. constant controller); the Bonferroni
    divisor stays the REGISTERED J (Paper 1 DECISION D2: conservative, matches the fixed registration)."""
    pf = np.asarray(probs_fit, float)
    pf = pf[~np.isnan(pf)]
    levels = [round((i + 1) / J, 10) for i in range(J)]
    q = np.quantile(pf, levels)
    return sorted({float(v) for v in q})


def upper_bound(e: int, m: int, delta: float = 0.05, J: int = 20) -> float:
    """One-sided exact (Clopper-Pearson) upper bound at level 1 - delta/J."""
    if m == 0 or e == m:
        return 1.0
    return float(beta.ppf(1 - delta / J, e + 1, m - e))


def select_threshold(probs_check, strict_check, available_check, grid, delta: float = 0.05,
                     risk_target: float = 0.10, J: int = 20) -> dict:
    """Arrays are per ELIGIBLE check root (unavailable roots included: they count in the coverage
    denominator and are never accepted). Release rule: available AND p >= t.
    Coverage = accepted / all eligible check roots. J defaults to the REGISTERED 20 even when the
    unique grid is shorter (Paper 1 DECISION D2)."""
    p = np.asarray(probs_check, float)
    s = np.asarray(strict_check, float)
    a = np.asarray(available_check, bool)
    n = p.size
    rows = []
    for t in grid:
        acc = a & (p >= t)
        if np.isnan(s[acc]).any():
            raise ValueError("accepted check candidate without a defined strict label")
        m = int(acc.sum())
        e = int((s[acc] == 0).sum())
        u = upper_bound(e, m, delta, J)
        rows.append({"t": float(t), "m": m, "e": e, "emp_risk": (e / m) if m else None, "upper": u,
                     "coverage": m / n if n else None, "pass": bool(u <= risk_target)})
    passing = [r for r in rows if r["pass"]]
    chosen = max(passing, key=lambda r: (r["coverage"], r["t"])) if passing else None
    fb = min(rows, key=lambda r: (r["upper"], -(r["coverage"] or 0), -r["t"])) if rows else None
    return {
        "risk_target": risk_target, "delta": delta, "J": J, "n_check_roots": int(n),
        "n_available": int(a.sum()), "table": rows,
        "chosen_t": chosen["t"] if chosen else None,
        "chosen": chosen,
        "status": "feasible" if chosen else "no_feasible_source_policy",
        "descriptive_fallback": dict(fb, label="descriptive_fallback") if fb else None,
    }


# ------------------------------------------------------------------------------------------------
# Grid persistence and the grid-before-labels lock
# ------------------------------------------------------------------------------------------------
def grid_path(base, generator: str, family: str) -> Path:
    return Path(base) / "controllers" / generator / f"{family}_grid.json"


def write_grid(base, generator, family, grid, n_fit_probs, note: str = "") -> Path:
    path = grid_path(base, generator, family)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"family": family, "generator": generator, "grid": grid, "quantile_levels": QUANTILE_LEVELS,
                   "n_source_fit_probs": int(n_fit_probs), "written_utc": utc_now(),
                   "written_before_check_labels": True, "note": note}, f, indent=2)
    return path


def load_grid(path) -> list[float]:
    assert_sealed(path)
    with open(path, encoding="utf-8") as f:
        return json.load(f)["grid"]


class GridLock:
    """Records grid files (path + sha256) and refuses check-label loading until every required grid exists."""

    def __init__(self, log=None):
        self.frozen: dict[str, str] = {}
        self.log = log

    def freeze(self, key: str, path: Path) -> None:
        self.frozen[key] = sha256_file(path)
        if self.log:
            self.log.info("GRID_FROZEN %s %s sha256=%s", key, path, self.frozen[key])

    def require(self, keys, purpose: str) -> None:
        missing = [k for k in keys if k not in self.frozen]
        if missing:
            raise RuntimeError(f"grid(s) {missing} not frozen before loading labels for {purpose}")
        if self.log:
            self.log.info("GRID_LOCK_OK before loading %s (grids: %s)", purpose, ", ".join(keys))
