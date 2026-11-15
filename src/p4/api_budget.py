"""Enforced API cost ledger shared by every Paper 4 API caller (PI brief stage 04-API, 2026-11-05).

One append-only JSONL ledger, `logs/api_ledger.jsonl` (paper4 root), for all API use: E2/E5 victims, judges, and the
synthetic-data generator. Prices come from `configs/api_prices.yaml`; the hard total cap and the per-budget-line caps
from `configs/api_budget.yaml`.

Protocol (safe for parallel processes):
  res = ledger.reserve(line, caller, model, projected_usd, session=..., session_cap=...)
        -> under the lock: refuses (BudgetExceeded) if  spent + projected > cap  for the total, the line, or the
           session; otherwise appends a `reserve` row.
  ... make the API call ...
  ledger.settle(res, usage, status=..., stop_reason=...)
        -> appends a `charge` row with token counts and the cost computed from the price table.
Spent = sum of `charge` costs + projected cost of every reservation that has no charge yet (an open reservation,
including one left by a crashed process, counts as spent: conservative). Cached responses never reach the ledger
(cost 0). Rows are never rewritten.

Use from another agent's code (for example the synthetic generator):
    from p4.api_budget import Ledger, BudgetExceeded
    led = Ledger()
    res = led.reserve("synth_generation", "synth-gen", "claude-sonnet-5-5", led.project("claude-sonnet-5-5", body_chars, max_tokens))
    resp = client.messages.create(...)
    led.settle(res, resp.usage.model_dump())
"""
from __future__ import annotations

import json
import os
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
LEDGER = ROOT / "logs" / "api_ledger.jsonl"
PRICES = ROOT / "configs" / "api_prices.yaml"
BUDGET = ROOT / "configs" / "api_budget.yaml"


class BudgetExceeded(RuntimeError):
    """Raised when a call would push spending past a cap. Callers must stop the batch, not retry."""


def _utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _load_yaml(path: Path) -> dict[str, Any]:
    import yaml
    return yaml.safe_load(path.read_text(encoding="utf-8"))


class _FileLock:
    """Cross-process lock by exclusive creation of a lock file (works on Windows and POSIX). A lock older than
    `stale_s` is treated as abandoned (holders only read and append a line, which takes milliseconds)."""

    def __init__(self, path: Path, timeout_s: float = 60.0, stale_s: float = 120.0):
        self.path, self.timeout_s, self.stale_s = path, timeout_s, stale_s

    def __enter__(self):
        deadline = time.time() + self.timeout_s
        while True:
            try:
                fd = os.open(str(self.path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd, f"{os.getpid()} {_utc()}".encode())
                os.close(fd)
                return self
            except FileExistsError:
                try:
                    if time.time() - self.path.stat().st_mtime > self.stale_s:
                        self.path.unlink(missing_ok=True)
                        continue
                except FileNotFoundError:
                    continue
                if time.time() > deadline:
                    raise TimeoutError(f"could not acquire {self.path}")
                time.sleep(0.02)

    def __exit__(self, *exc):
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            pass


class Ledger:
    def __init__(self, ledger_path: Path = LEDGER, prices_path: Path = PRICES, budget_path: Path = BUDGET):
        self.path = Path(ledger_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock_path = self.path.with_suffix(".lock")
        self.prices = _load_yaml(Path(prices_path))["models"]
        b = _load_yaml(Path(budget_path))
        self.total_cap = float(b["total_cap_usd"])
        self.line_caps = {k: float(v) for k, v in b["lines"].items()}

    # ---- pricing ----
    def cost(self, model: str, usage: dict[str, Any]) -> float:
        p = self.prices[model]
        inp = int(usage.get("input_tokens", 0) or 0)
        cw = int(usage.get("cache_creation_input_tokens", 0) or 0)
        cr = int(usage.get("cache_read_input_tokens", 0) or 0)
        out = int(usage.get("output_tokens", 0) or 0)
        card = p["standard"]
        if "long_context" in p and inp + cw + cr > int(p["long_context"]["above_prompt_tokens"]):
            card = p["long_context"]
        return (inp * card["input"] + cw * card["cache_write_5m"] + cr * card["cache_read"]
                + out * card["output"]) / 1e6

    def project(self, model: str, body_chars: int, max_tokens: int, chars_per_token: float = 2.5) -> float:
        """Conservative projection: every input token at the full (uncached) input rate, the whole max_tokens as
        output, and a deliberately low chars-per-token ratio (more tokens than real)."""
        est_in = int(body_chars / chars_per_token) + 1
        return self.cost(model, {"input_tokens": est_in, "output_tokens": max_tokens})

    # ---- reading ----
    def rows(self) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append(json.loads(line))
        return out

    def spent(self, line: str | None = None, session: str | None = None, rows: list | None = None) -> float:
        rows = self.rows() if rows is None else rows
        charged = {r["reservation"] for r in rows if r.get("type") == "charge"}
        total = 0.0
        for r in rows:
            if line is not None and r.get("line") != line:
                continue
            if session is not None and r.get("session") != session:
                continue
            if r.get("type") == "charge":
                total += float(r.get("cost_usd", 0.0))
            elif r.get("type") == "reserve" and r["id"] not in charged:
                total += float(r.get("projected_usd", 0.0))
        return total

    # ---- enforcement ----
    def _check(self, rows, line: str, projected: float, session: str | None, session_cap: float | None) -> None:
        if line not in self.line_caps:
            raise BudgetExceeded(f"unknown budget line {line!r}; known: {sorted(self.line_caps)}")
        tot, ln = self.spent(rows=rows), self.spent(line=line, rows=rows)
        if tot + projected > self.total_cap:
            raise BudgetExceeded(f"total cap ${self.total_cap:.2f}: spent ${tot:.4f} + projected ${projected:.4f}")
        if ln + projected > self.line_caps[line]:
            raise BudgetExceeded(f"line {line} cap ${self.line_caps[line]:.2f}: spent ${ln:.4f} + projected "
                                 f"${projected:.4f}")
        if session_cap is not None:
            ss = self.spent(session=session, rows=rows)
            if ss + projected > session_cap:
                raise BudgetExceeded(f"session {session} cap ${session_cap:.2f}: spent ${ss:.4f} + projected "
                                     f"${projected:.4f}")

    def check(self, projected: float, line: str, session: str | None = None, session_cap: float | None = None) -> None:
        """Raise BudgetExceeded if spent + projected would exceed the total, line or session cap."""
        with _FileLock(self.lock_path):
            self._check(self.rows(), line, projected, session, session_cap)

    def _append(self, row: dict[str, Any]) -> None:
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def reserve(self, line: str, caller: str, model: str, projected: float, session: str | None = None,
                session_cap: float | None = None) -> dict[str, Any]:
        with _FileLock(self.lock_path):
            self._check(self.rows(), line, projected, session, session_cap)
            row = {"utc": _utc(), "type": "reserve", "id": uuid.uuid4().hex, "caller": caller, "model": model,
                   "line": line, "session": session, "projected_usd": round(projected, 6)}
            self._append(row)
        return row

    def settle(self, reservation: dict[str, Any], usage: dict[str, Any] | None, status: str = "ok",
               stop_reason: str | None = None, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        usage = usage or {}
        cost = self.cost(reservation["model"], usage) if status != "error" or usage else 0.0
        row = {"utc": _utc(), "type": "charge", "reservation": reservation["id"], "caller": reservation["caller"],
               "model": reservation["model"], "line": reservation["line"], "session": reservation.get("session"),
               "input_tokens": int(usage.get("input_tokens", 0) or 0),
               "cache_write_tokens": int(usage.get("cache_creation_input_tokens", 0) or 0),
               "cache_read_tokens": int(usage.get("cache_read_input_tokens", 0) or 0),
               "output_tokens": int(usage.get("output_tokens", 0) or 0),
               "cost_usd": round(cost, 8), "status": status, "stop_reason": stop_reason}
        if extra:
            row.update(extra)
        with _FileLock(self.lock_path):
            self._append(row)
        return row
