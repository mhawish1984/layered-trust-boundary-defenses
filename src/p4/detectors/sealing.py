"""Write guards for E1 outputs (stage 05).

* ``write_sealed`` writes rows ONLY under a path that contains the sealed name ``final_test``; nothing in stage 05 ever
  reads such a file back (no metric is computed on sealed rows).
* ``write_dev`` refuses a path containing ``final_test`` and refuses any row whose ``partition`` is ``test`` or which is
  flagged ``oof`` (cross-fitted out-of-fold prediction), so development files cannot carry sealed material.
* ``assert_validation_only`` is called by every metric computation on development data.
"""
from __future__ import annotations

import json
from pathlib import Path

SEALED = "final_test"


def _dump(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n")
    tmp.replace(path)


def write_sealed(path: str | Path, rows: list[dict]) -> int:
    p = Path(path)
    if SEALED not in str(p).replace("\\", "/"):
        raise PermissionError(f"sealed rows must be written under a '{SEALED}' path: {p}")
    _dump(p, rows)
    return len(rows)


def write_dev(path: str | Path, rows: list[dict]) -> int:
    p = Path(path)
    if SEALED in str(p).replace("\\", "/"):
        raise PermissionError(f"development writer may not write under a sealed path: {p}")
    for r in rows:
        if r.get("partition") == "test" or r.get("oof"):
            raise PermissionError(f"test-partition/OOF row refused by the development writer: {r.get('id')}")
        if "partition" not in r:
            raise ValueError("development rows must carry their partition")
    _dump(p, rows)
    return len(rows)


def write_json_dev(path: str | Path, obj) -> None:
    p = Path(path)
    if SEALED in str(p).replace("\\", "/"):
        raise PermissionError(f"development writer may not write under a sealed path: {p}")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=False), encoding="utf-8")


def assert_validation_only(rows: list[dict]) -> None:
    bad = [r.get("id") for r in rows if r.get("partition") != "validation" or r.get("oof")]
    if bad:
        raise PermissionError(f"metric requested on non-validation rows: {bad[:5]}")
