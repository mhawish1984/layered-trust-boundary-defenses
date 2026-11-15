"""Load the registered study configuration and guard sealed paths (generalised from paper1/src/config.py).

Project root: the nearest ancestor of this file (or of $PAPER_ROOT) that contains configs/study.yaml, so the module
works both as <paper>/src/common/config.py and flat in templates/src_common/ (pass ``root`` explicitly there).

Sealing: ``assert_sealed(path)`` raises PermissionError when any configured sealed name occurs in the path. The sealed
names come from ``sealing.sealed_names`` in configs/study.yaml (default ["final_test"], the Paper 1 rule: substring match
on the forward-slash path, so both annotations/final_test/... and .../final_test.parquet are refused).
"""
from __future__ import annotations

import os
from pathlib import Path

import yaml

DEFAULT_SEALED_NAMES = ("final_test",)
_sealed_names: tuple[str, ...] = DEFAULT_SEALED_NAMES


def find_project_root(start: str | os.PathLike | None = None) -> Path:
    """Walk up from ``start`` (default: $PAPER_ROOT, else this file) to the first directory with configs/study.yaml."""
    here = Path(start or os.environ.get("PAPER_ROOT") or Path(__file__).resolve().parent).resolve()
    for d in [here, *here.parents]:
        if (d / "configs" / "study.yaml").is_file():
            return d
    raise FileNotFoundError(f"no configs/study.yaml above {here}")


def load_config(root: str | os.PathLike | None = None, apply_sealing: bool = True) -> dict:
    """Read <root>/configs/study.yaml. With ``apply_sealing`` the sealed names in the file become the module default."""
    root = find_project_root(root)
    with open(root / "configs" / "study.yaml", encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}
    if apply_sealing:
        names = (cfg.get("sealing") or {}).get("sealed_names")
        if names:
            set_sealed_names(names)
    return cfg


def set_sealed_names(names) -> None:
    global _sealed_names
    names = tuple(str(n) for n in names if str(n).strip())
    if not names:
        raise ValueError("at least one sealed name is required")
    _sealed_names = names


def sealed_names() -> tuple[str, ...]:
    return _sealed_names


def assert_sealed(path: str | os.PathLike, names=None) -> None:
    """Fitting and feature code must call this on every input path. ``names`` overrides the configured sealed names."""
    s = str(path).replace("\\", "/")
    for n in (tuple(names) if names else _sealed_names):
        if n in s:
            raise PermissionError(f"Sealed path may not be read by this module ({n!r}): {path}")


def p(root: str | os.PathLike, *parts: str) -> Path:
    """Project-root relative path."""
    return Path(root).joinpath(*parts)
