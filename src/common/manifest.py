"""Hashing, timestamps and the per-stage manifest writer (generalised from paper1/src/config.py).

Every stage writes <stage_dir>/manifest.json with input hashes, configuration, outputs, timestamps and
software versions (skills/reproducibility-and-logging.md). This module has no project-specific imports.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path

# distributions whose versions go into every manifest; extend per paper via write_manifest(..., packages=[...])
DEFAULT_PACKAGES = (("numpy", "numpy"), ("pandas", "pandas"), ("scipy", "scipy"), ("scikit-learn", "sklearn"),
                    ("pyyaml", "yaml"), ("pyarrow", "pyarrow"))


def sha256_file(path: str | os.PathLike) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def software_versions(packages=DEFAULT_PACKAGES) -> dict:
    """Package versions via importlib.metadata (no heavy imports). ``packages``: iterable of (dist name, key)."""
    from importlib.metadata import PackageNotFoundError, version

    out = {"python": sys.version.split()[0], "platform": platform.platform(), "machine": platform.machine()}
    for dist, key in packages:
        try:
            out[key] = version(dist)
        except PackageNotFoundError:
            out[key] = None
    return out


def write_manifest(stage_dir: str | os.PathLike, stage: str, inputs: dict, config: dict, outputs: dict, started: str,
                   extra: dict | None = None, packages=DEFAULT_PACKAGES) -> Path:
    """Write <stage_dir>/manifest.json. ``inputs`` maps names to file paths (hashed here; a missing file gets sha256 None);
    ``outputs`` maps names to counts or paths; ``started`` is a utc_now() string taken at stage start."""
    stage_dir = Path(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)
    man = {
        "stage": stage,
        "started_utc": started,
        "finished_utc": utc_now(),
        "inputs": {k: {"path": str(v), "sha256": sha256_file(v) if Path(v).is_file() else None} for k, v in inputs.items()},
        "config": config,
        "outputs": outputs,
        "software": software_versions(packages),
    }
    if extra:
        man.update(extra)
    path = stage_dir / "manifest.json"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(man, f, ensure_ascii=False, indent=2)
    return path
