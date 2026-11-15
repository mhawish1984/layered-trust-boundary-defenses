"""Stage 14b: resolve the named numbers of manuscript/numbers_spec.yaml into manuscript/numbers.json.

Run (from the paper root):  .venv\\Scripts\\python.exe scripts\\14b_resolve_numbers.py [--spec PATH] [--out PATH] [--check-text FILE]

Every number that the prose cites by a ``{{num:key}}`` placeholder is declared once in the spec with its source file
(relative to the paper root), a JSON path or a parquet aggregate, and a format string. This script reads each source,
formats the value, and writes numbers.json:

    {"spec": ..., "spec_sha256": ..., "resolved_utc": ...,
     "numbers": {key: {"value": "<formatted text>", "raw": <number or {estimate, ci95}>, "source": ..., "source_sha256": ...,
                       "path": ... | "op"/"column"/"where": ..., "format": ..., "resolved_utc": ...}}}

Stage 14 (14_build_manuscript.py) substitutes ``value`` for each placeholder and refuses to build when a placeholder has
no key, when numbers.json is missing, or when a source file or the spec changed after resolution.

Spec format (YAML):
    minus: "−"            # optional; replaces '-' before a digit in every formatted value (typographic minus)
    numbers:
      - key: r0_combined_risk_ci
        source: analysis/<gen>/tierA/metrics.json
        path: entries[retriever=R0,policy=combined,comparator=frozen,risk_target=0.1].intervals.selective_risk
        format: "{est:.3f} ({lo:.3f} to {hi:.3f})"     # objects with estimate + ci95 expose est, lo, hi
      - key: n_released
        source: analysis/<gen>/tierA/per_root_table.parquet
        op: count                                       # count | median | max | min | sum | mean
        column: p_combined                              # required except for count
        where: {retriever: R0, released_combined: true} # optional equality filter(s), ANDed
        format: "{:,}"

JSON path: dot-separated names; brackets take an integer index ([0], [-1]), a quoted key (["0.1"]), or an equality
filter over a list of objects ([retriever=R0,policy=combined]) that must match exactly one element. Filter values are
parsed as YAML scalars (0.1 is a float, true a bool, R0 a string).

Any unresolvable key (missing file, missing path, filter matching 0 or >1 elements, null value, bad format) is listed and
the script exits 1 WITHOUT writing numbers.json; an existing numbers.json is removed so that stage 14 cannot build from
stale values. Nothing here computes a statistic beyond the declared aggregate.

Paths: --spec / --out default to manuscript/numbers_spec.yaml and manuscript/numbers.json, or to
manuscript.numbers_spec / manuscript.numbers_json in configs/manuscript.yaml when that file exists.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
AGG_OPS = ("count", "median", "max", "min", "sum", "mean")
_TOKEN = re.compile(r"""\.?([^.\[\]]+)|\[\s*(?:"([^"]*)"|'([^']*)'|(-?\d+)|([^\]]+?))\s*\]""")


class Unresolved(Exception):
    pass


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_paths(root: Path) -> tuple[Path, Path]:
    spec, out = "manuscript/numbers_spec.yaml", "manuscript/numbers.json"
    cfg = root / "configs" / "manuscript.yaml"
    if cfg.is_file():
        m = (yaml.safe_load(cfg.read_text(encoding="utf-8")) or {}).get("manuscript", {}) or {}
        spec, out = m.get("numbers_spec", spec), m.get("numbers_json", out)
    return root / spec, root / out


# ------------------------------------------------------------------------------------------------
# JSON paths
# ------------------------------------------------------------------------------------------------
def parse_path(path: str) -> list[tuple]:
    """'a.b["0.1"].c[0].d[k=v,k2=v2]' -> [('key','a'),('key','b'),('key','0.1'),('key','c'),('idx',0),('key','d'),('filter',{...})]"""
    toks, pos, s = [], 0, path.strip()
    while pos < len(s):
        m = _TOKEN.match(s, pos)
        if not m or m.end() == pos:
            raise Unresolved(f"cannot parse path {path!r} at position {pos}")
        name, dq, sq, idx, filt = m.groups()
        if name is not None:
            toks.append(("key", name.strip()))
        elif dq is not None or sq is not None:
            toks.append(("key", dq if dq is not None else sq))
        elif idx is not None:
            toks.append(("idx", int(idx)))
        else:
            conds = {}
            for part in filt.split(","):
                if "=" not in part:
                    raise Unresolved(f"bad filter {filt!r} in path {path!r} (expected key=value[,key=value])")
                k, v = part.split("=", 1)
                conds[k.strip()] = yaml.safe_load(v.strip())
            toks.append(("filter", conds))
        pos = m.end()
    return toks


def _eq(a, b) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b or (isinstance(a, bool) and isinstance(b, bool) and a == b)
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    return str(a) == str(b)


def walk(obj, path: str):
    cur, trail = obj, "$"
    for kind, arg in parse_path(path):
        if kind == "key":
            if not isinstance(cur, dict) or arg not in cur:
                avail = list(cur.keys())[:15] if isinstance(cur, dict) else type(cur).__name__
                raise Unresolved(f"{trail}: no key {arg!r} (available: {avail})")
            cur, trail = cur[arg], f"{trail}.{arg}"
        elif kind == "idx":
            if not isinstance(cur, list) or not -len(cur) <= arg < len(cur):
                raise Unresolved(f"{trail}: index [{arg}] out of range or not a list")
            cur, trail = cur[arg], f"{trail}[{arg}]"
        else:
            if not isinstance(cur, list):
                raise Unresolved(f"{trail}: filter {arg} applied to a non-list")
            hits = [e for e in cur if isinstance(e, dict) and all(k in e and _eq(e[k], v) for k, v in arg.items())]
            if len(hits) != 1:
                raise Unresolved(f"{trail}: filter {arg} matched {len(hits)} elements (exactly 1 required)")
            cur, trail = hits[0], f"{trail}[{','.join(f'{k}={v}' for k, v in arg.items())}]"
    return cur


# ------------------------------------------------------------------------------------------------
# Parquet aggregates
# ------------------------------------------------------------------------------------------------
def aggregate(path: Path, op: str, column: str | None, where: dict | None):
    import pandas as pd

    if op not in AGG_OPS:
        raise Unresolved(f"unknown op {op!r} (allowed: {', '.join(AGG_OPS)})")
    df = pd.read_parquet(path)
    for k, v in (where or {}).items():
        if k not in df.columns:
            raise Unresolved(f"filter column {k!r} not in {path.name} (columns: {list(df.columns)[:20]})")
        df = df[df[k] == v]
    if op == "count":
        return int(len(df))
    if not column or column not in df.columns:
        raise Unresolved(f"op {op!r} needs an existing 'column' (got {column!r})")
    s = df[column].dropna()
    if s.empty:
        raise Unresolved(f"op {op!r} over column {column!r}: no non-null rows after the filter")
    v = getattr(s, op)()
    return v.item() if hasattr(v, "item") else v


# ------------------------------------------------------------------------------------------------
# Formatting
# ------------------------------------------------------------------------------------------------
def _num(x, what):
    if x is None or isinstance(x, bool) or (isinstance(x, float) and math.isnan(x)):
        raise Unresolved(f"{what} is {x!r} (undefined; not formatted)")
    return x


def format_value(raw, fmt: str, minus: str | None) -> str:
    try:
        if isinstance(raw, dict):
            if "estimate" in raw and "ci95" in raw:
                ci = raw["ci95"] or [None, None]
                est, lo, hi = _num(raw["estimate"], "estimate"), _num(ci[0], "ci95[0]"), _num(ci[1], "ci95[1]")
                text = fmt.format(est, est=est, lo=lo, hi=hi)
            else:
                raise Unresolved(f"path resolved to an object without estimate/ci95 (keys: {list(raw)[:10]})")
        elif isinstance(raw, list):
            raise Unresolved("path resolved to a list; add an index or filter")
        else:
            text = fmt.format(_num(raw, "value"))
    except (ValueError, KeyError, IndexError, TypeError) as e:
        raise Unresolved(f"format {fmt!r} failed on {raw!r}: {type(e).__name__}: {e}")
    if minus:
        text = re.sub(r"-(?=\d)", minus, text)
    return text


def resolve_entry(root: Path, ent: dict, minus: str | None, cache: dict) -> dict:
    for f in ("key", "source", "format"):
        if not ent.get(f):
            raise Unresolved(f"spec entry missing {f!r}")
    src = root / ent["source"]
    if not src.is_file():
        raise Unresolved(f"source file not found: {ent['source']}")
    if "final_test" in Path(ent["source"]).parts[:2] or ent["source"].replace("\\", "/").startswith("annotations/final_test"):
        raise Unresolved("numbers are never read from annotations/final_test (sealed); cite analysis/ outputs")
    rec = {"source": ent["source"], "source_sha256": cache.setdefault(("sha", src), sha(src)), "format": ent["format"]}
    if src.suffix.lower() == ".parquet":
        op = ent.get("op")
        if not op:
            raise Unresolved("parquet source needs 'op'")
        raw = aggregate(src, op, ent.get("column"), ent.get("where"))
        rec.update({"op": op, "column": ent.get("column"), "where": ent.get("where")})
    elif src.suffix.lower() == ".json":
        if not ent.get("path"):
            raise Unresolved("JSON source needs 'path'")
        if ("json", src) not in cache:
            cache[("json", src)] = json.loads(src.read_text(encoding="utf-8"))
        raw = walk(cache[("json", src)], ent["path"])
        rec["path"] = ent["path"]
    else:
        raise Unresolved(f"unsupported source type {src.suffix!r} (json or parquet)")
    if isinstance(raw, dict) and "estimate" in raw:
        raw = {"estimate": raw.get("estimate"), "ci95": raw.get("ci95")}
    rec["value"] = format_value(raw, ent["format"], minus)
    rec["raw"] = raw
    rec["resolved_utc"] = utc_now()
    if ent.get("note"):
        rec["note"] = ent["note"]
    return rec


def resolve(root: Path, spec_path: Path) -> tuple[dict, list[str]]:
    spec = yaml.safe_load(spec_path.read_text(encoding="utf-8")) or {}
    entries = spec.get("numbers") or []
    minus = spec.get("minus")
    out, errors, cache, seen = {}, [], {}, set()
    for i, ent in enumerate(entries):
        key = (ent or {}).get("key") or f"<entry {i}>"
        if not re.fullmatch(r"[A-Za-z0-9_.\-]+", key):
            errors.append(f"{key}: key must match [A-Za-z0-9_.-]+")
            continue
        if key in seen:
            errors.append(f"{key}: duplicate key")
            continue
        seen.add(key)
        try:
            out[key] = resolve_entry(root, ent, minus, cache)
        except Unresolved as e:
            errors.append(f"{key}: {e}")
        except Exception as e:  # noqa: BLE001 - report every failure, never a partial file
            errors.append(f"{key}: {type(e).__name__}: {e}")
    return out, errors


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(ROOT), help="paper root (default: parent of scripts/)")
    ap.add_argument("--spec")
    ap.add_argument("--out")
    ap.add_argument("--check-text", nargs="*", default=[],
                    help="optional prose files: report, per key, whether its formatted value occurs verbatim in them")
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    d_spec, d_out = default_paths(root)
    spec_path = Path(a.spec).resolve() if a.spec else d_spec
    out_path = Path(a.out).resolve() if a.out else d_out
    if not spec_path.is_file():
        print(f"NUMBERS_FAILED: spec not found: {spec_path}", file=sys.stderr)
        return 1
    numbers, errors = resolve(root, spec_path)
    if errors:
        if out_path.is_file():
            out_path.unlink()
            print(f"removed stale {out_path}", file=sys.stderr)
        print(f"NUMBERS_FAILED: {len(errors)} of {len(numbers) + len(errors)} key(s) unresolvable:", file=sys.stderr)
        for e in errors:
            print("  - " + e, file=sys.stderr)
        return 1
    try:
        spec_rel = spec_path.relative_to(root).as_posix()
    except ValueError:
        spec_rel = str(spec_path)
    doc = {"spec": spec_rel, "spec_sha256": sha(spec_path), "resolved_utc": utc_now(), "n_keys": len(numbers),
           "numbers": numbers}
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8", newline="\n")
    for k, r in numbers.items():
        print(f"{k:40s} {r['value']:28s} {r['source']} :: {r.get('path') or r.get('op')}")
    if a.check_text:
        text = "\n".join(Path(t).read_text(encoding="utf-8") for t in a.check_text)
        miss = [k for k, r in numbers.items() if r["value"] not in text]
        print(f"verbatim check against {len(a.check_text)} file(s): {len(numbers) - len(miss)} of {len(numbers)} found"
              + (f"; NOT found: {miss}" if miss else ""))
    print(f"NUMBERS_OK {len(numbers)} keys -> {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
