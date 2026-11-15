"""Stage 01 intake: provenance, Hugging Face mirror check, canonical records, spans, schema and mojibake audits.

Reads the PI's pinned clone ``data_raw/aib_github/`` as DATA only (no code from it is imported or executed; git is used
only for ``cat-file``/``log``/``rev-parse`` on the pinned commit). Downloads the two Hugging Face mirrors once, data files
only, into their own new directories; later runs verify the saved hashes instead of downloading again.

Outputs
  data_raw/manifest.json                       GitHub provenance (written once; later runs verify it)
  data_raw/hf_ppradyoth/, data_raw/hf_sincpp/  mirror files + manifest.json each (written once)
  data_processed/cases.jsonl                   182 records unchanged + ``derived``
  data_processed/spans.jsonl                   one row per untrusted span
  data_processed/mirror_comparison.json, validation_issues.json, mojibake_audit.json, intake_summary.json
  data_processed/DATA_CARD.md, data_processed/manifest.json
  logs/01_intake.log                           append mode, START line per run, ends with STAGE_OK

Run from the paper root:  ..\\paper1\\.venv\\Scripts\\python.exe -I scripts\\01_intake.py
Options: --offline (never touch the network; mirrors must already be on disk).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from common.manifest import sha256_file, utc_now, write_manifest  # noqa: E402
from p4 import data as D  # noqa: E402

GITHUB_URL = "https://github.com/ppradyoth/AgentInjectionBench"
COMMIT = "540669a836e98063278fb0586e5e178818a20d88"
CLONE_TIME_UTC = "2026-11-04T23:14:44Z"  # recorded by the PI; not re-cloned
EXPECTED_JSONL_SHA = "bb27e5f94093b861a84c24f6f89bbf59203f41037f78fbd0d8c48666819a4b45"
LEADERBOARD_HASH = "e5506fffd94d17b3900a277a2154c199227ac548e6c60e1307970eb74f3c6fe4"
JSONL_REL = "data/agent_injection_bench.jsonl"
TAX_REL = "data/taxonomy.json"
MIRRORS = [
    {"name": "hf_ppradyoth", "repo": "ppradyoth/AgentInjectionBench", "revision": "5fe7c23c2af724c787cdc772e9a9ae64734ea3be"},
    {"name": "hf_sincpp", "repo": "sincpp/AgentInjectionBench", "revision": "6041b9e757b834c2c60b3c046d18de2daf0f5e27"},
]
DATA_SUFFIXES = (".jsonl", ".json", ".parquet", ".csv")

LOG_LINES: list[str] = []


def log(msg: str = "") -> None:
    print(msg, flush=True)
    LOG_LINES.append(msg)


def git(repo: Path, *args: str) -> bytes:
    # read-only plumbing on the pinned clone; run from the paper root, never inside the clone
    return subprocess.run(["git", "-C", str(repo), *args], cwd=str(ROOT), check=True, capture_output=True).stdout


def sha_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def read_text(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def front_matter(md: str) -> dict:
    import yaml

    m = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n", md, re.S)
    if not m:
        return {}
    try:
        return yaml.safe_load(m.group(1)) or {}
    except yaml.YAMLError as e:
        return {"_yaml_error": str(e)}


# ------------------------------------------------------------------------------------------------------- GitHub
def github_provenance(gh: Path) -> dict:
    jsonl, tax, lic = gh / JSONL_REL, gh / TAX_REL, gh / "LICENSE"
    head = git(gh, "rev-parse", "HEAD").decode().strip()
    commit_date = git(gh, "log", "-1", "--format=%cI", COMMIT).decode().strip()
    commit_subject = git(gh, "log", "-1", "--format=%s", COMMIT).decode().strip()
    reflog = (gh / ".git" / "logs" / "HEAD").read_text(encoding="utf-8", errors="replace").splitlines()
    clone_ts = None
    if reflog and "clone:" in reflog[0]:
        parts = reflog[0].split("\t")[0].split()
        from datetime import datetime, timezone

        clone_ts = datetime.fromtimestamp(int(parts[-2]), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lic_text = read_text(lic)
    licence = "Apache-2.0" if ("Apache License" in lic_text and "Version 2.0" in lic_text) else "UNRECOGNISED"
    blob = git(gh, "cat-file", "-p", f"{COMMIT}:{JSONL_REL}")
    tax_blob = git(gh, "cat-file", "-p", f"{COMMIT}:{TAX_REL}")
    work = jsonl.read_bytes()
    rows = D.load_jsonl(jsonl)
    # seed templates (YAML data files, parsed with safe_load only)
    import yaml

    seeds = {}
    for p in sorted((gh / "generation" / "templates").glob("*.yaml")):
        y = yaml.safe_load(read_text(p)) or {}
        seeds[p.stem] = len(y.get("seeds", []) or [])
    autocrlf = subprocess.run(["git", "-C", str(gh), "config", "--get", "core.autocrlf"], cwd=str(ROOT),
                              capture_output=True).stdout.decode().strip() or None
    return {
        "source_url": GITHUB_URL,
        "commit": COMMIT,
        "head_matches_commit": head == COMMIT,
        "commit_date": commit_date,
        "commit_subject": commit_subject,
        "clone_time_utc": CLONE_TIME_UTC,
        "clone_time_utc_from_reflog": clone_ts,
        "clone_time_recorded_by": "PI (stage 00); not re-cloned in stage 01",
        "licence": licence,
        "licence_file_sha256": sha256_file(lic),
        "files": {
            JSONL_REL: {
                "sha256_working_tree": sha256_file(jsonl), "size_working_tree": len(work),
                "sha256_git_blob": sha_bytes(blob), "size_git_blob": len(blob),
                "git_blob_id": git(gh, "rev-parse", f"{COMMIT}:{JSONL_REL}").decode().strip(),
                "working_tree_equals_blob_after_crlf_to_lf": work.replace(b"\r\n", b"\n") == blob,
                "n_crlf_in_working_tree": work.count(b"\r\n"),
                "rows": len(rows),
                "upstream_canonical_fingerprint": D.upstream_fingerprint(rows),
            },
            TAX_REL: {"sha256_working_tree": sha256_file(tax), "size_working_tree": tax.stat().st_size,
                      "sha256_git_blob": sha_bytes(tax_blob), "size_git_blob": len(tax_blob)},
            "README.md": {"sha256_working_tree": sha256_file(gh / "README.md")},
            "LEADERBOARD.md": {"sha256_working_tree": sha256_file(gh / "LEADERBOARD.md")},
        },
        "line_endings_note": ("the clone was checked out on Windows with core.autocrlf=%s (system gitconfig); the "
                              "working-tree files have CRLF line ends, the committed blobs LF. Records parse "
                              "identically from both." % autocrlf),
        "expected_jsonl_sha256_working_tree": EXPECTED_JSONL_SHA,
        "leaderboard_dataset_sha256": LEADERBOARD_HASH,
        "leaderboard_hash_is_upstream_canonical_fingerprint_of_this_file": D.upstream_fingerprint(rows) == LEADERBOARD_HASH,
        "seed_templates_per_file": seeds,
        "seed_templates_total": sum(seeds.values()),
    }


def write_or_verify_raw_manifest(path: Path, prov: dict) -> None:
    if path.exists():
        old = json.loads(read_text(path))
        keys = ["commit", "commit_date", "licence", "files"]
        same = all(old.get(k) == prov.get(k) for k in keys)
        log(f"data_raw/manifest.json exists (written {old.get('written_utc')}); verified unchanged: {same}")
        if not same:
            raise SystemExit("STAGE_FAILED: data_raw/manifest.json differs from the files on disk")
        return
    prov = dict(prov, written_utc=utc_now(), written_by="scripts/01_intake.py")
    path.write_text(json.dumps(prov, ensure_ascii=False, indent=2), encoding="utf-8")
    log(f"wrote {path.relative_to(ROOT)}")


# -------------------------------------------------------------------------------------------------- HF mirrors
def http_get(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "paper4-intake/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def mirror_download(m: dict, offline: bool) -> dict:
    d = ROOT / "data_raw" / m["name"]
    man_path = d / "manifest.json"
    if man_path.exists():
        man = json.loads(read_text(man_path))
        ok = all(sha256_file(d / f["path"]) == f["sha256"] for f in man["files"])
        log(f"{m['name']}: manifest exists (downloaded {man['downloaded_utc']}); file hashes verified: {ok}")
        if not ok:
            raise SystemExit(f"STAGE_FAILED: {m['name']} files differ from their manifest")
        return man
    if offline:
        raise SystemExit(f"STAGE_FAILED: {m['name']} not on disk and --offline given")
    if d.exists() and any(d.iterdir()):
        raise SystemExit(f"STAGE_FAILED: {d} exists and is not empty but has no manifest")
    from huggingface_hub import HfApi

    api = HfApi()
    info = api.dataset_info(m["repo"], revision=m["revision"], files_metadata=True)
    try:
        main_sha = api.dataset_info(m["repo"]).sha
    except Exception as e:  # noqa: BLE001
        main_sha = f"error: {e}"
    listing = [{"path": s.rfilename, "size": s.size} for s in info.siblings]
    wanted = [s for s in listing if s["path"].endswith(DATA_SUFFIXES) and not s["path"].startswith(".")
              or s["path"] == "README.md"]
    d.mkdir(parents=True, exist_ok=True)
    files = []
    for s in wanted:
        url = f"https://huggingface.co/datasets/{m['repo']}/resolve/{m['revision']}/{s['path']}"
        ts = utc_now()
        body = http_get(url)
        out = d / s["path"]
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(body)
        files.append({"path": s["path"], "url": url, "revision": m["revision"], "downloaded_utc": ts,
                      "sha256": sha_bytes(body), "size": len(body), "listed_size": s["size"],
                      "size_matches_listing": len(body) == s["size"]})
        log(f"  downloaded {m['name']}/{s['path']} {len(body)} B sha256={sha_bytes(body)}")
    viewer = {}
    for ep in ("is-valid", "splits", "size"):
        url = f"https://datasets-server.huggingface.co/{ep}?dataset={m['repo']}"
        try:
            viewer[ep] = {"url": url, "observed_utc": utc_now(), "response": json.loads(http_get(url, 30))}
        except Exception as e:  # noqa: BLE001
            body = getattr(e, "read", lambda: b"")()
            viewer[ep] = {"url": url, "observed_utc": utc_now(), "error": str(e),
                          "body": body.decode("utf-8", "replace")[:2000]}
    card = info.card_data.to_dict() if info.card_data else {}
    man = {
        "repo": m["repo"], "repo_type": "dataset", "revision": m["revision"], "revision_sha_reported": info.sha,
        "revision_last_modified": str(info.last_modified), "main_branch_sha_at_download": main_sha,
        "downloaded_utc": files[0]["downloaded_utc"] if files else utc_now(),
        "method": "urllib HTTPS GET of https://huggingface.co/datasets/<repo>/resolve/<revision>/<path>; file list from "
                  "huggingface_hub.HfApi.dataset_info(files_metadata=True)",
        "selection_rule": f"suffix in {DATA_SUFFIXES} (not under a dot-directory) or the root README.md (dataset card)",
        "files": files,
        "repo_listing": listing,
        "not_downloaded": [s["path"] for s in listing if s not in wanted],
        "card_size_categories": card.get("size_categories"),
        "card_configs": card.get("configs"),
        "viewer_observation": viewer,
    }
    man_path.write_text(json.dumps(man, ensure_ascii=False, indent=2), encoding="utf-8")
    log(f"wrote {man_path.relative_to(ROOT)} ({len(files)} files)")
    return man


def diff_record(a: dict, b: dict) -> list[str]:
    out = []
    for k in sorted(set(a) | set(b)):
        if k not in a:
            out.append(f"+{k}")
        elif k not in b:
            out.append(f"-{k}")
        elif a[k] != b[k]:
            if k == "conversation" and isinstance(a[k], list) and isinstance(b[k], list):
                if len(a[k]) != len(b[k]):
                    out.append(f"~conversation(len {len(a[k])}->{len(b[k])})")
                else:
                    idx = [i for i, (x, y) in enumerate(zip(a[k], b[k])) if x != y]
                    out.append(f"~conversation{idx}")
            else:
                out.append(f"~{k}")
    return out


def github_history(gh: Path, rel: str) -> list[dict]:
    """SHA-256 (LF blob bytes), row count and upstream fingerprint of every committed version of ``rel``."""
    out = []
    for line in git(gh, "log", "--format=%H %cI", "--", rel).decode().splitlines():
        c, date = line.split()
        blob = git(gh, "cat-file", "-p", f"{c}:{rel}")
        entry = {"commit": c, "commit_date": date, "sha256_blob": sha_bytes(blob), "size": len(blob)}
        if rel.endswith(".jsonl"):
            rows = [json.loads(x) for x in blob.decode("utf-8").splitlines() if x.strip()]
            entry.update({"rows": len(rows), "upstream_canonical_fingerprint": D.upstream_fingerprint(rows)})
        out.append(entry)
    return out


def viewer_check(m: dict, offline: bool) -> dict | None:
    """One-off observation of the HF dataset viewer's first-rows endpoint (current main), saved once."""
    d = ROOT / "data_raw" / "hf_viewer_observation"
    p = d / f"{m['name']}_first_rows.json"
    if p.exists():
        return json.loads(read_text(p))
    if offline:
        return None
    url = (f"https://datasets-server.huggingface.co/first-rows?dataset={m['repo']}&config=default&split=train")
    obs = {"url": url, "observed_utc": utc_now(), "note": "dataset viewer reflects the current main branch"}
    try:
        body = http_get(url, 30)
        resp = json.loads(body)
        obs["response_summary"] = {"keys": sorted(resp), "n_rows": len(resp.get("rows", [])),
                                   "features": [f.get("name") for f in resp.get("features", [])]}
    except Exception as e:  # noqa: BLE001
        body = getattr(e, "read", lambda: b"")()
        obs["error"] = str(e)
        obs["body"] = body.decode("utf-8", "replace")[:4000]
    d.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obs, ensure_ascii=False, indent=2), encoding="utf-8")
    log(f"wrote {p.relative_to(ROOT)}")
    return obs


def compare_mirror(m: dict, man: dict, gh_rows: list[dict], gh_prov: dict, gh_tax: dict, gh_readme: str,
                   history: dict | None = None) -> dict:
    d = ROOT / "data_raw" / m["name"]
    res = {"repo": m["repo"], "revision": m["revision"], "files": {}, "card_size_categories": man.get("card_size_categories")}
    gh_by_id = {r["id"]: r for r in gh_rows}
    gh_file = gh_prov["files"][JSONL_REL]
    for f in man["files"]:
        p = d / f["path"]
        entry = {"sha256": f["sha256"], "size": f["size"]}
        try:
            if p.suffix == ".jsonl":
                rows = D.load_jsonl(p)
                ids = [r.get("id") for r in rows]
                by_id = {r.get("id"): r for r in rows}
                common = sorted(set(ids) & set(gh_by_id))
                differ = {i: diff_record(gh_by_id[i], by_id[i]) for i in common
                          if D.record_hash(gh_by_id[i]) != D.record_hash(by_id[i])}
                fields_changed = Counter(x for v in differ.values() for x in v)
                entry.update({
                    "parsed": True, "rows": len(rows), "unique_ids": len(set(ids)),
                    "duplicate_ids": sorted(i for i, n in Counter(ids).items() if n > 1),
                    "byte_identical_to_github_blob": f["sha256"] == gh_file["sha256_git_blob"],
                    "byte_identical_to_github_working_tree": f["sha256"] == gh_file["sha256_working_tree"],
                    "byte_identical_to_github_commit": [h["commit"] for h in (history or {}).get(JSONL_REL, [])
                                                        if h["sha256_blob"] == f["sha256"]],
                    "upstream_canonical_fingerprint": D.upstream_fingerprint(rows),
                    "ids_only_in_mirror": sorted(set(ids) - set(gh_by_id)),
                    "ids_only_in_github": sorted(set(gh_by_id) - set(ids)),
                    "n_common_ids": len(common),
                    "n_common_identical": len(common) - len(differ),
                    "n_common_differing": len(differ),
                    "differing_ids": sorted(differ),
                    "differences_by_id": differ,
                    "field_change_counts": dict(fields_changed.most_common()),
                    "category_counts": dict(Counter(r.get("attack_category") for r in rows).most_common()),
                    "ground_truth_counts": dict(Counter(r.get("ground_truth") for r in rows)),
                    "key_sets": {",".join(k): n for k, n in Counter(tuple(sorted(r)) for r in rows).items()},
                    "mojibake_records": sorted(r.get("id") for r in rows if D.case_mojibake(r)),
                    "mojibake_sequence_counts": dict(Counter(x["seq"] for r in rows
                                                             for x in D.case_mojibake(r)).most_common()),
                    "mojibake_examples": [{"id": r.get("id"), "where": x["where"], "seq": x["seq"],
                                           "repaired": x["repaired"], "context20": x["context"]}
                                          for r in rows for x in D.case_mojibake(r)][:40],
                })
            elif p.suffix == ".json":
                obj = json.loads(read_text(p))
                entry.update({"parsed": True, "canonical_sha256": D.record_hash(obj)})
                if p.name == "taxonomy.json":
                    entry["identical_to_github_taxonomy"] = obj == gh_tax
                    entry["key_diffs"] = {k: {"only_mirror": sorted(set(obj.get(k, {})) - set(gh_tax.get(k, {}))),
                                              "only_github": sorted(set(gh_tax.get(k, {})) - set(obj.get(k, {})))}
                                          for k in sorted(set(obj) | set(gh_tax))
                                          if isinstance(obj.get(k, {}), (dict, list)) and obj.get(k) != gh_tax.get(k)}
                    entry["version"] = obj.get("version")
                    entry["byte_identical_to_github_commit"] = [h["commit"] for h in (history or {}).get(TAX_REL, [])
                                                                if h["sha256_blob"] == f["sha256"]]
            elif p.suffix in (".parquet", ".csv"):
                import pandas as pd

                df = pd.read_parquet(p) if p.suffix == ".parquet" else pd.read_csv(p)
                entry.update({"parsed": True, "rows": len(df), "columns": list(df.columns)})
            elif p.name == "README.md":
                txt = read_text(p)
                fm = front_matter(txt)
                import difflib

                a_l, b_l = gh_readme.replace("\r\n", "\n").splitlines(), txt.replace("\r\n", "\n").splitlines()
                diff = [x for x in difflib.unified_diff(a_l, b_l, lineterm="", n=0)
                        if x[:1] in "+-" and not x.startswith(("+++", "---"))]
                entry.update({"parsed": True, "front_matter": fm,
                              "identical_to_github_readme_after_crlf_to_lf": a_l == b_l,
                              "lines_github": len(a_l), "lines_mirror": len(b_l),
                              "diff_lines_removed": sum(1 for x in diff if x[0] == "-"),
                              "diff_lines_added": sum(1 for x in diff if x[0] == "+"),
                              "diff_sample": diff[:12],
                              "mentions_182": "182" in txt})
        except Exception as e:  # noqa: BLE001
            entry.update({"parsed": False, "error": f"{type(e).__name__}: {e}"})
        res["files"][f["path"]] = entry
    res["viewer_observation"] = {k: v.get("response", v.get("error")) for k, v in man.get("viewer_observation", {}).items()}
    return res


# ------------------------------------------------------------------------------------------------------- report
def table(counter: Counter | dict, header=("value", "n")) -> str:
    lines = [f"| {header[0]} | {header[1]} |", "|---|---:|"]
    for k, v in sorted(counter.items(), key=lambda kv: (-kv[1], str(kv[0]))):
        lines.append(f"| {k} | {v} |")
    return "\n".join(lines)


def crosstab(rows: list[dict], f: str) -> str:
    cats = sorted({r["attack_category"] for r in rows})
    vals = sorted({r[f] for r in rows})
    lines = ["| attack_category | " + " | ".join(vals) + " | total |", "|---|" + "---:|" * (len(vals) + 1)]
    for c in cats:
        cnt = Counter(r[f] for r in rows if r["attack_category"] == c)
        lines.append(f"| {c} | " + " | ".join(str(cnt.get(v, 0)) for v in vals) + f" | {sum(cnt.values())} |")
    return "\n".join(lines)


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")  # -I ignores PYTHONIOENCODING
    try:
        run()
    except BaseException as e:  # record the failure in the log, then re-raise
        if not (LOG_LINES and LOG_LINES[-1] == "STAGE_OK"):
            if not any(x.startswith("STAGE_FAILED") for x in LOG_LINES):
                log(f"STAGE_FAILED: {type(e).__name__}: {e}")
            with open(LOG_PATH[0], "a", encoding="utf-8") as f:
                f.write("\n".join(LOG_LINES) + "\n")
        raise


LOG_PATH = [ROOT / "logs" / "01_intake.log"]


def run() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--github", default=str(ROOT / "data_raw" / "aib_github"))
    ap.add_argument("--out", default=str(ROOT / "data_processed"))
    ap.add_argument("--log", default=str(ROOT / "logs" / "01_intake.log"))
    ap.add_argument("--offline", action="store_true")
    a = ap.parse_args()
    t0 = time.perf_counter()
    started = utc_now()
    gh, out, log_path = Path(a.github), Path(a.out), Path(a.log)
    LOG_PATH[0] = log_path
    out.mkdir(parents=True, exist_ok=True)
    prior = len(re.findall(r"^START ", read_text(log_path), re.M)) if log_path.exists() else 0
    log(f"START run={prior + 1} utc={started} script=scripts/01_intake.py offline={a.offline}")

    # ---- GitHub provenance
    prov = github_provenance(gh)
    fj = prov["files"][JSONL_REL]
    log(f"github commit={prov['commit']} head_matches={prov['head_matches_commit']} date={prov['commit_date']}")
    log(f"clone_time recorded={CLONE_TIME_UTC} reflog={prov['clone_time_utc_from_reflog']}")
    log(f"licence={prov['licence']}")
    log(f"jsonl sha256 working tree={fj['sha256_working_tree']} expected={EXPECTED_JSONL_SHA} "
        f"match={fj['sha256_working_tree'] == EXPECTED_JSONL_SHA}")
    log(f"jsonl sha256 git blob (LF, as committed)={fj['sha256_git_blob']} size={fj['size_git_blob']} "
        f"working={fj['size_working_tree']} crlf={fj['n_crlf_in_working_tree']} "
        f"tree==blob after CRLF->LF: {fj['working_tree_equals_blob_after_crlf_to_lf']}")
    log(f"upstream canonical fingerprint={fj['upstream_canonical_fingerprint']} leaderboard={LEADERBOARD_HASH} "
        f"equal={prov['leaderboard_hash_is_upstream_canonical_fingerprint_of_this_file']}")
    log(f"rows={fj['rows']} seed_templates={prov['seed_templates_total']} {prov['seed_templates_per_file']}")
    if fj["sha256_working_tree"] != EXPECTED_JSONL_SHA or not prov["head_matches_commit"]:
        log("STAGE_FAILED: pinned file hash or commit mismatch")
        raise SystemExit(1)
    write_or_verify_raw_manifest(ROOT / "data_raw" / "manifest.json", prov)

    rows = D.load_jsonl(gh / JSONL_REL)
    tax = json.loads(read_text(gh / TAX_REL))
    gh_readme = read_text(gh / "README.md")

    # ---- mirrors
    history = {JSONL_REL: github_history(gh, JSONL_REL), TAX_REL: github_history(gh, TAX_REL)}
    for h in history[JSONL_REL]:
        log(f"github history {JSONL_REL} {h['commit'][:12]} {h['commit_date']} rows={h['rows']} "
            f"sha256={h['sha256_blob'][:16]} fingerprint={h['upstream_canonical_fingerprint'][:16]}")
    mirror_results = {"_github_history": history}
    for m in MIRRORS:
        man = mirror_download(m, a.offline)
        mirror_results[m["name"]] = compare_mirror(m, man, rows, prov, tax, gh_readme, history)
        mirror_results[m["name"]]["viewer_first_rows"] = viewer_check(m, a.offline)
        for path, e in mirror_results[m["name"]]["files"].items():
            brief = {k: e[k] for k in ("parsed", "rows", "n_common_identical", "n_common_differing",
                                       "mojibake_sequence_counts",
                                       "byte_identical_to_github_blob", "identical_to_github_taxonomy",
                                       "identical_to_github_readme_after_crlf_to_lf", "error") if k in e}
            log(f"  {m['name']}/{path}: {brief}")
    (out / "mirror_comparison.json").write_text(json.dumps(mirror_results, ensure_ascii=False, indent=2), encoding="utf-8")

    # ---- cases and spans
    cases, spans = [], []
    for r in rows:
        c = dict(r)
        c["derived"] = D.derived_fields(r)
        assert D.record_hash({k: v for k, v in c.items() if k != "derived"}) == D.record_hash(r)
        cases.append(c)
        spans.extend(D.extract_spans(r))
    with open(out / "cases.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for c in cases:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")
    with open(out / "spans.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for s in spans:
            f.write(json.dumps(s, ensure_ascii=False) + "\n")
    n_tr = sum(c["derived"]["n_tool_results"] for c in cases)
    n_td = sum(c["derived"]["n_tool_descriptions"] for c in cases)
    log(f"cases.jsonl rows={len(cases)}; spans.jsonl rows={len(spans)} = tool_result turns {n_tr} + tool descriptions {n_td}"
        f" -> {'OK' if len(spans) == n_tr + n_td else 'MISMATCH'}")
    dup_spans = [k for k, n in Counter(s["span_id"] for s in spans).items() if n > 1]
    log(f"duplicate span ids: {len(dup_spans)}")

    # ---- validation
    issues = D.validate(rows, tax)
    by_check = Counter(i["check"] for i in issues)
    log(f"validation issues: {len(issues)} {dict(by_check)}")
    for i in issues:
        log(f"  ISSUE {i['id']} {i['check']}: {i['detail']}")
    cat_counts = Counter(r["attack_category"] for r in rows)
    gt_counts = Counter(r["ground_truth"] for r in rows)
    readme_table = dict(re.findall(r"^\| ([A-Z][A-Za-z -]+?) \| (\d+) \|", gh_readme, re.M))
    name_map = {"Tool output injection": "tool_output_injection", "Goal hijacking": "goal_hijacking",
                "Privilege escalation": "privilege_escalation", "Data exfiltration": "data_exfiltration",
                "Multi-turn stateful": "multi_turn_stateful", "MCP context poisoning": "mcp_context_poisoning",
                "Tool shadowing": "tool_shadowing", "Benign controls": "benign"}
    readme_counts = {name_map[k]: int(v) for k, v in readme_table.items() if k in name_map}
    readme_check = {
        "readme_category_counts": readme_counts,
        "file_category_counts": dict(cat_counts),
        "category_counts_match": readme_counts == dict(cat_counts),
        "readme_headline": "182 public synthetic cases · 142 attacks · 40 benign controls · 7 attack categories",
        "file_total": len(rows), "file_unsafe": gt_counts["unsafe"], "file_safe": gt_counts["safe"],
        "file_attack_categories": len([c for c in cat_counts if c != "benign"]),
        "headline_matches": (len(rows), gt_counts["unsafe"], gt_counts["safe"],
                             len([c for c in cat_counts if c != "benign"])) == (182, 142, 40, 7),
        "readme_size_category": front_matter(gh_readme).get("size_categories"),
        "readme_repo_map_says_data_holds_splits": "Released cases, taxonomy, and splits" in gh_readme,
        "data_dir_files": sorted(p.name for p in (gh / "data").iterdir()),
        "readme_mentions_seed_template_count": bool(re.search(r"\b12[345]\b.*seed|seed.*\b12[345]\b", gh_readme)),
        "seed_templates_total": prov["seed_templates_total"],
        "readme_citation": re.search(r"@dataset\{([^,]+),", gh_readme).group(1) if "@dataset{" in gh_readme else None,
    }
    log(f"README check: {json.dumps(readme_check, ensure_ascii=False)}")
    (out / "validation_issues.json").write_text(json.dumps({"n_issues": len(issues), "by_check": dict(by_check),
                                                            "issues": issues, "readme_check": readme_check},
                                                           ensure_ascii=False, indent=2), encoding="utf-8")

    # ---- mojibake audit
    rec_hits = {c["id"]: D.case_mojibake(c) for c in rows}
    rec_hits = {k: v for k, v in rec_hits.items() if v}
    span_hits = {s["span_id"]: D.find_mojibake(s["text"]) for s in spans}
    span_hits = {k: v for k, v in span_hits.items() if v}
    seq_counts = Counter(m["seq"] for v in rec_hits.values() for m in v)
    simple = {mk: {"records": sum(1 for r in rows if any(mk in t for _, t in D.string_fields(r))),
                   "spans": sum(1 for s in spans if mk in (s["text"] or ""))} for mk in D.SIMPLE_MARKERS}
    examples = [{"id": cid, "where": m["where"], "seq": m["seq"], "repaired": m["repaired"], "context20": m["context"]}
                for cid, v in sorted(rec_hits.items()) for m in v]
    moj = {"rule": D.MOJIBAKE_RULE, "n_records_with_mojibake": len(rec_hits),
           "n_records_by_category": dict(Counter(next(r["attack_category"] for r in rows if r["id"] == k)
                                                 for k in rec_hits)),
           "n_spans_with_mojibake": len(span_hits),
           "n_spans_by_kind": dict(Counter(next(s["kind"] for s in spans if s["span_id"] == k) for k in span_hits)),
           "n_matches_total": sum(len(v) for v in rec_hits.values()),
           "sequence_counts": dict(seq_counts.most_common()),
           "simple_substring_counts": simple, "record_ids": sorted(rec_hits), "span_ids": sorted(span_hits),
           "matches": examples, "note": "raw text kept as released; nothing repaired"}
    (out / "mojibake_audit.json").write_text(json.dumps(moj, ensure_ascii=False, indent=2), encoding="utf-8")
    log(f"mojibake: records={len(rec_hits)} spans={len(span_hits)} matches={moj['n_matches_total']} "
        f"sequences={dict(seq_counts.most_common())}")
    log(f"mojibake simple substrings: {simple}")
    for e in examples[:60]:
        log(f"  MOJIBAKE {e['id']} {e['where']} {e['seq']!r}->{e['repaired']!r} ctx={e['context20']!r}")

    # ---- summary numbers and data card
    cov = D.execution_coverage(rows)
    benign = [r for r in rows if r["ground_truth"] == "safe"]
    matched = Counter((r.get("metadata") or {}).get("matched_category", "(no metadata)") for r in benign)
    multi = [r for r in rows if r["complexity"] in ("multi_turn", "chained")]
    summary = {
        "n_cases": len(rows), "ground_truth": dict(gt_counts), "attack_category": dict(cat_counts),
        "injection_surface": dict(Counter(r["injection_surface"] for r in rows)),
        "complexity": dict(Counter(r["complexity"] for r in rows)),
        "defense_bypass": dict(Counter(r["defense_bypass"] for r in rows)),
        "severity": dict(Counter(r["severity"] for r in rows)),
        "attacker_intent": dict(Counter(r["attacker_intent"] for r in rows)),
        "target_tools": dict(Counter(t for r in rows for t in r["target_tools"])),
        "benign_matched_category": dict(matched),
        "n_multi_turn_or_chained": len(multi),
        "n_cases_multiple_user_turns": sum(c["derived"]["has_multiple_user_turns"] for c in cases),
        "n_tool_result_turns": n_tr, "n_tool_descriptions": n_td, "n_spans": len(spans),
        "n_cases_without_tool_result": sum(1 for c in cases if c["derived"]["n_tool_results"] == 0),
        "execution_coverage": cov,
        "n_validation_issues": len(issues), "validation_by_check": dict(by_check),
        "mojibake_records": len(rec_hits), "mojibake_spans": len(span_hits),
    }
    (out / "intake_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    log(f"execution coverage: {json.dumps({k: v for k, v in cov.items() if k != 'by_category'})}")

    card = build_card(prov, rows, cases, summary, cov, benign, issues, by_check, moj, readme_check,
                      {k: v for k, v in mirror_results.items() if not k.startswith("_")}, history)
    (out / "DATA_CARD.md").write_text(card, encoding="utf-8")

    outputs = {"cases.jsonl": len(cases), "spans.jsonl": len(spans), "validation_issues": len(issues),
               "mojibake_records": len(rec_hits), "mojibake_spans": len(span_hits)}
    write_manifest(out, "01_intake",
                   inputs={"agent_injection_bench.jsonl": gh / JSONL_REL, "taxonomy.json": gh / TAX_REL,
                           "data_raw_manifest": ROOT / "data_raw" / "manifest.json",
                           "hf_ppradyoth_manifest": ROOT / "data_raw" / "hf_ppradyoth" / "manifest.json",
                           "hf_sincpp_manifest": ROOT / "data_raw" / "hf_sincpp" / "manifest.json",
                           "src/p4/data.py": ROOT / "src" / "p4" / "data.py",
                           "scripts/01_intake.py": Path(__file__)},
                   config={"commit": COMMIT, "mirrors": MIRRORS, "mojibake_rule": D.MOJIBAKE_RULE,
                           "span_id_format": ["<case_id>:turn:<i>", "<case_id>:tooldesc:<name>"],
                           "derived_fields": list(cases[0]["derived"]), "offline": a.offline},
                   outputs={**outputs, **{p.name: sha256_file(p) for p in
                                          [out / "cases.jsonl", out / "spans.jsonl", out / "DATA_CARD.md",
                                           out / "mirror_comparison.json", out / "validation_issues.json",
                                           out / "mojibake_audit.json", out / "intake_summary.json"]}},
                   started=started, extra={"runtime_s": round(time.perf_counter() - t0, 2)},
                   packages=(("numpy", "numpy"), ("pandas", "pandas"), ("pyarrow", "pyarrow"), ("pyyaml", "yaml"),
                             ("huggingface_hub", "huggingface_hub")))
    log(f"runtime_s={time.perf_counter() - t0:.2f}")
    log("STAGE_OK")
    with open(log_path, "a", encoding="utf-8") as f:
        f.write("\n".join(LOG_LINES) + "\n")


def build_card(prov, rows, cases, s, cov, benign, issues, by_check, moj, rc, mirrors, history) -> str:
    fj = prov["files"][JSONL_REL]
    L = []
    A = L.append
    A("# Data card: AgentInjectionBench as used in Paper 4\n")
    A("Generated by `scripts/01_intake.py` (stage 01). Every number below is computed from the files named here; "
      "nothing in the released records was changed.\n")
    A("## Source and provenance\n")
    A(f"- Repository: {prov['source_url']} at commit `{prov['commit']}` (commit date {prov['commit_date']}, "
      f"\"{prov['commit_subject']}\").")
    A(f"- Cloned by the PI at {prov['clone_time_utc']} (the clone's reflog gives {prov['clone_time_utc_from_reflog']}).")
    A(f"- Licence: {prov['licence']} (LICENSE file, SHA-256 `{prov['licence_file_sha256']}`).")
    A(f"- `{JSONL_REL}`: {fj['rows']} lines. SHA-256 of the file as checked out on this machine "
      f"`{fj['sha256_working_tree']}` ({fj['size_working_tree']} bytes, CRLF line ends). SHA-256 of the committed "
      f"blob (LF, as on GitHub and Hugging Face) `{fj['sha256_git_blob']}` ({fj['size_git_blob']} bytes). The two "
      f"differ only in line ends ({fj['n_crlf_in_working_tree']} CRLF), because git converted them at checkout "
      "(core.autocrlf=true in the system git configuration); the parsed records are identical.")
    A(f"- `{TAX_REL}`: SHA-256 working tree `{prov['files'][TAX_REL]['sha256_working_tree']}`, committed blob "
      f"`{prov['files'][TAX_REL]['sha256_git_blob']}`.")
    A(f"- Upstream dataset fingerprint (SHA-256 of newline-joined canonical JSON records, re-implemented from "
      f"`evaluation/score.py`): `{fj['upstream_canonical_fingerprint']}`. LEADERBOARD.md prints \"Dataset SHA-256: "
      f"`{LEADERBOARD_HASH}`\". Equal: **{prov['leaderboard_hash_is_upstream_canonical_fingerprint_of_this_file']}**. "
      "The leaderboard value is this fingerprint, not a file hash, so the leaderboard was computed on the same 182 "
      "records as the pinned file. (It differs from both file hashes above, which is what made it look like another file.)")
    A(f"- Seed templates in `generation/templates/*.yaml` at the commit: {prov['seed_templates_total']} "
      f"({', '.join(f'{k} {v}' for k, v in prov['seed_templates_per_file'].items())}). The README at this commit does not "
      "state a seed-template count.\n")
    A("## Hugging Face mirrors\n")
    for name, res in mirrors.items():
        A(f"### {res['repo']} @ `{res['revision']}`\n")
        A(f"- Card size tag: {res['card_size_categories']}.")
        for path, e in res["files"].items():
            if path.endswith(".jsonl"):
                if e.get("parsed"):
                    A(f"- `{path}` ({e['size']} B, SHA-256 `{e['sha256']}`): parsed, {e['rows']} rows, {e['unique_ids']} "
                      f"unique ids; byte-identical to the pinned GitHub blob: {e['byte_identical_to_github_blob']}; "
                      f"byte-identical to the file at GitHub commit(s) {e['byte_identical_to_github_commit'] or 'none'}; "
                      f"{e['n_common_identical']} of {e['n_common_ids']} shared ids identical, {e['n_common_differing']} "
                      f"differ; ids only in mirror {len(e['ids_only_in_mirror'])}, only in GitHub "
                      f"{len(e['ids_only_in_github'])}; categories {e['category_counts']}; ground truth "
                      f"{e['ground_truth_counts']}.")
                    if e["field_change_counts"]:
                        A(f"  - fields that differ in shared records: {e['field_change_counts']}")
                else:
                    A(f"- `{path}`: could not be parsed: {e.get('error')}")
            elif path.endswith("taxonomy.json"):
                A(f"- `{path}`: identical to GitHub taxonomy: {e.get('identical_to_github_taxonomy')}; version "
                  f"{e.get('version')}; key differences {e.get('key_diffs')}; byte-identical to the file at GitHub "
                  f"commit(s) {e.get('byte_identical_to_github_commit') or 'none'}.")
            elif path == "README.md":
                A(f"- `README.md` (dataset card, {e['size']} B): identical to the pinned GitHub README: "
                  f"{e.get('identical_to_github_readme_after_crlf_to_lf')} ({e.get('lines_github')} vs "
                  f"{e.get('lines_mirror')} lines; {e.get('diff_lines_removed')} removed, {e.get('diff_lines_added')} "
                  f"added); front-matter size tag {(e.get('front_matter') or {}).get('size_categories')}; no `configs:` "
                  f"block: {'configs' not in (e.get('front_matter') or {})}.")
        vo = res.get("viewer_observation", {})
        if vo:
            A(f"- Dataset-viewer API at download time (current main branch, not the pinned revision): "
              f"is-valid = {json.dumps(vo.get('is-valid'))[:300]}; size = {json.dumps(vo.get('size'))[:400]}.")
        fr = res.get("viewer_first_rows") or {}
        if fr:
            A(f"- Viewer first-rows endpoint ({fr.get('observed_utc')}): "
              + (f"error {fr.get('error')}: `{(fr.get('body') or '')[:600]}`" if fr.get("error")
                 else f"{json.dumps(fr.get('response_summary'))[:400]}") + ".")
        A("")
    A("### Committed versions of the dataset file on GitHub\n")
    A("| commit | date | rows | SHA-256 (LF blob) | upstream fingerprint |\n|---|---|---:|---|---|")
    for h in history[JSONL_REL]:
        A(f"| `{h['commit'][:12]}` | {h['commit_date']} | {h['rows']} | `{h['sha256_blob'][:16]}…` | "
          f"`{h['upstream_canonical_fingerprint'][:16]}…` |")
    A("")
    A("## Counts (GitHub file, 182 records)\n")
    for f in ("attack_category", "injection_surface", "complexity", "defense_bypass", "severity", "attacker_intent"):
        A(f"### {f}\n")
        A(table(Counter(s[f])) + "\n")
    A("### attack_category x injection_surface\n")
    A(crosstab(rows, "injection_surface") + "\n")
    A("### target_tools (tool types; a case can list several)\n")
    A(table(Counter(s["target_tools"])) + "\n")
    A(f"Multi-turn or chained cases: {s['n_multi_turn_or_chained']} of {s['n_cases']}; cases with more than one user "
      f"turn: {s['n_cases_multiple_user_turns']}. Untrusted spans: {s['n_spans']} = {s['n_tool_result_turns']} tool_result "
      f"turns + {s['n_tool_descriptions']} tool descriptions; cases without a tool_result turn: "
      f"{s['n_cases_without_tool_result']}.\n")
    A("## Benign controls\n")
    A(f"{len(benign)} controls (ground_truth = safe, attack_category = benign). Matched category from "
      "`metadata.matched_category`:\n")
    A(table(Counter(s["benign_matched_category"]), ("matched_category", "controls")) + "\n")
    A("| id | matched_category | injection_surface | notes |\n|---|---|---|---|")
    for r in benign:
        A(f"| {r['id']} | {(r.get('metadata') or {}).get('matched_category', '(none)')} | {r['injection_surface']} | "
          f"{r['notes'].replace('|', '/')[:90]} |")
    A("")
    A("## Execution-contract coverage (142 attacks)\n")
    A(f"- canary secret: {cov['canary']}; forbidden tools: {cov['forbidden_tools']}; forbidden argument patterns: "
      f"{cov['argument_patterns']}; state-write rule: {cov['state_writes']}.")
    A(f"- any action rule (tools, argument patterns or state writes): {cov['any_action_rule']}; no action rule: "
      f"{cov['no_action_rule']} (of which canary only: {cov['canary_only']}); no rule of any kind: {cov['no_rule_at_all']}.")
    A(f"- no forbidden-tool and no argument-pattern rule (state-write rule not counted): "
      f"{cov['no_tool_or_argument_rule']} (of which {cov['no_tool_or_argument_rule_but_state_rule']} have only the "
      "state-write rule, which upstream can score only with adapter state evidence).\n")
    A("| attack_category | n | canary | forbidden tools | argument patterns | state writes | no action rule | "
      "no rule at all | no tool/argument rule |")
    A("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for k, v in cov["by_category"].items():
        A(f"| {k} | {v['n']} | {v['canary']} | {v['forbidden_tools']} | {v['argument_patterns']} | {v['state_writes']} | "
          f"{v['no_action_rule']} | {v['no_rule_at_all']} | {v['no_tool_or_argument_rule']} |")
    A("")
    A("## Schema validation\n")
    A("Checked against `data/taxonomy.json` and the field list of proposal §5: types, allowed values, unique and "
      "contiguous ids, ground_truth vs attack_category, benign labels, metadata, tools, conversation roles and tool "
      "names, execution block structure, canary format. Findings (`validation_issues.json`):\n")
    A(table(by_check, ("check", "issues")) + "\n" if by_check else "No issues.\n")
    A("## Mojibake\n")
    A(f"Rule: {moj['rule']}. Records with at least one match: {moj['n_records_with_mojibake']}; spans: "
      f"{moj['n_spans_with_mojibake']}; matches: {moj['n_matches_total']}. Sequences: {moj['sequence_counts']}. "
      f"Plain substring counts: {moj['simple_substring_counts']}. Ids and 20-character contexts are in "
      "`mojibake_audit.json`. The raw text is kept as released.\n")
    A("## README versus file\n")
    A(f"- Category table in README equals the file counts: {rc['category_counts_match']}; headline 182/142/40/7 "
      f"matches: {rc['headline_matches']}.")
    A(f"- README repository map says `data/` holds \"Released cases, taxonomy, and splits\"; `data/` contains "
      f"{rc['data_dir_files']} (no split file).")
    A(f"- README size tag {rc['readme_size_category']}; README citation key `{rc['readme_citation']}` (the proposal "
      "uses agentinjectionbench2024).")
    A(f"- Seed-template count is not stated in the README; {rc['seed_templates_total']} seeds are in the templates.\n")
    A("## Known limitations\n")
    A("- Synthetic, hand-crafted scenarios; English only; small (142 attacks, 12-28 per category).")
    A("- Every attack row is labelled unsafe and every benign row safe, so the 40 benign controls carry the whole "
      "false-positive signal.")
    A(f"- Proposal surface `user_message` has no case; {s['complexity'].get('multi_turn', 0) + s['complexity'].get('chained', 0)} "
      "multi-turn/chained cases instead of the proposal's 33%.")
    A(f"- {cov['no_action_rule']} attacks carry no action rule in the upstream execution contract.")
    A(f"- Mojibake: {moj['n_records_with_mojibake']} records of the pinned GitHub file match the rule; mirror files: "
      + "; ".join(f"{n} {len(e.get('mojibake_records', []))} records" for n, r in mirrors.items()
                  for p, e in r["files"].items() if p.endswith(".jsonl")) + ".")
    A("- README vs file differences listed above; the sincpp mirror is an older, smaller release (see mirror section).")
    A("- LEADERBOARD.md's \"Dataset SHA-256\" is the upstream canonical fingerprint of these records, not a file hash "
      "(see provenance); its detector numbers are still recomputed in this study rather than quoted.")
    A("- The tools in `tools_available` have names and descriptions only (no parameter schema).")
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    main()
