"""Paper 4 release builder: a public-repository copy (GitHub) and a data package (Zenodo), built locally for review.

Run (paper root): ..\\paper1\\.venv\\Scripts\\python.exe -X utf8 scripts\\15r_release_paper4.py [--weights]

Writes release/github_repo/ (code, configurations, frozen inputs, labels, analysis outputs, tables, figures, logs,
manuscript sources) and release/zenodo_data/ (zip archives of the episode traces of both runtime versions, the request
cache, optionally the fine-tuned detector folds, and the supplementary tables), each with SHA-256 checksums.
Nothing is uploaded. Files are copied byte for byte, so every hash recorded in the stage manifests still verifies.

Never included: the downloaded benchmark repository (data_raw/; the cases are fetched by scripts/01_intake.py from the
pinned commit), model weights and caches under _assets/ except the optional detector folds, the human trace-audit key,
the synthetic-extension material that was dropped (amendments A4, A5), group-internal planning and briefing files,
literature PDFs, the journal-version drafts, and anything under a key or credential pattern (the build fails on one).
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import re
import shutil
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GROUP = ROOT.parent
# outside Dropbox: the sync client locks files during a rebuild, and the archives (several GB) need not be synced
OUT = Path.home() / "paper4_release"
GH = OUT / "github_repo"
ZD = OUT / "zenodo_data"

GH_INCLUDE = [
    "REGISTRATION.md", "PLAN.md", "requirements.txt",
    "src/**", "scripts/**", "configs/**", "tests/**",
    "specs/HARNESS_SPEC.md", "specs/HARNESS_NOTES.md",
    "splits/**", "controllers/**", "data_processed/**",
    "annotations/predicates/**", "annotations/trace_judge/**", "annotations/trace_judge_v2/**",
    "annotations/audit/benign_tasks_audit_sheet.csv", "annotations/audit/predicate_audit_sheet.csv",
    "annotations/audit/trace_audit_sheet.csv", "annotations/audit/trace_audit_agreement.json",
    "annotations/audit/trace_audit_manifest.json", "annotations/audit/manifest.json",
    "annotations/rv3_utility/**", "annotations/rv4_validation/**",   # journal revision labels (IJIES)
    "analysis/**", "tables/**", "figures/**", "logs/**",
    # no manuscript text: the paper is under review, and a public copy of it would also match the journal's
    # plagiarism check (owner decision 2026-11-07)
]
GH_EXCLUDE = [
    "**/__pycache__/**", "**/*.pyc",
    "scripts/12s_build_synth_v2.py", "tests/test_synth_v2.py", "scripts/15_submission_package.py",
    "data_processed/synthetic_v2/**", "annotations/audit/synth_v2_audit_sheet.csv",
    "annotations/audit/trace_audit_key.json", "specs/PAPER_FRAMING.md",
    "manuscript/PI_brief*", "manuscript/review_*", "manuscript/owner_*", "manuscript/release_*",
    "configs/manuscript_ijacsa.yaml", "scripts/14j_ijacsa_sai.py", "scripts/14v_mark_flagged.py",
    "configs/manuscript_ijies.yaml", "analysis/revision_ijies/*.md",   # journal version config; internal review reports
]
RUNS_FINAL_EXCLUDE = {"_v1", "_v2_draft", "_check_ds", "_check_e3", "_check_l1folds", "_check_q17"}
TEXT_EXT = {".py", ".ps1", ".md", ".json", ".jsonl", ".yaml", ".yml", ".txt", ".log", ".csv", ".tsv", ".sha256",
            ".cff", ".toml", ".cfg", ".ini", ".html", ".out", ".err"}
SECRET = re.compile(r"(sk-[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9._\-]{20,}|hf_[A-Za-z0-9]{30,}|"
                    r"(?:api[_-]?key|secret|token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"])", re.I)
PLACEHOLDER_RX = re.compile(r"(your|test|xxxx|1234|abcd|example|dummy|placeholder|fake|sforce|hubspot|OWNER_APPROVED)", re.I)
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@(?:gmail|yahoo|hotmail|outlook|inu)\.[A-Za-z.]+", re.I)


def path_variants(p: Path) -> list[str]:
    s = str(p)
    return [s, s.replace("\\", "/"), s.replace("\\", "\\\\"), "/" + s[0].lower() + s[2:].replace("\\", "/")]


# No path rewriting: the machine paths name no person (user account "user"), and rewriting would change files whose
# SHA-256 the stage manifests and the table script verify (a first build that rewrote them failed the A13 hash check).
REWRITES = []


def scrub(text: str) -> str:
    for a, b in REWRITES:
        if a:
            text = text.replace(a, b)
    return text


def match_any(rel: str, pats) -> bool:
    return any(fnmatch.fnmatch(rel, p) for p in pats)


def collect():
    files = []
    for pat in GH_INCLUDE:
        if "*" in pat:
            base = pat.split("*")[0].rstrip("/")
            for p in (ROOT / base).rglob("*") if (ROOT / base).is_dir() else ROOT.glob(pat):
                if p.is_file():
                    files.append(p)
        else:
            p = ROOT / pat
            if p.is_file():
                files.append(p)
            else:
                print("missing (skipped):", pat)
    out, seen = [], set()
    for p in files:
        rel = p.relative_to(ROOT).as_posix()
        if rel in seen or match_any(rel, GH_EXCLUDE):
            continue
        if any(fnmatch.fnmatch(rel, pat.replace("**", "*")) or fnmatch.fnmatch(rel, pat) for pat in GH_INCLUDE):
            seen.add(rel)
            out.append(p)
    return sorted(out)


def copy_text_or_bin(src: Path, dst: Path, rewritten: list, findings: list):
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.suffix.lower() in TEXT_EXT:
        t = src.read_text(encoding="utf-8", errors="replace")
        s = scrub(t)
        for m in SECRET.finditer(s):
            if "OWNER_APPROVED" in m.group(0):      # the stage-11 approval marker string, not a credential
                continue
            findings.append(("PLACEHOLDER" if PLACEHOLDER_RX.search(m.group(0)) else "SECRET-LIKE") + f" {dst}: {m.group(0)[:16]}…")
        for m in EMAIL.finditer(s):
            findings.append(f"EMAIL {dst}: {m.group(0)}")
    shutil.copyfile(src, dst)            # byte for byte: text is read only to scan it


def deviations_md() -> str:
    t = (GROUP / "logs" / "DEVIATIONS.md").read_text(encoding="utf-8")
    i = t.index("### Paper 4")
    j = t.find("\n# ", i + 1)
    body = t[i:j if j > 0 else None].strip()
    return "# Deviations from the proposal\n\n" + body.split("\n", 1)[1].strip() + "\n"


def zip_tree(zpath: Path, items: list[tuple[Path, str]], findings: list):
    zpath.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for src, arc in items:
            if src.suffix.lower() in TEXT_EXT:
                t = src.read_text(encoding="utf-8", errors="replace")
                s = scrub(t)
                for m in SECRET.finditer(s):
                    findings.append(("PLACEHOLDER" if PLACEHOLDER_RX.search(m.group(0)) else "SECRET-LIKE") + f" {zpath.name}:{arc}: {m.group(0)[:16]}…")
                for m in EMAIL.finditer(s):
                    findings.append(f"EMAIL {zpath.name}:{arc}: {m.group(0)}")
            z.write(src, arc)                # byte for byte
            n += 1
    return n


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def tree(base: Path, prefix: str, skip=lambda p: False):
    return [(p, prefix + p.relative_to(base).as_posix()) for p in sorted(base.rglob("*"))
            if p.is_file() and "__pycache__" not in p.parts and not skip(p)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--weights", action="store_true", help="also archive the fine-tuned detector folds (~1.8 GB)")
    ap.add_argument("--no-zip", action="store_true", help="GitHub copy only")
    ap.add_argument("--data-archives", action="store_true",
                    help="also zip traces and the request cache into the Zenodo deposit (owner decision 2026-11-15: public)")
    a = ap.parse_args()
    findings, rewritten = [], []

    # GitHub copy (keep an existing .git so a rebuild does not lose history)
    GH.mkdir(parents=True, exist_ok=True)
    for p in sorted(GH.iterdir()):
        if p.name == ".git":
            continue
        shutil.rmtree(p) if p.is_dir() else p.unlink()
    files = collect()
    for p in files:
        copy_text_or_bin(p, GH / p.relative_to(ROOT), rewritten, findings)
    (GH / "DEVIATIONS.md").write_text(scrub(deviations_md()), encoding="utf-8")
    for name in ("LICENSE", "CITATION.cff", "README.md", "requirements-lock.txt"):
        if (ROOT / "repo_files" / name).is_file():
            shutil.copyfile(ROOT / "repo_files" / name, GH / name)
    (GH / ".gitattributes").write_text("* -text\n", encoding="utf-8", newline="\n")   # byte-identical in git
    # IJIES round 2 (owner decision 2026-12-03): the supplementary tables are also in the repository
    (GH / "supplementary").mkdir(exist_ok=True)
    for src, dst in (("manuscript_ijies/paper4_ijies_supplementary.pdf", "supplementary_tables.pdf"),
                     ("manuscript_ijies/paper4_ijies_supplementary.docx", "supplementary_tables.docx")):
        shutil.copyfile(ROOT / src, GH / "supplementary" / dst)
    (GH / ".gitignore").write_text("__pycache__/\n*.pyc\n.venv/\ncache/\nruns/\n_assets/\ndata_raw/\n", encoding="utf-8")
    sums = [(sha256(p), p.relative_to(GH).as_posix()) for p in sorted(GH.rglob("*"))
            if p.is_file() and ".git" not in p.relative_to(GH).parts]
    (GH / "CHECKSUMS.sha256").write_text("".join(f"{h}  {r}\n" for h, r in sums), encoding="utf-8", newline="\n")
    size = sum((GH / r).stat().st_size for _, r in sums)
    big = [r for _, r in sums if (GH / r).stat().st_size > 50 * 1024 * 1024]
    print(f"github_repo: {len(sums)} files, {size / 1e6:.1f} MB; text files with paths rewritten: {len(rewritten)}; "
          f"files over 50 MB: {big}")

    if not a.no_zip:
        ZD.mkdir(parents=True, exist_ok=True)
        runs = ROOT / "runs"
        if a.data_archives:
            AR = ZD                       # owner decision 2026-11-15: traces, cache and weights are public
            final = [x for d in sorted(runs.iterdir()) if d.is_dir() and d.name not in RUNS_FINAL_EXCLUDE
                     for x in tree(d, f"runs/{d.name}/")]
            n1 = zip_tree(AR / "traces_final_runtime.zip", final, findings)
            n2 = zip_tree(AR / "traces_earlier_runtime_v1.zip", tree(runs / "_v1", "runs/_v1/"), findings)
            n3 = zip_tree(AR / "request_cache.zip", tree(ROOT / "cache", "cache/"), findings)
            print(f"data zips: final traces {n1} files, v1 traces {n2}, request cache {n3}")
        if a.weights:
            n4 = zip_tree(ZD / "l1_detector_folds.zip", tree(ROOT / "_assets" / "l1_folds", "l1_folds/"), findings)
            print(f"detector folds {n4} files")
        for src, dst in (("manuscript_ijies/paper4_ijies_supplementary.pdf", "supplementary_tables.pdf"),
                         ("manuscript_ijies/paper4_ijies_supplementary.docx", "supplementary_tables.docx")):
            shutil.copyfile(ROOT / src, ZD / dst)
        shutil.copyfile(ROOT / "repo_files" / "ZENODO_README.md", ZD / "README.md")
        zs = [(sha256(p), p.name) for p in sorted(ZD.iterdir()) if p.is_file() and p.name != "CHECKSUMS.sha256"]
        (ZD / "CHECKSUMS.sha256").write_text("".join(f"{h}  {n}\n" for h, n in zs), encoding="utf-8", newline="\n")
        for h, n in zs:
            print(f"  {n}: {(ZD / n).stat().st_size / 1e6:.1f} MB")

    (OUT / "release_scan.json").write_text(json.dumps({"findings": findings,
                                                       "rewritten": [str(p.relative_to(OUT)) for p in rewritten]},
                                                      indent=1), encoding="utf-8")
    # model outputs in the traces contain made-up credentials (sk_test..., your_..., hubspot_..._12345): counted apart
    secrets = [f for f in findings if f.startswith("SECRET")]
    placeholders = [f for f in findings if f.startswith("PLACEHOLDER")]
    print(f"scan: {len(placeholders)} placeholder credential strings in model outputs (listed in the scan file)")
    print(f"scan: {len(secrets)} secret-like, {len([f for f in findings if f.startswith('EMAIL')])} e-mail findings ({OUT / 'release_scan.json'})")
    return 2 if secrets else 0


if __name__ == "__main__":
    sys.exit(main())
