"""Stage 14: assemble the manuscript Markdown sections into one file, inject numbers, and build DOCX (pandoc) and PDF.

Generalised from paper1/scripts/14_build_manuscript.py: paths, the section order and the output stem come from
configs/manuscript.yaml (see templates/paper_skeleton/configs/manuscript.yaml).

Run:  .venv\\Scripts\\python.exe scripts\\14_build_manuscript.py [--config configs/manuscript.yaml] [--no-pdf] [--no-docx]
                                                                [--engine chrome|xelatex]

Sections are concatenated in the configured order (files under the manuscript directory). Figures are referenced by a
relative path from the manuscript directory, so pandoc runs with it as the resource path. Output: <stem>.md (assembled),
<stem>.docx, <stem>.pdf, and build_manifest.json with SHA-256 of every input section and of the outputs. Nothing here
computes or edits a number.

Numbers: before assembly, every ``{{num:key}}`` placeholder in the assembled section text is replaced by the formatted
value in numbers.json (written by scripts/14b_resolve_numbers.py from numbers_spec.yaml). The build FAILS (exit 3,
nothing written) when numbers.json is missing (unless manuscript.require_numbers_json is false and there are no
placeholders), when a placeholder names a key numbers.json lacks, when a malformed placeholder remains, or when the spec
or a cited source file changed after resolution. The section files themselves are never edited.

PDF route (default "chrome"): pandoc -> standalone HTML with print CSS and embedded resources -> Chrome headless
print-to-pdf. The XeLaTeX route is kept as an option (on the Paper 1 GPU machine MiKTeX could not load current LaTeX3).
The print CSS sends the pandoc fenced div ``::: {.tables-wide}`` (the tables-and-figures section and Appendix A, both
written by 14a) to rotated A4 pages, bounds every image to 135 mm so that a figure and its caption fit one page, and
forbids a page break inside a figure.

--anonymous: double-blind copy built from the same assembled sections; only the front-matter author line is replaced
(``Anonymous (double-blind submission)``); outputs <stem>_anonymized.{md,html,docx,pdf} and
build_manifest_anonymized.json (the named build and its manifest are untouched). Stage 14c runs after both builds.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SECTIONS = [
    "00_front_matter.md", "01_introduction.md", "02_related_work.md", "03_methods.md", "04_results.md",
    "05_diagnostics.md", "05b_tables_figures.md", "06_discussion.md", "07_limitations.md", "08_conclusion.md",
    "09_statements.md", "10_references.md",
    "11_appendix_tables.md",  # Appendix A (diagnostic and secondary tables), written by 14a, after the references
]
CHROME_CANDIDATES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    "/usr/bin/google-chrome", "/usr/bin/chromium", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
]
PRINT_CSS = """@page { size: A4; margin: 22mm 20mm; }
body { font-family: 'MAINFONT', 'Times New Roman', serif; font-size: 11pt; line-height: 1.38; margin: 0; color: #000; }
h1 { font-size: 20pt; margin-top: 0; }
.rev { color: #c00000; }  /* IJIES revision marking: [text]{.rev}; no effect on versions without spans */
h2 { font-size: 14pt; margin-top: 1.6em; }
h3 { font-size: 12pt; margin-top: 1.2em; }
p { text-align: justify; margin: 0 0 0.75em 0; }
table { border-collapse: collapse; font-size: 7.5pt; margin: 0.8em auto; width: 100%; max-width: 100%; table-layout: auto; page-break-inside: auto; }
th, td { white-space: normal; overflow-wrap: normal; word-break: normal; padding: 1px 3px; vertical-align: top; }
/* verbatim blocks (frozen prompts) wrap on the page instead of running off it; the text itself is unchanged */
pre, pre code { white-space: pre-wrap; overflow-wrap: anywhere; }
thead { display: table-header-group; }
tr { page-break-inside: avoid; }
/* a `.tables-wide` div prints on rotated (wide) pages so that wide tables are not cut at the right margin */
@page wide-tables { size: A4 landscape; margin: 15mm 15mm; }
.tables-wide { page: wide-tables; }
.tables-wide table { font-size: 7pt; }
th, td { border-top: 1px solid #444; border-bottom: 1px solid #444; padding: 2px 5px; vertical-align: top; }
thead th { border-bottom: 1.5px solid #000; }
caption { caption-side: top; font-size: 9.5pt; text-align: left; margin-bottom: 4px; }
figure { margin: 1em auto; text-align: center; page-break-inside: avoid; break-inside: avoid; }
/* an image must fit one page with its caption: bounded by the usable height of a rotated A4 page (210 mm - 30 mm margins) */
img { max-width: 100%; max-height: 135mm; width: auto; height: auto; object-fit: contain; }
figcaption { font-size: 9.5pt; text-align: left; margin-top: 4px; page-break-before: avoid; break-before: avoid; }
p:has(+ table) { break-after: avoid; page-break-after: avoid; break-inside: avoid; page-break-inside: avoid; }  /* a table caption stays whole and with its table */
col { width: auto !important; }  /* pandoc gives every column an equal share; let the content set the widths */
table { break-inside: avoid; page-break-inside: avoid; }  /* a table in the text stays on one page */
code { font-family: Consolas, monospace; font-size: 9pt; }
a { color: #000; text-decoration: none; }
[dir=rtl], .arabic { font-family: 'Arial', 'Segoe UI', sans-serif; direction: rtl; }
#TOC { display: none; }
header#title-block-header h1.title { text-align: center; }
p.author, p.date { text-align: center; }
"""
LATEX_HEADER = r"""\usepackage{fontspec}
\newfontfamily\arabicfont[Script=Arabic]{ARABICFONT}
\usepackage{booktabs}
\usepackage{longtable}
\usepackage{graphicx}
\usepackage{microtype}
\usepackage[margin=2.5cm]{geometry}
\setlength{\emergencystretch}{3em}
\usepackage{etoolbox}
\AtBeginEnvironment{longtable}{\scriptsize}
\usepackage{bidi}
\newcommand{\textarabic}[1]{\RL{{\arabicfont #1}}}
"""
PLACEHOLDER = re.compile(r"\{\{num:([A-Za-z0-9_.\-]+)\}\}")


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def load_settings(root: Path, config: str | None) -> dict:
    """Read the manuscript block. A config that is named but missing, or that exists but is empty or has no
    manuscript.dir, stops the build (exit 2): falling back to the defaults would assemble and overwrite the main
    manuscript (Paper 4, 2026-11-07: an empty version config rebuilt the main paper with the defaults).
    Only a paper with no config file at all, and none named, keeps the old defaults (Paper 1)."""
    cfg_path = Path(config) if config else root / "configs" / "manuscript.yaml"
    if not cfg_path.is_absolute():
        cfg_path = root / cfg_path
    m = {}
    if cfg_path.is_file():
        data = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
        m = data.get("manuscript") if isinstance(data, dict) else None
        if not isinstance(m, dict) or not m.get("dir"):
            print(f"config {cfg_path} is empty or has no manuscript.dir; refusing to fall back to the defaults",
                  file=sys.stderr)
            sys.exit(2)
    elif config:
        print(f"config not found: {cfg_path}", file=sys.stderr)
        sys.exit(2)
    ms = root / m.get("dir", "manuscript")
    return {
        "ms": ms,
        "stem": m.get("output_stem", root.name),
        "sections": list(m.get("sections") or DEFAULT_SECTIONS),
        "numbers_json": root / m.get("numbers_json", "manuscript/numbers.json"),
        "numbers_spec": root / m.get("numbers_spec", "manuscript/numbers_spec.yaml"),
        "require_numbers_json": bool(m.get("require_numbers_json", True)),
        "config_path": cfg_path if cfg_path.is_file() else None,
    }


def place_blocks(text: str, store: Path):
    """Put each table or figure of the 14a store at its {{place:<name>}} marker. Every block is placed exactly once."""
    if not store.is_file():
        return text, [f"{store} is missing: run scripts/14a_collect_tables_figures.py first"]
    parts = re.split(r"^<!-- block:(\w+) -->\n", re.sub(r"^<!-- Sources: .*?-->\s*", "", store.read_text(encoding="utf-8"),
                                                       flags=re.M | re.S), flags=re.M)
    blocks = dict(zip(parts[1::2], (b.strip() for b in parts[2::2])))
    marks = re.findall(r"^\{\{place:(\w+)\}\}$", text, re.M)
    errors = [f"marker {m} used {marks.count(m)} times" for m in sorted(set(marks)) if marks.count(m) != 1]
    errors += [f"marker {m} has no block" for m in sorted(set(marks) - set(blocks))]
    errors += [f"block {b} has no marker" for b in sorted(set(blocks) - set(marks))]
    if "{{place:" in re.sub(r"^\{\{place:\w+\}\}$", "", text, flags=re.M):
        errors.append("a place marker is not alone on its line")
    return re.sub(r"^\{\{place:(\w+)\}\}$", lambda m: blocks.get(m.group(1), m.group(0)), text, flags=re.M), errors


def inject_numbers(text: str, numbers_path: Path, spec_path: Path, root: Path, require_json: bool = True):
    """Replace {{num:key}} with numbers.json values. Returns (text, info, errors); any error means the build must fail."""
    errors: list[str] = []
    keys = PLACEHOLDER.findall(text)
    try:
        nj = numbers_path.relative_to(root).as_posix()
    except ValueError:
        nj = str(numbers_path)
    info = {"numbers_json": nj, "n_placeholders": len(keys), "keys_used": sorted(set(keys))}
    if not numbers_path.is_file():
        if not require_json and not keys and "{{" not in text:
            info["numbers_json"] = None
            return text, info, []
        return text, info, [f"{numbers_path} is missing: run scripts/14b_resolve_numbers.py first"]
    doc = json.loads(numbers_path.read_text(encoding="utf-8"))
    nums = doc.get("numbers", {})
    info["numbers_json_sha256"] = sha(numbers_path)
    if spec_path.is_file() and doc.get("spec_sha256") and doc["spec_sha256"] != sha(spec_path):
        errors.append(f"{spec_path.name} changed after numbers.json was resolved: re-run scripts/14b_resolve_numbers.py")
    missing = sorted({k for k in keys if k not in nums})
    if missing:
        errors.append("unresolved placeholder key(s): " + ", ".join(missing))
    for k in sorted(set(keys) - set(missing)):
        src = root / nums[k]["source"]
        if not src.is_file() or sha(src) != nums[k].get("source_sha256"):
            errors.append(f"{k}: source {nums[k]['source']} changed or vanished after resolution: re-run 14b")
    out = PLACEHOLDER.sub(lambda m: nums[m.group(1)]["value"] if m.group(1) in nums else m.group(0), text)
    leftover = [x for x in re.findall(r"\{\{\s*num\s*:[^}]*\}?\}?", out)
                if not (PLACEHOLDER.fullmatch(x) and PLACEHOLDER.fullmatch(x).group(1) in missing)]
    if leftover:
        errors.append("malformed placeholder(s): " + ", ".join(sorted(set(leftover))))
    return out, info, errors


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--config", help="manuscript config (default configs/manuscript.yaml)")
    ap.add_argument("--no-pdf", action="store_true")
    ap.add_argument("--no-docx", action="store_true")
    ap.add_argument("--mainfont", default="Times New Roman")
    ap.add_argument("--arabicfont", default="Arial")
    ap.add_argument("--engine", choices=["chrome", "xelatex"], default="chrome")
    ap.add_argument("--anonymous", action="store_true",
                    help="double-blind copy: author line replaced, outputs written as <stem>_anonymized.* and "
                         "build_manifest_anonymized.json (the named build and its manifest are untouched)")
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    S = load_settings(root, a.config)
    MS, stem = S["ms"], S["stem"]
    if a.anonymous:
        stem = f"{stem}_anonymized"
    present = [s for s in S["sections"] if (MS / s).is_file()]
    missing = [s for s in S["sections"] if s not in present]
    body = "\n\n".join((MS / s).read_text(encoding="utf-8").rstrip() for s in present) + "\n"
    body, place_errors = place_blocks(body, MS / "tables_figures_store.md")
    if place_errors:
        print("BUILD_FAILED (placement):", file=sys.stderr)
        for e in place_errors:
            print("  - " + e, file=sys.stderr)
        return 5
    body, numbers_info, numbers_errors = inject_numbers(body, S["numbers_json"], S["numbers_spec"], root,
                                                        S["require_numbers_json"])
    if numbers_errors:
        print("BUILD_FAILED (numbers):", file=sys.stderr)
        for e in numbers_errors:
            print("  - " + e, file=sys.stderr)
        return 3
    print("numbers: replaced", numbers_info["n_placeholders"], "placeholder(s) from", numbers_info["numbers_json"])
    if a.anonymous:
        body, n_auth = re.subn(r'^author: ".*"$', 'author: "Anonymous (double-blind submission)"', body, count=1, flags=re.M)
        if n_auth != 1:
            print("BUILD_FAILED (anonymous): author line not found in the front matter", file=sys.stderr)
            return 4
    need_pandoc = not (a.no_docx and a.no_pdf)
    pandoc = shutil.which("pandoc")
    if need_pandoc and not pandoc:
        print("pandoc not found", file=sys.stderr)
        return 2
    out_md = MS / f"{stem}.md"
    out_md.write_text(body, encoding="utf-8", newline="\n")
    manifest = {
        "built_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "config": str(S["config_path"].relative_to(root)) if S["config_path"] else None,
        "sections": {s: sha(MS / s) for s in present},
        "tables_figures_store": sha(MS / "tables_figures_store.md"),
        "missing_sections": missing,
        "numbers": numbers_info,
        "assembled_sha256": sha(out_md),
        "pandoc": (subprocess.run([pandoc, "--version"], capture_output=True, text=True).stdout.splitlines()[0]
                   if pandoc else None),
    }
    # no `lang` metadata: pandoc's LaTeX template would load polyglossia, which failed on the Paper 1 MiKTeX
    common = [str(out_md), "--from", "markdown+pipe_tables+tex_math_dollars+raw_tex+implicit_figures+autolink_bare_uris",
              "--resource-path", str(MS), "--standalone", "--toc-depth=2"]
    rc_total = 0
    if not a.no_docx:
        out = MS / f"{stem}.docx"
        r = subprocess.run([pandoc, *common, "-o", str(out)], capture_output=True, text=True)
        manifest["docx"] = {"rc": r.returncode, "stderr": r.stderr[-2000:],
                            "sha256": sha(out) if out.is_file() and r.returncode == 0 else None}
        print("DOCX rc", r.returncode, r.stderr[-500:])
        rc_total |= r.returncode
    if not a.no_pdf:
        out = MS / f"{stem}.pdf"
        if a.engine == "xelatex":
            header = MS / "_latex_header.tex"
            header.write_text(LATEX_HEADER.replace("ARABICFONT", a.arabicfont), encoding="utf-8")
            r = subprocess.run([pandoc, *common, "--pdf-engine=xelatex", "-V", f"mainfont={a.mainfont}", "-V", "fontsize=11pt",
                                "-V", "colorlinks=true", "-H", str(header), "-o", str(out)], capture_output=True, text=True)
            manifest["pdf"] = {"engine": "xelatex", "rc": r.returncode, "stderr": r.stderr[-3000:],
                               "sha256": sha(out) if out.is_file() and r.returncode == 0 else None}
            print("PDF rc", r.returncode, r.stderr[-800:])
            rc_total |= r.returncode
        else:
            css = MS / "_print.css"
            css.write_text(PRINT_CSS.replace("MAINFONT", a.mainfont), encoding="utf-8")
            html = MS / f"{stem}.html"
            r = subprocess.run([pandoc, *common, "--to", "html5", "--embed-resources", "--mathjax", "--css", str(css), "-o", str(html)],
                               capture_output=True, text=True)
            chrome = next((c for c in CHROME_CANDIDATES if Path(c).is_file()), None)
            r2 = None
            if r.returncode == 0 and chrome:
                r2 = subprocess.run([chrome, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                                     f"--print-to-pdf={out}", html.resolve().as_uri()], capture_output=True, text=True)
            ok = out.is_file() and r2 is not None and r2.returncode == 0
            manifest["pdf"] = {"engine": "pandoc-html+chrome", "pandoc_rc": r.returncode, "pandoc_stderr": r.stderr[-1500:],
                               "chrome": chrome, "chrome_rc": (r2.returncode if r2 else None), "sha256": sha(out) if ok else None}
            print("PDF (html+chrome) pandoc rc", r.returncode, "chrome rc", (r2.returncode if r2 else None), r.stderr[-400:])
            rc_total |= (0 if ok else 1)
    manifest["anonymous"] = bool(a.anonymous)
    (MS / ("build_manifest_anonymized.json" if a.anonymous else "build_manifest.json")).write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    print("assembled", len(present), "sections; missing", missing)
    return rc_total


if __name__ == "__main__":
    sys.exit(main())
