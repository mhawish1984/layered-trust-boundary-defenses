"""Stage 14a: assemble the tables-and-figures section and Appendix A from tables/**/*.md and figures/**/*.png.

Generalised from paper1/scripts/14a_collect_tables_figures.py: the list of tables and figures, their captions and the
output files come from the ``tables_figures`` block of configs/manuscript.yaml instead of being hard-coded.

Run:  .venv\\Scripts\\python.exe scripts\\14a_collect_tables_figures.py [--config configs/manuscript.yaml]

Config block (paths relative to the paper root):
    tables_figures:
      output: manuscript/05b_tables_figures.md
      appendix_output: manuscript/11_appendix_tables.md        # optional (this default)
      heading: "## Tables and figures"
      appendix_heading: "## Appendix A. Supplementary tables"  # optional (this default)
      intro: "All tables and figures below were produced ..."
      appendix_intro: "..."                                     # optional (a default sentence is written)
      tables:
        - path: tables/<gen>/tierA/table1_x.md
        - path: tables/<gen>/tierB/table2_x.md
          appendix: true               # optional: goes to Appendix A instead of the main section (default false)
          relabel: "Tier B"            # optional: "**Table 2." becomes "**Table 2 (Tier B)."
          optional: true               # optional: silently skipped when absent (default: a "not available" line)
      figures:
        - path: figures/<gen>/tierA/fig1_x.png
          caption: "Figure 1. ..."

Outputs:
  - the main section (heading, intro, the main tables, every figure) wrapped as a whole in the pandoc fenced div
    ``::: {.tables-wide}``, which the print CSS of stage 14 sends to rotated pages;
  - Appendix A ("Appendix A. Supplementary tables", the tables flagged ``appendix: true``), a separate section file that
    the build order places after the references, in its own ``.tables-wide`` div (the fence comes before the heading so
    the appendix starts on its own rotated page);
  - the provenance (table and figure file paths) of each file as an HTML comment at its end: hidden in HTML and PDF,
    dropped by the DOCX writer. Nothing the reader sees names a file.

Markdown tables are copied from tables/ (verified cell by cell against analysis/ by the tables stage) through a reader
pass, ``clean_for_reader``: their own "Source:"/"Sources:" lines are dropped, absolute paths under the paper root are
made relative, code identifiers become words (READER_TERMS, then a snake_case fallback), pipeline stage numbers and file
names are dropped. The files under tables/ keep their technical notes. Nothing here recomputes a number.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
FENCE_OPEN, FENCE_CLOSE = "::: {.tables-wide}\n", ":::\n"
DEFAULT_APPENDIX_HEADING = "## Appendix A. Supplementary tables"

READER_TERMS = [  # Paper 2 code identifiers as they may appear in table cells and notes -> words; order matters (longest first)
    ("threshold_only_full_budget", "threshold only (full budget)"), ("threshold_only", "threshold only"),
    ("random_feature_refit", "random refit"), ("random_scalar_recal", "random scalar recalibration"),
    ("uniform_boundary_mixture", "uniform and boundary mixture"), ("boundary_uncertainty", "boundary uncertainty"),
    ("embedding_diversity", "embedding diversity"), ("frozen_source", "frozen source"),
    ("esa_proportional", "ESA with proportional allocation"), ("esa_uniform_within", "ESA with uniform sampling within strata"),
    ("esa_no_conflict", "ESA without the conflict stratum"), ("esa_no_sufficiency", "ESA without the sufficiency stratum"),
    ("esa_no_exploration", "ESA without exploration"), ("esa_boundary_only", "ESA with boundary sampling only"),
    ("esa_free", "ESA with free coefficients"), ("esa_", "ESA "),
    ("suff_max", "sufficiency score"), ("conflict_max", "conflict score"), ("p_conflict", "conflict probability"),
    ("p_suff", "sufficiency probability"),
    ("coverage_a05", "coverage at α = 0.05"), ("coverage_a10", "coverage at α = 0.10"), ("coverage_a20", "coverage at α = 0.20"),
    ("risk_a05", "risk at α = 0.05"), ("risk_a10", "risk at α = 0.10"), ("risk_a20", "risk at α = 0.20"),
    ("strict_success", "strict success"), ("final_test", "final test"), ("target_pool", "target pool"),
    ("target_check", "target check"), ("source_check", "source check"), ("source_fit", "source fit"),
    ("judge_defined", "judge-defined"), ("n_roots", "roots"), ("n_seeds", "seeds"),
]


def clean_for_reader(md: str) -> str:
    """Table Markdown as the reader sees it: no file names, pipeline stage numbers or code identifiers. The files under
    tables/ keep the technical notes; this only changes the copy assembled into the manuscript. The judge's labelling
    stages ("stage 1", "stage-1 strata") are reader terms and are kept: only two-digit pipeline stages are dropped."""
    for old, new in READER_TERMS:
        md = md.replace(old, new)
    md = re.sub(r"\s*\((?:stage|stages)[- ]\d{2}[a-z]?(?:[^)]*)\)", "", md)       # "(stage 11b, Version 2)" and the like
    md = re.sub(r"\bstage[- ]\d{2}[a-z]?\b", "the analysis", md)
    md = re.sub(r"`?\b[A-Za-z0-9_\-/]+\.(?:json|jsonl|parquet|csv|py|md|tex|yaml)\b`?", "the analysis output", md)
    md = re.sub(r"\b([a-z]+)_([a-z0-9]+(?:_[a-z0-9]+)*)\b", lambda m: m.group(0).replace("_", " "), md)  # any identifier left
    return md


STATUS_WORDS = {"ok", "yes", "true", "pass", "passed", "done", "valid"}
CAPTION_EDITS = [  # (regex, replacement): caption clauses that describe the pipeline rather than the printed table
    (r"\s*\((?:deviations?|decisions?) (?:file|log), item [DE]\d+\)", ""),  # see release-editing A4/A5
    (r"\s*\((?:[\w ]+ )?manifests?\)", ""),
    (r"\s*Counts from the [\w ]*manifest\.", ""),
    (r"\+/-", "±"),
    (r"\bx controller\b", "× controller"),
    # add paper-specific (regex, replacement) pairs; paper1/scripts/14a_collect_tables_figures.py has examples
]
NOTE_EDITS = [
    # add paper-specific (regex, replacement) pairs; paper1/scripts/14a_collect_tables_figures.py has examples
]
CELL_EDITS = [  # table labels written as code -> the words a reader expects
    (r"\s*->\s*", " → "),                                            # release->abstain
    (r"\b(?:retriever|partition|tier|controller|label|policy)=", ""),  # retriever=R0 -> R0
    (r"^val$", "validation"),
    # add paper-specific (regex, replacement) pairs; paper1/scripts/14a_collect_tables_figures.py has examples
]
COLUMN_SENTENCES = {  # constant columns whose meaning the caption states in its own words ("" = already stated)
}


def _split_row(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def _join_row(cells: list[str]) -> str:
    return "| " + " | ".join(cells) + " |"


_NUM = re.compile(r"^[−-]?\d+(?:\.(\d+))?$")


def unify_decimals(rows: list, cols: list) -> None:
    """A numeric column shows one number of decimals: cells with fewer decimals than the column's most common count are
    padded with zeros (0.6 -> 0.600, 1 -> 1.000). Values never change and nothing is rounded; all-integer columns
    (counts) are left alone. Python floats printed without a format drop trailing zeros (release-editing A9)."""
    from collections import Counter
    for c in cols:
        cells = [r[c] for r in rows if c < len(r) and _NUM.match(r[c].strip())]
        decs = [len(_NUM.match(x.strip()).group(1) or "") for x in cells if "." in x]
        if not decs:
            continue
        mode = Counter(decs).most_common(1)[0][0]
        for r in rows:
            if c < len(r):
                m = _NUM.match(r[c].strip())
                if m:
                    d = len(m.group(1) or "")
                    if d < mode:
                        r[c] = r[c].strip() + ("" if d else ".") + "0" * (mode - d)


def release_pass(md: str) -> str:
    """Stage 13R reader pass (skills/release-editing.md, family A): drop status columns and columns with one value
    (moving the value into the caption), turn code identifiers into words, and remove caption clauses that describe
    the pipeline. Values are never changed; only labels, layout and caption wording."""
    lines = md.splitlines()
    out, i, cap_idx, extra = [], 0, None, []
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("**Table"):
            cap_idx, extra = len(out), []
        if ln.lstrip().startswith("|") and i + 1 < len(lines) and re.match(r"^\s*\|\s*:?-{2,}", lines[i + 1]):
            hdr, sep = _split_row(ln), _split_row(lines[i + 1])
            j, rows = i + 2, []
            while j < len(lines) and lines[j].lstrip().startswith("|"):
                rows.append(_split_row(lines[j]))
                j += 1
            keep = []
            for c, name in enumerate(hdr):
                vals = {r[c].lower() for r in rows if c < len(r)}
                if len(rows) >= 3 and len(vals) == 1:
                    v = next(iter(rows))[c]
                    if name.replace("_", " ") in COLUMN_SENTENCES:
                        if COLUMN_SENTENCES[name.replace("_", " ")]:
                            extra.append(COLUMN_SENTENCES[name.replace("_", " ")])
                        continue
                    if v.lower() in STATUS_WORDS or name.lower() == "status":
                        if name.replace("_", " ") in COLUMN_SENTENCES:
                            extra.append(COLUMN_SENTENCES[name.replace("_", " ")])
                        continue
                    if re.fullmatch(r"[\d,.]+", v):
                        label = name.replace("_", " ")
                        extra.append(f"{label[:1].upper() + label[1:]}: {v} in every row.")
                        continue
                keep.append(c)
            fix = lambda s: re.sub(r"\b(final|source|target)[_ ](test|check|fit)[_ ](R\d)\b", r"\1 \2 (\3)", s)
            fix2 = lambda s: re.sub(r"\b(R\d)x(R\d)[_ ]tier([AB])\b", r"\1 vs \2 (Tier \3)", fix(s))
            def fix3(s):
                s = fix2(s)
                for rx, rep in CELL_EDITS:
                    s = re.sub(rx, rep, s)
                return s
            # a provenance column (every value names an internal record) is not reader content
            keep = [c for c in keep if not all(re.fullmatch(r"\w+ manifest", r[c].replace("_", " ")) for r in rows if c < len(r))]
            unify_decimals(rows, keep)
            out.append(_join_row([fix3(hdr[c]) for c in keep]))
            out.append(_join_row([sep[c] for c in keep]))
            out += [_join_row([fix3(r[c]) if c < len(r) else "" for c in keep]) for r in rows]
            if cap_idx is not None and not any("unavailable" in c.lower() for r in rows for c in r):
                out[cap_idx] = re.sub(r"\s*Rows marked unavailable[^.]*\.", "", out[cap_idx])  # A4: caption from the printed table
            if extra and cap_idx is not None:
                out[cap_idx] = out[cap_idx].rstrip() + " " + " ".join(extra)
                extra = []
            i = j
            continue
        if ln.startswith("**Table"):
            for rx, rep in CAPTION_EDITS:
                ln = re.sub(rx, rep, ln)
        elif ln.startswith("- "):
            for rx, rep in CAPTION_EDITS + NOTE_EDITS:
                ln = re.sub(rx, rep, ln)
            ln = re.sub(r"\b(\d+) yes no\b", r"\1 yes/no", ln)
            ln = re.sub(r"\braw rank-1\.\.5\b", "raw rank-1 to rank-5", ln)
        out.append(ln)
        i += 1
    return "\n".join(out)


def dedupe_appendix_notes(main_text: str, app_text: str) -> str:
    """Release-editing H9: a note under a supplementary table that repeats, word for word, a note under its main-text
    counterpart is written once. The counterpart is the 'Table N' named in the supplementary caption's parenthesis
    ('Table S2 (Table 3, Tier B).') or a main caption with the same number. Notes that differ in any value stay."""
    def blocks(text):
        out, cur, num = {}, None, None
        for ln in text.splitlines():
            m = re.match(r"^\*\*Table (S?\d+[a-z]?)[ .]", ln)
            if m:
                num = m.group(1)
                ref = re.match(r"^\*\*Table S\d+[a-z]? \(Table (\d+[a-z]?)[,)]", ln)
                cur = out.setdefault(num, {"ref": ref.group(1) if ref else num, "notes": []})
            elif ln.startswith("- ") and cur is not None:
                cur["notes"].append(ln.strip())
            elif ln.startswith("![") or ln.startswith("## "):
                cur = None
        return out
    main = blocks(main_text)
    lines, out, cur_ref, dropped, kept = app_text.splitlines(), [], None, 0, 0

    def flush():
        nonlocal dropped, kept
        if dropped and cur_ref:
            while out and not out[-1].strip():  # insert before the blank line(s) that end the notes block
                out.pop()
            if out and out[-1].lstrip().startswith("|"):  # every note was a duplicate: separate it from the table
                out.append("")
            out.append(f"- {'Other notes' if kept else 'Notes'} as for Table {cur_ref}.")
            out.append("")
        dropped = 0
        kept = 0
    for ln in lines:
        m = re.match(r"^\*\*Table (S?\d+[a-z]?)[ .]", ln)
        if m:
            flush()
            ref = re.match(r"^\*\*Table S\d+[a-z]? \(Table (\d+[a-z]?)[,)]", ln)
            cur_ref = ref.group(1) if ref else m.group(1)
            if cur_ref not in main:
                cur_ref = None
        elif (ln.startswith("![") or ln.startswith("## ") or ln.startswith(":::")) and cur_ref:
            flush()
            cur_ref = None
        if cur_ref and ln.startswith("- ") and ln.strip() in main[cur_ref]["notes"]:
            dropped += 1
            continue
        if cur_ref and ln.startswith("- "):
            kept += 1
        if cur_ref and dropped and not ln.startswith("- ") and ln.strip():
            flush()
        out.append(ln)
    flush()
    return "\n".join(out) + ("\n" if app_text.endswith("\n") else "")  # keep the final newline


def strip_sources(md: str, root: Path) -> str:
    out = []
    for line in md.splitlines():
        if line.startswith("Sources:") or line.startswith("Source:"):
            continue
        out.append(line.replace(str(root) + "\\", "").replace(str(root) + "/", ""))
    return clean_for_reader(release_pass("\n".join(out).rstrip()))


def table_label(path: str) -> str:
    """'tables/.../table3d_results_a05.md' -> '3d' (the number the caption carries)."""
    m = re.match(r"table(\d+[a-z]?)", Path(path).stem)
    return m.group(1) if m else Path(path).stem


def list_tables(labels: list[str]) -> str:
    refs = [f"Table {x}" for x in labels]
    return refs[0] if len(refs) == 1 else ", ".join(refs[:-1]) + " and " + refs[-1]


def collect_table(t: dict, root: Path, parts: list, sources: list) -> None:
    p = root / t["path"]
    if not p.is_file():
        if not t.get("optional"):
            parts.append(f"*{Path(t['path']).stem}: not available.*\n")
        return
    txt = strip_sources(p.read_text(encoding="utf-8"), root)
    if t.get("relabel"):
        txt = re.sub(r"^\*\*Table (\d+[a-z]?)\.", lambda m: f"**Table {m.group(1)} ({t['relabel']}).", txt, count=1, flags=re.M)
    parts.append(txt + "\n")
    sources.append(Path(t["path"]).as_posix())


def provenance(sources: list[str]) -> str:
    # an HTML comment: hidden in HTML/PDF and dropped by the DOCX writer; "--" is not allowed inside a comment
    return "<!-- Sources: " + "; ".join(s.replace("--", "- -") for s in sources) + " -->\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--config", help="manuscript config (default configs/manuscript.yaml)")
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    cfg_path = Path(a.config) if a.config else root / "configs" / "manuscript.yaml"
    if not cfg_path.is_absolute():
        cfg_path = root / cfg_path
    if not cfg_path.is_file():
        print(f"config not found: {cfg_path}", file=sys.stderr)
        return 2
    data = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    tf = data.get("tables_figures") if isinstance(data, dict) else None
    if not isinstance(tf, dict) or not tf.get("output"):
        # an empty or partial config must not fall back to the default output paths inside manuscript/
        print(f"config {cfg_path} has no tables_figures.output; refusing to fall back to the defaults", file=sys.stderr)
        return 2
    out = root / tf.get("output", "manuscript/05b_tables_figures.md")
    out_app = root / tf.get("appendix_output", "manuscript/11_appendix_tables.md")
    tables = tf.get("tables") or []
    main_tables = [t for t in tables if not t.get("appendix", False)]
    app_tables = [t for t in tables if t.get("appendix", False)]
    app_labels = [table_label(t["path"]) for t in app_tables if (root / t["path"]).is_file()]

    # Paper 4 (owner, 2026-11-07): the main tables and figures sit in the text and the rest go to a supplementary file.
    # `out` is a store of labelled blocks; stage 14 places each at its {{place:<name>}} marker. tables/ keeps its own
    # numbers: the reader's number comes from `number:` in the config, applied here to captions and cross-references.
    relabel = {}
    for t in tables:
        relabel[table_label(t["path"])] = (("Supplementary Table " if t.get("appendix") else "Table ") + str(t["number"]))

    def apply_labels(text: str) -> str:
        if re.search(r"\bTables \d", text):
            raise SystemExit("a table list in a caption or note: relabel it by hand first")
        return re.sub(r"\bTable (\d+[a-z]?)\b", lambda m: relabel[m.group(1)], text)

    blocks: dict[str, str] = {}
    sources: list[str] = []
    for t in main_tables:
        one: list[str] = []
        collect_table(t, root, one, sources)
        blocks[f"table{t['number']}"] = "\n".join(one)
    main_text = "\n".join(blocks.values())   # still in the tables/ numbering of the captions, for the notes pass below
    for i, f in enumerate(tf.get("figures") or [], start=1):
        p = root / f["path"]
        rel = Path(os.path.relpath(p, out.parent)).as_posix()
        blocks[f"fig{i}"] = f"![{f.get('caption', '')}]({rel})\n"
        side = p.with_suffix(".json")
        sources.append(Path(f["path"]).as_posix() + (" (+ .json sidecar)" if side.is_file() else ""))
    store = "".join(f"<!-- block:{k} -->\n{apply_labels(v).rstrip()}\n" for k, v in blocks.items())
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(store + provenance(sources), encoding="utf-8", newline="\n")

    # ---------------------------------------------------------------------------------------------- supplementary
    app_sources: list[str] = []
    if app_tables:
        app = [tf.get("appendix_heading", DEFAULT_APPENDIX_HEADING) + "\n"]
        app.append((tf.get("appendix_intro") or "").strip() + "\n")
        for t in app_tables:
            collect_table(t, root, app, app_sources)
        # reproducibility identifiers (full hashes, revisions) and the frozen prompt texts live here, not in the body
        # (release-editing A6/A7); the PI writes manuscript/supp_reproducibility.md from the run manifests
        repro = root / "manuscript" / "supp_reproducibility.md"
        if repro.is_file():
            app.append(repro.read_text(encoding="utf-8").rstrip() + "\n")
            app_sources.append("manuscript/supp_reproducibility.md")
        app.append(provenance(app_sources))
        out_app.parent.mkdir(parents=True, exist_ok=True)
        out_app.write_text(apply_labels(dedupe_appendix_notes(main_text, "\n".join(app))), encoding="utf-8", newline="\n")
    elif out_app.is_file():
        out_app.unlink()  # no appendix tables configured: a stale appendix must not be assembled
    print("wrote", out, "main tables+figures:", len(sources), "|", out_app if app_tables else "(no appendix)",
          "appendix tables:", len(app_sources))
    return 0


if __name__ == "__main__":
    sys.exit(main())
