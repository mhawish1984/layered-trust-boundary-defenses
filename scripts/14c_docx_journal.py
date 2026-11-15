"""Stage 14c: journal-style DOCX from the assembled manuscript (post-processing only; no section or number is changed).

Ported from paper1/scripts/14c_docx_journal.py for Paper 2: stem, manuscript directory and title come from
configs/manuscript.yaml; Paper 2 captions read "**Table 3d.**" (no tier label); the provenance is an HTML comment.

Run:  .venv\\Scripts\\python.exe scripts\\14c_docx_journal.py [--stem paper2 [--stem paper2_anonymized]] [--spacing 2.0]
      (default: the configured stem and, when <stem>_anonymized.md exists, the anonymized stem too)

Produces, next to <stem>.md:
  <stem>_journal.docx        main text without Appendix A: A4, 2.5 cm margins, Times New Roman 12 pt, double-spaced body,
                             continuous line numbers, numbered headings as written, tables with their captions above,
                             figures with captions below; every table wider than WIDE_COLS columns sits in its own
                             landscape section with 8 pt text and a repeated header row
  <stem>_supplementary.docx  Appendix A (diagnostic and secondary tables) as a separate supplementary file, tables
                             renumbered S1... with the main-text number in parentheses, all pages landscape
  <stem>_journal.pdf, <stem>_supplementary.pdf  the same two texts through the stage-14 PDF route (HTML + print CSS +
                             Chrome headless)
and formats the full <stem>.docx of stage 14 in place (marked in the core comments, so a second run adds no sections).
The journal copy moves the tables-and-figures section after the references, cites tables that live only in the
supplementary file as Table S<n>, and drops the provenance HTML comments.
Both are built from <stem>.md with the same pandoc options as stage 14, so their content is the assembled manuscript
byte for byte; this script only changes page setup, fonts, spacing and table layout. Run it for the anonymized stem too.
"""
from __future__ import annotations

import argparse
import copy
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MS = ROOT / "manuscript"   # replaced in main() by the configured manuscript directory
sys.path.insert(0, str(ROOT))

from docx import Document  # noqa: E402
from docx.enum.section import WD_ORIENT  # noqa: E402
from docx.oxml import OxmlElement  # noqa: E402
from docx.oxml.ns import qn  # noqa: E402
from docx.shared import Cm, Mm, Pt  # noqa: E402

WIDE_COLS = 7            # tables with more columns than this go to a landscape section
BODY_FONT = "Times New Roman"
BODY_PT, TABLE_PT, CAPTION_PT = 12, 8, 10
A4_W, A4_H = Mm(210), Mm(297)
MARGIN = Cm(2.5)
PANDOC_FROM = "markdown+pipe_tables+tex_math_dollars+raw_tex+implicit_figures+autolink_bare_uris"
APPENDIX_RE = re.compile(r"^## Appendix A\b.*$", re.M)
SOURCES_COMMENT_RE = re.compile(r"^<!-- Sources: .*?-->[ \t]*\n?", re.M | re.S)


def split_markdown(md: str) -> tuple[str, str | None]:
    """(main without Appendix A, appendix section or None). The appendix is the last '## Appendix A' section."""
    m = APPENDIX_RE.search(md)
    if not m:
        return md, None
    start = m.start()
    fm = re.compile(r"^::: \{\.tables-wide\}\s*\n", re.M).search(md, max(0, start - 60), start)
    if fm and fm.end() == start:  # 14a puts the opening fence immediately before the appendix heading
        start = fm.start()
    return md[:start].rstrip() + "\n", md[start:]


def _stage14():
    """Import stage 14 as a module (its print CSS and Chrome candidates), without running it."""
    from importlib import util
    spec = util.spec_from_file_location("b14", ROOT / "scripts" / "14_build_manuscript.py")
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def pandoc_pdf(md_text: str, out: Path, pandoc: str, mainfont: str = BODY_FONT, landscape_all: bool = False) -> bool:
    """Same route as stage 14: pandoc -> standalone HTML with the print CSS -> Chrome headless print-to-pdf.
    The `.tables-wide` div prints on rotated pages; the journal copy uses the same CSS as the full PDF;
    landscape_all rotates every page (the supplementary file, which is tables only)."""
    b14 = _stage14()
    chrome = next((c for c in b14.CHROME_CANDIDATES if Path(c).is_file()), None)
    if chrome is None:
        print("chrome not found; PDF skipped", file=sys.stderr)
        return False
    with tempfile.TemporaryDirectory(prefix="pdf14c_") as td:
        src, css, html = Path(td) / "in.md", Path(td) / "print.css", Path(td) / "in.html"
        src.write_text(md_text, encoding="utf-8", newline="\n")
        css_text = b14.PRINT_CSS.replace("MAINFONT", mainfont)
        if landscape_all:
            css_text = css_text.replace("@page { size: A4;", "@page { size: A4 landscape;", 1)
            css_text += " table { break-inside: auto; page-break-inside: auto; }"  # long tables flow across pages here
            # every page is already rotated: drop the named-page div, whose page switch would force a break after the title
            md_text = re.sub(r"^::: \{\.tables-wide\}\s*$|^:::\s*$", "", md_text, flags=re.M)
            src.write_text(md_text, encoding="utf-8", newline="\n")
        css.write_text(css_text, encoding="utf-8")
        r = subprocess.run([pandoc, str(src), "--from", PANDOC_FROM, "--resource-path", str(MS), "--standalone", "--toc-depth=2",
                            "--to", "html5", "--embed-resources", "--mathjax", "--css", str(css), "-o", str(html)], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"pandoc html failed for {out.name}: {r.stderr[-800:]}")
        r2 = subprocess.run([chrome, "--headless=new", "--disable-gpu", "--no-pdf-header-footer", f"--print-to-pdf={out}", html.resolve().as_uri()],
                            capture_output=True, text=True)
    return r2.returncode == 0 and out.is_file()


def pandoc_docx(md_text: str, out: Path, pandoc: str) -> None:
    with tempfile.TemporaryDirectory(prefix="docx14c_") as td:
        src = Path(td) / "in.md"
        src.write_text(md_text, encoding="utf-8", newline="\n")
        r = subprocess.run([pandoc, str(src), "--from", PANDOC_FROM, "--resource-path", str(MS), "--standalone", "-o", str(out)],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"pandoc failed for {out.name}: {r.stderr[-800:]}")


# ------------------------------------------------------------------------------------------------ XML helpers
def set_page(sect_pr, landscape: bool) -> None:
    pg = sect_pr.find(qn("w:pgSz"))
    if pg is None:
        pg = OxmlElement("w:pgSz")
        sect_pr.append(pg)
    w, h = (A4_H, A4_W) if landscape else (A4_W, A4_H)
    pg.set(qn("w:w"), str(int(w.emu / 635)))   # EMU -> twips (1 twip = 635 EMU)
    pg.set(qn("w:h"), str(int(h.emu / 635)))
    pg.set(qn("w:orient"), "landscape" if landscape else "portrait")
    mar = sect_pr.find(qn("w:pgMar"))
    if mar is None:
        mar = OxmlElement("w:pgMar")
        sect_pr.append(mar)
    tw = str(int(MARGIN.emu / 635))
    for k in ("top", "right", "bottom", "left"):
        mar.set(qn(f"w:{k}"), tw)
    mar.set(qn("w:header"), "708")
    mar.set(qn("w:footer"), "708")
    mar.set(qn("w:gutter"), "0")


def set_line_numbers(sect_pr) -> None:
    ln = sect_pr.find(qn("w:lnNumType"))
    if ln is None:
        ln = OxmlElement("w:lnNumType")
        # schema order: lnNumType comes after pgMar / paperSrc / pgBorders and before pgNumType / cols; append is accepted by Word
        sect_pr.append(ln)
    ln.set(qn("w:countBy"), "1")
    ln.set(qn("w:restart"), "continuous")
    ln.set(qn("w:distance"), "360")


def make_sect_pr(template_sect_pr, landscape: bool):
    sp = copy.deepcopy(template_sect_pr)
    set_page(sp, landscape)
    set_line_numbers(sp)
    return sp


def paragraph_with_sect_pr(sect_pr):
    p = OxmlElement("w:p")
    ppr = OxmlElement("w:pPr")
    ppr.append(sect_pr)
    p.append(ppr)
    return p


def style_runs(paragraph_xml, pt: float, font: str = BODY_FONT, italic: bool | None = None) -> None:
    for r in paragraph_xml.iter(qn("w:r")):
        rpr = r.find(qn("w:rPr"))
        if rpr is None:
            rpr = OxmlElement("w:rPr")
            r.insert(0, rpr)
        sz = rpr.find(qn("w:sz"))

        if sz is None:

            sz = OxmlElement("w:sz")

            rpr.append(sz)
        sz.set(qn("w:val"), str(int(pt * 2)))
        rf = rpr.find(qn("w:rFonts"))

        if rf is None:

            rf = OxmlElement("w:rFonts")

            rpr.insert(0, rf)
        for k in ("w:ascii", "w:hAnsi", "w:cs"):
            rf.set(qn(k), font)
        if italic is not None:
            it = rpr.find(qn("w:i"))
            if italic and it is None:
                rpr.append(OxmlElement("w:i"))


def format_table(tbl) -> None:
    """8 pt single-spaced text, table across the full text width, header row repeated on each page."""
    tbl_pr = tbl.find(qn("w:tblPr"))
    if tbl_pr is None:
        tbl_pr = OxmlElement("w:tblPr")
        tbl.insert(0, tbl_pr)
    w = tbl_pr.find(qn("w:tblW"))

    if w is None:

        w = OxmlElement("w:tblW")

        tbl_pr.append(w)
    w.set(qn("w:type"), "pct")
    w.set(qn("w:w"), "5000")
    lay = tbl_pr.find(qn("w:tblLayout"))

    if lay is None:

        lay = OxmlElement("w:tblLayout")

        tbl_pr.append(lay)
    lay.set(qn("w:type"), "autofit")
    for i, tr in enumerate(tbl.findall(qn("w:tr"))):
        if i == 0:
            trpr = tr.find(qn("w:trPr"))
            if trpr is None:
                trpr = OxmlElement("w:trPr")
                tr.insert(0, trpr)
            if trpr.find(qn("w:tblHeader")) is None:
                trpr.append(OxmlElement("w:tblHeader"))
        for p in tr.iter(qn("w:p")):
            ppr = p.find(qn("w:pPr"))
            if ppr is None:
                ppr = OxmlElement("w:pPr")
                p.insert(0, ppr)
            sp = ppr.find(qn("w:spacing"))

            if sp is None:

                sp = OxmlElement("w:spacing")

                ppr.append(sp)
            sp.set(qn("w:before"), "0")
            sp.set(qn("w:after"), "0")
            sp.set(qn("w:line"), "240")
            sp.set(qn("w:lineRule"), "auto")
            style_runs(p, TABLE_PT)


def style_document(doc: Document, spacing: float) -> None:
    for name in ("Normal", "Body Text", "First Paragraph", "Compact", "Block Text"):
        if name in [s.name for s in doc.styles]:
            st = doc.styles[name]
            st.font.name = BODY_FONT
            st.font.size = Pt(BODY_PT)
            st.element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT) if st.element.rPr is not None and st.element.rPr.rFonts is not None else None
            pf = st.paragraph_format
            pf.line_spacing = spacing if name != "Compact" else 1.15
            pf.space_after = Pt(0) if name == "Compact" else Pt(6)
            if name == "Compact":  # table notes (bulleted lists under tables): smaller than the body, larger than the table
                st.font.size = Pt(10)
    for name, pt in (("Title", 16), ("Heading 1", 14), ("Heading 2", 14), ("Heading 3", 12), ("Heading 4", 12)):
        if name in [s.name for s in doc.styles]:
            st = doc.styles[name]
            st.font.name = BODY_FONT
            st.font.size = Pt(pt)
            st.font.bold = True
            st.font.color.rgb = None
    for name in ("Author", "Date", "Subtitle", "Abstract"):
        if name in [s.name for s in doc.styles]:
            doc.styles[name].font.name = BODY_FONT
            doc.styles[name].font.size = Pt(BODY_PT)
    by_name = {s.name: s for s in doc.styles}
    for name in ("Image Caption", "Table Caption", "Caption"):
        if name in by_name:
            st = by_name[name]  # lookup by object, not by key: a key can collide with another style's id
            st.font.name = BODY_FONT
            st.font.size = Pt(CAPTION_PT)
            st.font.italic = False
            st.paragraph_format.line_spacing = 1.0
    for p in doc.paragraphs:  # a table caption (bold "Table n." paragraph above its table) stays on the page of its table
        if is_table_caption(p._p):
            p.paragraph_format.keep_with_next = True
    split_verbatim_lines(doc)


def split_verbatim_lines(doc: Document) -> int:
    """Verbatim blocks (the frozen prompts) arrive from pandoc as ONE 'Source Code' paragraph whose lines are separated by
    w:br. Word shows them correctly, but text extractors drop w:br and glue the lines ("response.Return", "else:{"), which
    reviewers then report as a defect. Each line becomes its own paragraph (same style, no extra spacing), so the text
    reads the same in Word, in the PDF and in any extraction. Text is unchanged. Returns the number of blocks split."""
    import copy
    n = 0
    for p in list(doc.paragraphs):
        if p.style is None or p.style.name.replace(" ", "").lower() != "sourcecode":
            continue
        pel = p._p
        if pel.find(".//" + qn("w:br")) is None:
            continue
        segs = [[]]
        for r in pel.iter(qn("w:r")):
            rpr = r.find(qn("w:rPr"))
            for ch in r:
                if ch.tag == qn("w:t"):
                    segs[-1].append((rpr, ch.text or ""))
                elif ch.tag == qn("w:tab"):
                    segs[-1].append((rpr, "\t"))
                elif ch.tag == qn("w:br"):
                    segs.append([])
        ppr = pel.find(qn("w:pPr"))
        anchor = pel
        for seg in segs:
            np_ = OxmlElement("w:p")
            if ppr is not None:
                new_ppr = copy.deepcopy(ppr)
                for old in new_ppr.findall(qn("w:spacing")):
                    new_ppr.remove(old)
                sp = OxmlElement("w:spacing")
                sp.set(qn("w:before"), "0")
                sp.set(qn("w:after"), "0")
                new_ppr.append(sp)
                np_.append(new_ppr)
            for rpr, text in seg:
                r = OxmlElement("w:r")
                if rpr is not None:
                    r.append(copy.deepcopy(rpr))
                t = OxmlElement("w:t")
                t.set(qn("xml:space"), "preserve")
                t.text = text
                r.append(t)
                np_.append(r)
            anchor.addnext(np_)
            anchor = np_
        pel.getparent().remove(pel)
        n += 1
    return n


def is_table_caption(p) -> bool:
    txt = "".join(t.text or "" for t in p.iter(qn("w:t")))
    return bool(re.match(r"^\s*Table S?\d+[a-z]?\b", txt))


def is_note_paragraph(p) -> bool:
    ppr = p.find(qn("w:pPr"))
    if ppr is None:
        return False
    st = ppr.find(qn("w:pStyle"))
    return st is not None and st.get(qn("w:val")) in ("Compact", "BodyText", "Body Text")


def landscape_wide_tables(doc: Document, all_landscape: bool) -> int:
    body = doc.element.body
    final_sect = body.find(qn("w:sectPr"))
    if final_sect is None:
        final_sect = OxmlElement("w:sectPr")
        body.append(final_sect)
    set_page(final_sect, all_landscape)
    set_line_numbers(final_sect)
    children = list(body)
    n_land = 0
    i = 0
    prev_after = None  # closing section break of the previous landscape block
    if all_landscape:
        for tbl in body.findall(qn("w:tbl")):
            format_table(tbl)
        return 0
    while i < len(children):
        el = children[i]
        if el.tag != qn("w:tbl"):
            i += 1
            continue
        tbl = el
        ncols = len(tbl.find(qn("w:tblGrid")).findall(qn("w:gridCol"))) if tbl.find(qn("w:tblGrid")) is not None else 0
        format_table(tbl)
        if ncols <= WIDE_COLS:
            i += 1
            continue
        # block = [caption paragraph(s) before] + table + [note paragraphs after, until a non-note element]
        start = i
        j = i - 1
        while j >= 0 and children[j].tag == qn("w:p") and (is_table_caption(children[j]) or "".join(t.text or "" for t in children[j].iter(qn("w:t"))).strip() == ""):
            if is_table_caption(children[j]):
                start = j
                break
            j -= 1
        end = i
        k = i + 1
        while k < len(children) and children[k].tag == qn("w:p") and is_note_paragraph(children[k]) and not is_table_caption(children[k]):
            txt = "".join(t.text or "" for t in children[k].iter(qn("w:t"))).strip()
            if not txt or txt.startswith("Sources:"):
                break
            end = k
            k += 1
        # section break before the block (ends the preceding portrait section) and after it (ends the landscape section).
        # Paper 2 fix: when only empty paragraphs separate this block from the previous landscape block, the previous
        # block's closing break is removed and no opening break is added, so consecutive wide tables share one landscape
        # section instead of enclosing an empty portrait section (a blank portrait page in Word).
        gap = children[children.index(prev_after) + 1:start] if prev_after is not None else None
        if gap is not None and all(g.tag == qn("w:p") and not "".join(t.text or "" for t in g.iter(qn("w:t"))).strip()
                                   and not any(True for _ in g.iter(qn("w:drawing"))) for g in gap):
            body.remove(prev_after)
        else:
            children[start].addprevious(paragraph_with_sect_pr(make_sect_pr(final_sect, landscape=False)))
            n_land += 1
        after = paragraph_with_sect_pr(make_sect_pr(final_sect, landscape=True))
        children[end].addnext(after)
        prev_after = after
        children = list(body)
        i = children.index(after) + 1
    return n_land


CAPTION_RE = re.compile(r"^\*\*Table (\d+[a-z]?)(?: \(([^)]*)\))?\.", re.M)  # '**Table 3d.**' or '**Table 2 (Tier B).**'
NUM = r"\d+[a-z]?"


def renumber_supplementary(app_md: str) -> tuple[str, dict]:
    """'**Table 3d.**' -> '**Table S1 (Table 3d).**' (a relabelled '**Table 2 (Tier B).**' -> '**Table S2 (Table 2,
    Tier B).**') in order of appearance; returns {(number, label or ''): 'S<n>'} so that the main text can cite S<n>."""
    s_map, counter = {}, [0]

    def rep(m):
        counter[0] += 1
        s = f"S{counter[0]}"
        label = m.group(2) or ""
        s_map[(m.group(1), label)] = s
        return f"**Table {s} (Table {m.group(1)}{', ' + label if label else ''})."
    return CAPTION_RE.sub(rep, app_md), s_map


def rewrite_cross_references(main_md: str, s_map: dict) -> str:
    """Main-text references to tables that live only in the supplementary file become 'Table S<n>' (Paper 2: every
    Appendix A table, Tables 3d, 4, 5b and 6c). A table that also has a main-text caption keeps its number."""
    only_supp = {}
    for (num, _label), s in s_map.items():
        if re.search(rf"^\*\*Table {re.escape(num)}\.", main_md, re.M) is None:  # no main caption '**Table 3d.**'
            only_supp.setdefault(num, s)
    if not only_supp:
        return main_md

    def one(n: str) -> str:
        return only_supp.get(n, n)
    # lists first: "Tables 3d and 4", "Tables 3d, 4 and 6c", "Tables 5a–5b"
    main_md = re.sub(rf"\bTables ({NUM}(?:(?:, and |, | and |–|-){NUM})+)\b(?![\d.])",
                     lambda m: "Tables " + re.sub(NUM, lambda k: one(k.group(0)), m.group(1)), main_md)
    main_md = re.sub(rf"\bTable ({NUM})\b(?![\d.])", lambda m: f"Table {one(m.group(1))}", main_md)
    main_md = main_md.replace("Appendix A, after the references, holds the", "The supplementary file holds the")
    return main_md


TABLES_HEADING_RE = re.compile(r"^## Tables and figures\s*$", re.M)


def tables_section_to_end(main_md: str) -> str:
    """Journal review format: the tables-and-figures section goes after the references, not between Results and Discussion."""
    m = TABLES_HEADING_RE.search(main_md)
    if not m:
        return main_md
    start = m.start()
    fence = re.compile(r"^::: \{\.tables-wide\}\s*\n", re.M)
    fm = fence.search(main_md, max(0, start - 60), start)  # the opening fence sits immediately before the heading (14a)
    if fm and fm.end() == start:
        start = fm.start()
    nxt = re.compile(r"^## ", re.M).search(main_md, m.end())
    sec = main_md[start:nxt.start()] if nxt else main_md[start:]
    rest = main_md[:start] + (main_md[nxt.start():] if nxt else "")
    return rest.rstrip() + "\n\n" + sec.rstrip() + "\n"


def strip_sources_lines(md: str) -> str:
    """Drop the provenance: the '<!-- Sources: ... -->' comment written by 14a and any visible 'Sources:' line left by an
    older build (internal; the repository carries the paths)."""
    md = SOURCES_COMMENT_RE.sub("", md)
    return re.sub(r"^Sources: .*\n?", "", md, flags=re.M)


def front_matter_title(md: str) -> str:
    m = re.search(r'^title: "(.*)"\s*$', md, re.M)
    return m.group(1) if m else ""


def add_supplementary_note(app_md: str) -> str:
    """After the first paragraph under the supplementary heading: how the S numbers map to the full-manuscript numbers."""
    m = re.search(r"^## Supplementary tables[ \t]*\n\s*\n(.+?)\n[ \t]*\n", app_md, re.M | re.S)
    if not m:
        return app_md
    note = (" Tables are numbered S1 onwards; the parenthesis after each number gives the table number used in the full "
            "manuscript.")
    return app_md[:m.end(1)] + note + app_md[m.end(1):]


def split_author_line(doc: Document) -> None:
    """'Name — Affiliation' on one line -> name paragraph followed by an affiliation paragraph (same style)."""
    for p in doc.paragraphs:
        if p.style.name == "Author" and " — " in p.text:
            name, aff = p.text.split(" — ", 1)
            for r in p.runs[1:]:
                r._r.getparent().remove(r._r)
            p.runs[0].text = name
            new_p = copy.deepcopy(p._p)
            p._p.addnext(new_p)
            from docx.text.paragraph import Paragraph
            np_ = Paragraph(new_p, p._parent)
            np_.runs[0].text = aff
            np_.runs[0].font.size = Pt(BODY_PT - 1)
            break


def build(stem: str, spacing: float, pandoc: str) -> dict:
    md = (MS / f"{stem}.md").read_text(encoding="utf-8")
    main_md, app_md = split_markdown(md)
    out = {}
    supp_file = MS / "supplementary_tables.md"   # Paper 4: no Appendix A in the manuscript; 14a writes this file, already numbered
    from_store = app_md is None and supp_file.is_file()
    if from_store:
        app_md = supp_file.read_text(encoding="utf-8")
    main_docx = MS / f"{stem}_journal.docx"
    if app_md and not from_store:
        # journal convention: supplementary tables are S-numbered; the main text cites them as Table S<n>
        app_md, s_map = renumber_supplementary(app_md)
        main_md = rewrite_cross_references(main_md, s_map)
        out["supplementary_numbering"] = s_map
    main_md = tables_section_to_end(main_md)
    main_md = strip_sources_lines(main_md)
    app_md = strip_sources_lines(app_md) if app_md else app_md
    pandoc_docx(main_md, main_docx, pandoc)
    doc = Document(str(main_docx))
    style_document(doc, spacing)
    split_author_line(doc)
    n = landscape_wide_tables(doc, all_landscape=False)
    doc.save(str(main_docx))
    out["journal"] = {"path": str(main_docx), "landscape_tables": n, "tables": len(doc.tables), "sections": len(doc.sections)}
    out["journal_pdf"] = {"path": str(MS / f"{stem}_journal.pdf"), "ok": pandoc_pdf(main_md, MS / f"{stem}_journal.pdf", pandoc)}
    if app_md:
        sup_docx = MS / f"{stem}_supplementary.docx"
        title = front_matter_title(md).replace('"', "'")
        head = "---\ntitle: \"Supplementary Material\"\n" + (f"subtitle: \"{title}\"\n" if title else "") + "---\n\n"
        app_md = APPENDIX_RE.sub("## Supplementary tables", app_md, count=1)
        if not from_store:
            app_md = add_supplementary_note(app_md)
        pandoc_docx(head + app_md, sup_docx, pandoc)
        sdoc = Document(str(sup_docx))
        style_document(sdoc, 1.15)
        landscape_wide_tables(sdoc, all_landscape=True)
        sdoc.save(str(sup_docx))
        out["supplementary"] = {"path": str(sup_docx), "tables": len(sdoc.tables)}
        out["supplementary_pdf"] = {"path": str(MS / f"{stem}_supplementary.pdf"),
                                    "ok": pandoc_pdf(head + app_md, MS / f"{stem}_supplementary.pdf", pandoc, landscape_all=True)}
    return out


def format_full(stem: str, spacing: float) -> dict:
    """Apply the same page setup, fonts and landscape table sections to the full <stem>.docx built by stage 14, in place:
    content unchanged (Appendix A stays where it is, numbering as in the PDF), only readable."""
    path = MS / f"{stem}.docx"
    doc = Document(str(path))
    already = "14c" in (doc.core_properties.comments or "")  # stage 14 rebuilds the file from scratch; 14c marks what it formatted
    style_document(doc, spacing)
    if not already:
        split_author_line(doc)
        n = landscape_wide_tables(doc, all_landscape=False)
        doc.core_properties.comments = (doc.core_properties.comments or "") + " formatted by 14c"
    else:
        n = sum(1 for s in doc.sections if s.orientation == 1)
    doc.save(str(path))
    return {"path": str(path), "landscape_tables": n, "tables": len(doc.tables), "sections": len(doc.sections), "already_formatted": already}


def main(argv=None) -> int:
    global MS
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", help="manuscript config (default configs/manuscript.yaml)")
    ap.add_argument("--stem", action="append", help="repeatable; default: the configured stem and its anonymized copy")
    ap.add_argument("--spacing", type=float, default=2.0, help="body line spacing (2.0 = double, the usual review requirement)")
    ap.add_argument("--full-spacing", type=float, default=1.15, help="line spacing for the full <stem>.docx (internal review copy)")
    a = ap.parse_args(argv)
    pandoc = shutil.which("pandoc")
    if not pandoc:
        print("pandoc not found", file=sys.stderr)
        return 2
    S = _stage14().load_settings(ROOT, a.config)
    MS = S["ms"]
    stems = a.stem or [S["stem"]] + ([f"{S['stem']}_anonymized"] if (MS / f"{S['stem']}_anonymized.md").is_file() else [])
    rc = 0
    for stem in stems:
        if not (MS / f"{stem}.md").is_file() or not (MS / f"{stem}.docx").is_file():
            print(f"{stem}: {stem}.md or {stem}.docx missing; run stage 14 first", file=sys.stderr)
            rc = 1
            continue
        res = build(stem, a.spacing, pandoc)
        res["full"] = format_full(stem, a.full_spacing)
        print("==", stem)
        for k, v in res.items():
            print(" ", k, v)
        if not res["journal_pdf"]["ok"] or ("supplementary_pdf" in res and not res["supplementary_pdf"]["ok"]):
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
