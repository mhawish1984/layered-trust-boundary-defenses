"""IJIES revision: convert the assembled Markdown to the IJIES (INASS) Word template, with revision text in red.

Input : manuscript_ijies/paper4_ijies.md  (built by 14_build_manuscript.py --config configs/manuscript_ijies.yaml)
        manuscript_ijies/authors.yaml, manuscript_ijies/template/IJIES_Format_2027.docx
Output: manuscript_ijies/paper4_ijies_IJIES.md     numbered-citation Markdown (what goes into Word)
        manuscript_ijies/paper4_ijies_IJIES.docx   the template layout, revisions in red
        (--pdf) manuscript_ijies/paper4_ijies_IJIES.pdf, exported by Microsoft Word

Mechanical changes, each checked:
- author-year citations become numbered citations in order of first appearance, grouped as [2, 4-5]; every citation
  must map to one reference and every reference must be cited, else exit 2 (citation logic from 14j_ijacsa_sai.py);
- the APA list becomes IJIES-style entries: initials and family names, "and" before the last author, first six then
  et al. from seven authors, the title in curly quotes with the comma outside, Vol./No./pp., the year, then doi;
- "Figure N" in the text becomes "Fig. N"; table and section numbers stay Arabic; headings keep their numbers;
- [text]{.rev} spans are set in red (C00000); new tables (config: red_tables) are set in red as a whole.
No number, word or citation target is otherwise changed.

Run (paper root): ..\\paper1\\.venv\\Scripts\\python.exe -X utf8 scripts\\14k_ijies.py [--pdf]
"""
from __future__ import annotations

import argparse
import copy
import importlib.util
import re
import sys
from pathlib import Path

import docx
import yaml
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[1]
VD = ROOT / "manuscript_ijies"
SRC = VD / "paper4_ijies.md"
TEMPLATE = VD / "template" / "IJIES_Format_2027.docx"
OUT_MD = VD / "paper4_ijies_IJIES.md"
OUT_DOCX = VD / "paper4_ijies_IJIES.docx"
RED = RGBColor(0xC0, 0x00, 0x00)
NEW_MAIN_TABLES = {5, 6, 7}           # after the H5 renumbering (order of placement)            # tables added in the revision: whole table in red

spec = importlib.util.spec_from_file_location("sai", ROOT / "scripts" / "14j_ijacsa_sai.py")
SAI = importlib.util.module_from_spec(spec)
spec.loader.exec_module(SAI)


def fail(msg: str):
    print("FAIL:", msg, file=sys.stderr)
    sys.exit(2)


# ------------------------------------------------------------------------------------------------ references
def ijies_authors(auth):
    names = [(f"{ini} {sur}" if ini else sur) for sur, ini in auth]
    if len(names) >= 7:
        return ", ".join(names[:6]) + ", *et al.*"
    if len(names) == 1:
        return names[0]
    if len(names) == 2:
        return f"{names[0]} and {names[1]}"
    return ", ".join(names[:-1]) + ", and " + names[-1]


SAI.ieee_authors = ijies_authors          # the shared parser now writes IJIES author lists


def ijies_style(body: str) -> str:
    """IEEE entry from 14j -> IJIES: comma outside the closing quote, Vol./No., conference as 'In: ...' with pages
    before the year."""
    body = re.sub(r",”", "”,", body)
    body = re.sub(r"\?”(?!,)", "?”,", body)
    body = body.replace(" vol. ", " Vol. ").replace(" no. ", " No. ")
    m = re.match(r"(.*?”,) in (\*.+?\*)(.*)$", body, re.S)
    if m:
        head, book, rest = m.groups()
        pp = re.search(r",? pp\. ([\d–\-]+)", rest)
        rest_nopp = re.sub(r",? pp\. [\d–\-]+", "", rest)
        ym = re.search(r", ((?:19|20)\d\d)(?=[,.]|$)", rest_nopp)
        year = ym.group(1) if ym else ""
        before = rest_nopp[:ym.start()] if ym else rest_nopp
        after = rest_nopp[ym.end():] if ym else ""
        body = f"{head} In: {book}{before}" + (f", pp. {pp.group(1)}" if pp else "") + (f", {year}" if year else "") + after
    body = re.sub(r"In: \*Proceedings of ", "In: *Proc. of ", body)                    # template: "In: Proc. of"
    body = re.sub(r"pp\. (\d+)–(\d+)", r"pp. \1-\2", body)                            # template page ranges: hyphen
    return body


def group_nums(nums: list[int]) -> str:
    s = sorted(set(nums))
    parts, i = [], 0
    while i < len(s):
        j = i
        while j + 1 < len(s) and s[j + 1] == s[j] + 1:
            j += 1
        parts.append(str(s[i]) if j == i else (f"{s[i]}, {s[j]}" if j == i + 1 else f"{s[i]}–{s[j]}"))
        i = j + 1
    return "[" + ", ".join(parts) + "]"


def convert(md: str) -> tuple[str, int]:
    head, refs = SAI.load_refs(md)
    order: list[int] = []

    def num(k):
        if k not in order:
            order.append(k)
        return order.index(k) + 1

    out, pos = [], 0
    combined = re.compile(SAI.PAREN.pattern + "|" + SAI.NARRATIVE.pattern)
    for m in combined.finditer(head):
        if m.group(1) is not None:
            parts = [p.strip() for p in m.group(1).split(";")]
            ms = [SAI.CITE_ONE.match(p) for p in parts]
            if not all(ms):
                if any(ms):
                    fail(f"mixed parenthesis with citations: ({m.group(1)})")
                continue
            nums = [num(SAI.match_ref(x.group(1), x.group(2), refs)) for x in ms]
            out.append(head[pos:m.start()])
            out.append(group_nums(nums))
            pos = m.end()
        else:
            cite, year = m.group(2), m.group(3)
            n = num(SAI.match_ref(cite, year, refs))
            out.append(head[pos:m.start()])
            out.append(f"{cite} [{n}]")
            pos = m.end()
    out.append(head[pos:])
    body = "".join(out)
    left = re.findall(rf"\b{SAI.NAME}(?: et al\.)?,? \(?{SAI.YEAR}\)", body)
    left = [x for x in left if not re.match(r"(Table|Figure|Section|Vol|Volume)", x)]
    if left:
        fail(f"citations left unconverted: {left[:8]}")
    missing = [refs[k][2][:60] for k in range(len(refs)) if k not in order]
    if missing:
        fail(f"references never cited: {missing}")
    body = re.sub(r"(?<![!\[])\bFigure (\d+)(?!\.\s)", r"Fig. \1", body)        # captions keep "Figure N."
    reflist = "\n\n".join(f"[{i + 1}] {ijies_style(refs[k][1])}" for i, k in enumerate(order))
    return body.rstrip() + "\n\n## References\n\n" + reflist + "\n", len(order)


# ------------------------------------------------------------------------------------------------ inline Markdown
def spans(text: str, red: bool = False):
    """Yield (segment, red) with [..]{.rev} spans resolved (one nesting level of square brackets inside)."""
    i = 0
    rx = re.compile(r"\[((?:[^\[\]]|\[[^\[\]]*\])*)\]\{\.rev\}")
    for m in rx.finditer(text):
        if m.start() > i:
            yield text[i:m.start()], red
        yield m.group(1), True
        i = m.end()
    if i < len(text):
        yield text[i:], red


def add_runs(p, text: str, red: bool = False, size: float | None = None, bold: bool = False, italic: bool = False):
    text = re.sub(r"\[([^\]]+)\]\((?:https?://|\.\./)[^)]+\)", r"\1", text)          # links -> text
    text = text.replace("\\_", "_").replace("\\*", "*")
    for seg, r in spans(text, red):
        for tok in re.split(r"(\*\*[^*]+\*\*|\*[^*\s][^*]*\*|`[^`]+`)", seg):
            if not tok:
                continue
            b, it, t = bold, italic, tok
            if tok.startswith("**") and tok.endswith("**") and len(tok) > 4:
                b, t = True, tok[2:-2]
            elif tok.startswith("*") and tok.endswith("*") and len(tok) > 2:
                it, t = True, tok[1:-1]
            elif tok.startswith("`") and tok.endswith("`"):
                t = tok[1:-1]
            run = p.add_run(t)
            run.font.name = "Times New Roman"
            run._element.rPr.rFonts.set(qn("w:eastAsia"), "Times New Roman")
            if size:
                run.font.size = Pt(size)
            run.bold = b or None
            run.italic = it or None
            if r:
                run.font.color.rgb = RED


def clear(p):
    for r in list(p._p):
        if r.tag in (qn("w:r"), qn("w:hyperlink"), qn("w:fldSimple"), qn("w:smartTag")):
            p._p.remove(r)
    return p


def no_numbering(p):
    ppr = p._p.get_or_add_pPr()
    for n in ppr.findall(qn("w:numPr")):
        ppr.remove(n)


# ------------------------------------------------------------------------------------------------ document
def build(md_text: str, out: Path) -> None:
    meta = yaml.safe_load(md_text.split("---", 2)[1])
    body = md_text.split("---", 2)[2]
    auth = yaml.safe_load((VD / "authors.yaml").read_text(encoding="utf-8"))
    d = docx.Document(str(TEMPLATE))
    P = d.paragraphs
    # two-column template (Ver. 2026.10.1): the body section has <w:cols w:num="2">; tables and figures are set in
    # full-width continuous sections, as its rule allows ("spanning both columns ... for that figure or table only")
    two_col_sect = next((copy.deepcopy(p._p.pPr.find(qn("w:sectPr"))) for p in P
                         if p._p.pPr is not None and p._p.pPr.find(qn("w:sectPr")) is not None
                         and 'w:num="2"' in p._p.pPr.find(qn("w:sectPr")).xml), None)
    ex = {"body": copy.deepcopy(P[16]._p), "h1": copy.deepcopy(P[15]._p), "h2": copy.deepcopy(P[17]._p),
          "cap": copy.deepcopy([p for p in P if p.text.strip().startswith("Table 1.")][0]._p),
          "chapter": copy.deepcopy([p for p in P if p.style.name == "Chapter Title"][0]._p),
          "refhead": copy.deepcopy([p for p in P if p.style.name == "Reference Heading"][0]._p),
          "ref": copy.deepcopy([p for p in P if p.text.startswith("R. Ruskone")][0]._p)}
    # front block: title 1, authors 3, affiliations 5-6, e-mail 7, abstract 10, keywords 11 (rules in 9 and 12 kept)
    add_runs(clear(P[1]), meta["title"], size=14, bold=True)
    pa = clear(P[3])
    for i, a in enumerate(auth["authors"]):
        if i:
            pa.add_run(" " * 10)
        add_runs(pa, a["name"], size=11, bold=True)
        sup = pa.add_run(str(a["affil"]) + ("*" if a.get("corresponding") else ""))
        sup.font.superscript, sup.font.size, sup.bold = True, Pt(11), True
    for slot, (k, v) in zip((5, 6), auth["affiliations"].items()):
        pf = clear(P[slot])
        s = pf.add_run(str(k))
        s.font.superscript, s.font.size = True, Pt(11)
        add_runs(pf, v, size=11, italic=True)
    add_runs(clear(P[7]), f"* Corresponding author’s Email: {auth['corresponding_email']}", size=10.5)
    abs_m = re.search(r"## Abstract\s*\n(.*?)\n\s*\*\*Keywords:\*\*\s*(.*?)\n", body, re.S)
    if not abs_m:
        fail("abstract or keywords not found")
    abstract, kw = abs_m.group(1).strip(), abs_m.group(2).strip()
    words = len(re.sub(r"\[|\]\{\.rev\}", "", abstract).split())
    if words > 150:
        print(f"WARN: abstract has {words} words; the IJIES limit is 150")
    pab = clear(P[10])
    add_runs(pab, "Abstract: ", size=10, bold=True)
    add_runs(pab, abstract, size=10)
    pkw = clear(P[11])
    add_runs(pkw, "Keywords: ", size=10, bold=True)
    kws = [k.strip() for k in re.split(r"[;,]", re.sub(r"\[|\]\{\.rev\}", "", kw)) if k.strip()]
    kws = [k if k.isupper() or re.match(r"[A-Z]{2,}", k) else k[:1].upper() + k[1:] for k in kws]
    add_runs(pkw, ", ".join(kws) + ".", size=10)
    # drop the template body after the front block (keep the final section properties)
    bd = d.element.body
    keep_upto = P[14]._p
    started = False
    for el in list(bd):
        if started and el.tag != qn("w:sectPr"):
            bd.remove(el)
        if el is keep_upto:
            started = True
    sect = bd.find(qn("w:sectPr"))

    def section_cols(sp, n: int):
        """Set a sectPr to n columns and a continuous start."""
        cols = sp.find(qn("w:cols"))
        if cols is None:
            cols = OxmlElement("w:cols")
            sp.append(cols)
        for a in list(cols.attrib):
            del cols.attrib[a]
        cols.set(qn("w:space"), "432")
        if n > 1:
            cols.set(qn("w:num"), str(n))
        t = sp.find(qn("w:type"))
        if t is None:
            t = OxmlElement("w:type")
            sp.insert(0, t)
        t.set(qn("w:val"), "continuous")
        return sp

    if two_col_sect is not None:
        section_cols(sect, 2)                  # the last (body) section runs in two columns

    def section_break(n_cols_of_ending_section: int):
        """End the current section here with n columns; what follows starts a new continuous section."""
        if two_col_sect is None:
            return
        p = OxmlElement("w:p")
        ppr = OxmlElement("w:pPr")
        ppr.append(section_cols(copy.deepcopy(two_col_sect), n_cols_of_ending_section))
        p.append(ppr)
        sect.addprevious(p)

    def new(kind: str):
        el = copy.deepcopy(ex[kind])
        sect.addprevious(el)
        p = docx.text.paragraph.Paragraph(el, d._body)
        clear(p)
        if kind in ("h1", "h2", "ref"):
            no_numbering(p)
        return p

    rest = body[abs_m.end():]
    lines = rest.split("\n")
    i, in_refs, in_back = 0, False, False
    while i < len(lines):
        ln = lines[i].rstrip()
        if not ln.strip() or ln.strip().startswith("<!--"):
            if ln.strip().startswith("<!--") and "-->" not in ln:
                while i < len(lines) and "-->" not in lines[i]:
                    i += 1
            i += 1
            continue
        h = re.match(r"^(#{2,3}) (.+)$", ln)
        if h:
            title = h.group(2).strip()
            numbered = re.match(r"^\d+(\.\d+)?\.? ", re.sub(r"^\[", "", title))
            if title == "References":
                in_refs = True
                add_runs(new("refhead"), "References", size=12, bold=True)
            elif numbered and len(h.group(1)) == 2:
                add_runs(new("h1"), title, size=12, bold=True)
            elif numbered:
                add_runs(new("h2"), title, size=11, bold=True)
            else:
                in_back = True
                add_runs(new("chapter"), title, size=12, bold=True)
            i += 1
            continue
        if in_refs:
            p = new("ref")
            add_runs(p, ln.strip(), size=11)
            i += 1
            continue
        img = re.match(r"^!\[(.+?)\]\((.+?)\)", ln)
        if img:
            cap, path = img.group(1), (VD / img.group(2)).resolve()
            section_break(2)                    # two-column template: the figure spans both columns
            pic = new("body")
            pic.paragraph_format.first_line_indent = 0
            pic.alignment = WD_ALIGN_PARAGRAPH.CENTER
            pic.add_run().add_picture(str(path), width=Cm(16))
            pc = new("cap")
            pc.alignment = WD_ALIGN_PARAGRAPH.CENTER
            add_runs(pc, cap, size=10)
            section_break(1)
            i += 1
            continue
        tcap = re.match(r"^\*\*Table (\d+)\.\*\*\s*(.*)$", ln)
        if tcap:
            tn = int(tcap.group(1))
            red = tn in NEW_MAIN_TABLES
            section_break(2)                    # two-column template: the table spans both columns
            pc = new("cap")
            pc.alignment = WD_ALIGN_PARAGRAPH.CENTER
            add_runs(pc, f"Table {tn}. " + tcap.group(2), size=10, red=red)
            i += 1
            while i < len(lines) and not lines[i].strip():
                i += 1
            rows = []
            while i < len(lines) and lines[i].lstrip().startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not all(re.fullmatch(r":?-{2,}:?", c) for c in cells):
                    rows.append(cells)
                i += 1
            if rows:
                t = d.add_table(rows=len(rows), cols=len(rows[0]))
                t.style = d.styles["Table Grid"]
                for r_i, row in enumerate(rows):
                    for c_i, cell in enumerate(row[:len(rows[0])]):
                        cp = t.cell(r_i, c_i).paragraphs[0]
                        add_runs(cp, cell, size=9, bold=(r_i == 0), red=red)
                sect.addprevious(t._tbl)
            while i < len(lines) and (not lines[i].strip() or lines[i].startswith("- ")):
                if lines[i].startswith("- "):
                    pn = new("body")
                    pn.paragraph_format.first_line_indent = 0
                    add_runs(pn, lines[i][2:], size=10, red=red)
                i += 1
            section_break(1)
            continue
        if ln.startswith("- "):
            p = new("body")
            p.paragraph_format.first_line_indent = 0
            p.paragraph_format.left_indent = Cm(0.5)
            add_runs(p, "• " + ln[2:])
            i += 1
            continue
        para = [ln]
        i += 1
        while i < len(lines) and lines[i].strip() and not re.match(r"^(#{2,3} |!\[|\*\*Table \d+\.\*\*|- |\||<!--)", lines[i]):
            para.append(lines[i].rstrip())
            i += 1
        add_runs(new("body"), " ".join(para))
    d.core_properties.title = meta["title"]
    d.core_properties.author = ", ".join(a["name"] for a in auth["authors"])
    d.save(str(out))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pdf", action="store_true")
    ap.add_argument("--no-red-tables", action="store_true", help="IJIES round 2: the tables added in round 1 are not red")
    ap.add_argument("--template", choices=["2027", "2026.10.1"], default="2027",
                    help="2027: one-column template; 2026.10.1: two-column template (tables and figures full width)")
    a = ap.parse_args()
    global TEMPLATE
    if a.no_red_tables:
        NEW_MAIN_TABLES.clear()
    out_docx = OUT_DOCX
    if a.template == "2026.10.1":
        TEMPLATE = VD / "template" / "IJIES_Format_2026.10.1.docx"
        out_docx = VD / "paper4_ijies_IJIES_2col.docx"
    md = SRC.read_text(encoding="utf-8")
    text, n = convert(md)
    OUT_MD.write_text(text, encoding="utf-8")
    build(text, out_docx)
    print(f"wrote {out_docx.name}; references {n}")
    if a.pdf:
        pdf, pages = SAI.word_pdf(out_docx)
        print(f"pdf {pdf.name}: {pages} pages")


if __name__ == "__main__":
    main()
