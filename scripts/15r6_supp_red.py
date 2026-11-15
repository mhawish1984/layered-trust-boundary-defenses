"""IJIES revision: set the supplementary tables added in revision (Supplementary Tables 27 to 35) in red, caption,
cells and notes, in manuscript_ijies/paper4_ijies_supplementary.docx, then export the PDF through Word.
Run (paper root, after 14c):  ..\\paper1\\.venv\\Scripts\\python.exe -X utf8 scripts\\15r6_supp_red.py
"""
from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import docx
from docx.shared import RGBColor

ROOT = Path(__file__).resolve().parents[1]
F = ROOT / "manuscript_ijies" / "paper4_ijies_supplementary.docx"
NEW = set(range(27, 36))
RED = RGBColor(0xC0, 0x00, 0x00)

d = docx.Document(str(F))
body = d.element.body
current, colored = None, set()
for el in body.iterchildren():
    tag = el.tag.split("}")[1]
    if tag == "p":
        p = docx.text.paragraph.Paragraph(el, d._body)
        m = re.match(r"\s*Supplementary Table (\d+)\.", p.text)
        if m:
            current = int(m.group(1))
        elif re.match(r"\s*(Supplementary tables|Tables and figures)", p.text):
            current = None
        if current in NEW:
            for r in p.runs:
                r.font.color.rgb = RED
            colored.add(current)
    elif tag == "tbl" and current in NEW:
        t = docx.table.Table(el, d._body)
        for row in t.rows:
            for c in row.cells:
                for p in c.paragraphs:
                    for r in p.runs:
                        r.font.color.rgb = RED
if colored != NEW:
    raise SystemExit(f"FAIL: coloured {sorted(colored)}, expected {sorted(NEW)}")
d.save(str(F))
spec = importlib.util.spec_from_file_location("sai", ROOT / "scripts" / "14j_ijacsa_sai.py")
SAI = importlib.util.module_from_spec(spec)
spec.loader.exec_module(SAI)
pdf, pages = SAI.word_pdf(F)
print(f"red: Supplementary Tables {min(NEW)}-{max(NEW)}; pdf {pdf.name}: {pages} pages")
