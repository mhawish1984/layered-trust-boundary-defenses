"""IJIES round 2: in manuscript_ijies/paper4_ijies_supplementary.docx, set in red only the text changed in round 2 (the
frame sentence of the Supplementary Table 34 caption); the round-1 red of Supplementary Tables 27 to 35 is not applied.
Then export the PDF through Word.
Run (paper root, after 14c):  ..\\paper1\\.venv\\Scripts\\python.exe -X utf8 scripts\\15r7_supp_red_r2.py
"""
from __future__ import annotations

import copy
import importlib.util
from pathlib import Path

import docx
from docx.shared import RGBColor

ROOT = Path(__file__).resolve().parents[1]
F = ROOT / "manuscript_ijies" / "paper4_ijies_supplementary.docx"
RED = RGBColor(0xC0, 0x00, 0x00)
START = "The frame is 1,944 of the 1,965 episodes"
END = "Section 3.5)."

d = docx.Document(str(F))
hits = 0
for p in d.paragraphs:
    if not p.text.lstrip().startswith("Supplementary Table 34.") or START not in p.text:
        continue
    for r in p.runs:
        t = r.text
        if START in t:
            i = t.index(START)
            j = t.index(END, i) + len(END)
            if j > len(t):
                raise SystemExit("FAIL: the sentence spans several runs")
            pre, mid, post = t[:i], t[i:j], t[j:]
            r.text = pre
            el = r._element
            for seg in (post, mid):           # insert mid then post after the original run
                new = copy.deepcopy(el)
                el.addnext(new)
                run = docx.text.run.Run(new, p)
                run.text = seg
                if seg is mid:
                    run.font.color.rgb = RED
            hits += 1
            break
if hits != 1:
    raise SystemExit(f"FAIL: frame sentence found {hits} times")
d.save(str(F))
spec = importlib.util.spec_from_file_location("sai", ROOT / "scripts" / "14j_ijacsa_sai.py")
SAI = importlib.util.module_from_spec(spec)
spec.loader.exec_module(SAI)
pdf, pages = SAI.word_pdf(F)
print(f"red: frame sentence of Supplementary Table 34; pdf {pdf.name}: {pages} pages")
