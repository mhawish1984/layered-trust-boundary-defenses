"""Stage 13R: release lint. The last mechanical gate before a manuscript leaves the group.

Run (from the project root):
    .venv\\Scripts\\python.exe scripts\\14r_release_lint.py [--md manuscript/<paper>.md] [--docx <owner-edited.docx>]
                                                          [--supp <supplementary.docx>] [--out manuscript/release_report.md]
                                                          [--rebaseline] [--extra repo_files/README.md repo_files/CITATION.cff]

Implements the checks of ../skills/release-editing.md (families A-G). Every finding has an id, a severity
(FAIL blocks the build; WARN needs a ruling in manuscript/release_rulings.json), a location and an excerpt.
Exit 1 when any FAIL remains or any WARN is unruled.

Configuration (optional): manuscript/release_config.json, keys
    provenance_files     globs (relative to the project root) whose dates make a paper date legitimate and whose
                         SHA-256 is locked at the first run (G2, G3); default REGISTRATION.md, splits/*.json,
                         data_raw/**/manifest*.json, logs/*.log
    provenance_exclude   globs removed from provenance_files because tooling rewrites them by design; default
                         ["logs/*_build.log", "logs/test_*.log"] (logs the test scripts rewrite)
    synonym_groups       lists of names that must not co-occur (D2); default [["workstation", "second laptop"]]
    method_model_terms   model names allowed in the body because they are part of the method (G1); default []
    domain_terms_a5      words A5 must not flag because they are terms of the study (Paper 4: tool manifest); default none
    disclosure_max_words default 90
    contrast_per_1000    default 2.0 (F1)
    first_submission     default true (D3)
    max_numbers_per_par  default 30 (C3)
    supplementary_home   "supplementary" or "appendix" (C4); default "supplementary"
    defined_codes        condition/arm codes defined in the paper and allowed in reader text (A8); default []
    allowed_placeholders agreed neutral placeholders that may ship (E1), e.g. "[URL anonymized for review]"; default []
    allowed_identifiers  regexes for legitimate names that look like code (A3), e.g. "Q4_K_M"; default []
Read-only with respect to the project except for the report, and for manuscript/release_baseline.json (written at
the first run, or with --rebaseline after an owner-approved change to a provenance file).
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import re
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree as ET

sys.stdout.reconfigure(encoding="utf-8")
ROOT = Path(__file__).resolve().parent.parent
MS = ROOT / "manuscript"
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"

DEFAULTS = {
    "provenance_files": ["REGISTRATION.md", "splits/*.json", "data_raw/**/manifest*.json", "logs/*.log"],
    "provenance_exclude": ["logs/*_build.log", "logs/test_*.log"],
    "synonym_groups": [["workstation", "second laptop"]],
    "method_model_terms": [],
    "disclosure_max_words": 90,
    "contrast_per_1000": 2.0,
    "first_submission": True,
    "max_numbers_per_par": 30,
    "supplementary_home": "supplementary",
    "defined_codes": [],
    "allowed_placeholders": [],
    "allowed_identifiers": [],
}
CFG = dict(DEFAULTS)  # the active configuration (set in main)
STATUS_WORDS = {"ok", "yes", "true", "pass", "passed", "done", "valid", "success"}
EXEMPT_READER = ("statements", "references")          # sections where internal vocabulary may appear
AGENT_VOCAB = r"\b(agents?|principal[- ]investigator model|PI|owner|Claude|Fable|Opus|Sonnet|GPT|language-model agents?)\b"
BANNED = ["delve", "comprehensive", "robust", "notably", "moreover", "furthermore", "crucial", "pivotal", "landscape",
          "realm", "underscore", "leverage", "harness", "foster", "facilitate", "seamless", "holistic", "nuanced",
          "multifaceted", "intricate", "It is worth noting", "It is important to note", "In today's"]

REMEDY = {
    "A1": "delete the column; state the property once in the note if it matters",
    "A2": "move the constant value into the caption",
    "A3": "name it in words (e.g. 'Final test (R0)', 'R0 vs R2, Tier A', 'released: 97 under R0, 0 under R2')",
    "A4": "delete the caption clause; captions describe the printed table only",
    "A5": "say what the record shows, or cite a numbered supplementary item",
    "A6": "move hashes to the supplementary reproducibility table",
    "A7": "include the prompt text in the supplementary file and cite it",
    "A8": "replace the internal code by the name of the experiment",
    "A9": "pad the column to one number of decimals (0.6 -> 0.600); never round a value",
    "B1": "describe the safeguard as a design property, once",
    "B2": "delete the production meta-sentence",
    "B3": "state the order of events ('before the locked analysis ran'), not a clock duration read from the logs",
    "C1": "rebuild the subsection as protocol then outcome; define each term once",
    "C3": "keep the numbers that carry the claim; cite the table for the rest",
    "C4": "keep one home for supplementary tables; rewrite references to S-numbers",
    "C5": "fix or remove the reference",
    "D1": "use 'the author' (single-author byline)",
    "D2": "choose the accurate name and use it everywhere",
    "D3": "delete version language; use 'post-lock' or 'in this study' as true",
    "D4": "remove the dropped entity from this place",
    "E1": "insert the real value or the agreed neutral placeholder",
    "E2": "repair the brackets",
    "E3": "write YYYY-MM-DD or omit the date (never change it)",
    "E4": "repair the sentence",
    "E5": "put a blank line before the caption so it stands as its own paragraph",
    "F1": "keep a contrast only where a referee could confuse the two things; otherwise state the positive claim",
    "F2": "delete the self-instruction sentence",
    "F4": "replace the banned word",
    "H1": "anchor the paragraph in this paper's own mechanism, term or number (no new claim)",
    "H3": "vary the rhythm: one long cumulative sentence of what was done, one short sentence of what follows",
    "H6": "turn the inventory into provenance: who found it, when, and what it changed",
    "H7": "cut the restatement or let it carry one judgement not yet stated",
    "H8": "state the safeguard once, as design; drop stacked assurances",
    "H9": "write the sentence once and refer to it (e.g. 'other notes as for Table 3')",
    "G1": "one short accurate AI-use paragraph in the Statements; no agent vocabulary in the body",
    "G2": "restore the true date or omit it; dates are never altered",
    "G3": "a provenance file changed after baseline: restore it; records are never edited",
}


@dataclass
class Finding:
    id: str
    sev: str
    where: str
    excerpt: str


def load_cfg() -> dict:
    p = MS / "release_config.json"
    cfg = dict(DEFAULTS)
    if p.is_file():
        cfg.update(json.loads(p.read_text(encoding="utf-8")))
    return cfg


def clip(s: str, a: int = 0, b: int | None = None, pad: int = 60) -> str:
    b = len(s) if b is None else b
    return ("…" if a - pad > 0 else "") + s[max(0, a - pad): b + pad].strip() + ("…" if b + pad < len(s) else "")


# ---------------------------------------------------------------- document model
@dataclass
class Block:
    kind: str          # "para" | "table" | "caption" | "note" | "heading"
    section: str
    line: int
    text: str
    rows: list | None = None   # for tables: list of list of cells (row 0 = header)


def parse_md(path: Path) -> tuple[dict, list[Block]]:
    lines = path.read_text(encoding="utf-8").splitlines()
    front, i = {}, 0
    if lines and lines[0].strip() == "---":
        j = lines.index("---", 1)
        for ln in lines[1:j]:
            m = re.match(r"^(\w+):\s*\"?(.*?)\"?\s*$", ln)
            if m:
                front[m.group(1)] = m.group(2)
        i = j + 1
    blocks, section = [], "front matter"
    while i < len(lines):
        ln = lines[i]
        if ln.lstrip().startswith("```"):  # quoted verbatim material (prompts, code) is not the paper's prose
            i += 1
            while i < len(lines) and not lines[i].lstrip().startswith("```"):
                i += 1
            i += 1
            continue
        if ln.startswith("## ") or ln.startswith("# "):
            section = ln.lstrip("#").strip()
            blocks.append(Block("heading", section, i + 1, section))
        elif ln.startswith("### "):
            blocks.append(Block("heading", section, i + 1, ln[4:].strip()))
        elif ln.lstrip().startswith("|"):
            start, rows = i, []
            while i < len(lines) and lines[i].lstrip().startswith("|"):
                if not re.match(r"^\s*\|\s*:?-{2,}", lines[i]):
                    rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            blocks.append(Block("table", section, start + 1, "\n".join(lines[start:i]), rows))
            continue
        elif ln.startswith("**Table") or ln.startswith("**Supplementary Table") or ln.startswith("**Figure") or ln.startswith("![") :
            blocks.append(Block("caption", section, i + 1, ln))
        elif re.match(r"^\s*[-*] ", ln):
            blocks.append(Block("note", section, i + 1, ln))
        elif ln.strip() and not ln.strip().startswith("<!--"):
            # a Markdown paragraph may be soft-wrapped over several lines (repository README): join them
            start, parts = i, [ln]
            while (i + 1 < len(lines) and lines[i + 1].strip()
                   and not re.match(r"^\s*(#|\||[-*] |```|\*\*Table|\*\*Supplementary Table|\*\*Figure|!\[|<!--|---)", lines[i + 1])):
                i += 1
                parts.append(lines[i])
            blocks.append(Block("para", section, start + 1, re.sub(r"<!--.*?-->", "", " ".join(p.strip() for p in parts))))
        i += 1
    return front, blocks


def parse_docx(path: Path) -> list[Block]:
    z = zipfile.ZipFile(path)
    root = ET.fromstring(z.read("word/document.xml"))
    body = root.find(f"{W}body")
    out, section, n = [], "front matter", 0
    for el in body:
        n += 1
        if el.tag == f"{W}p":
            t = "".join(x.text or "" for x in el.iter(f"{W}t"))
            if not t.strip():
                continue
            style = el.find(f"{W}pPr/{W}pStyle")
            sv = style.get(f"{W}val") if style is not None else ""
            if sv.replace(" ", "").lower() in ("sourcecode", "verbatimchar", "htmlpreformatted"):
                continue  # verbatim material (frozen prompts) is not the paper's prose
            if sv.lower().startswith("heading") and sv[-1:] in "12":
                section = t.strip()
                out.append(Block("heading", section, n, t))
            elif re.match(r"^(Supplementary Table|Table|Figure) S?\d", t):
                out.append(Block("caption", section, n, t))
            else:
                out.append(Block("para", section, n, t))
        elif el.tag == f"{W}tbl":
            rows = []
            for tr in el.iter(f"{W}tr"):
                rows.append(["".join(x.text or "" for x in tc.iter(f"{W}t")).strip() for tc in tr.iter(f"{W}tc")])
            out.append(Block("table", section, n, "", rows))
    return out


def is_exempt(section: str) -> bool:
    s = section.lower()
    return any(s.startswith(x) for x in EXEMPT_READER)


def is_refs(section: str) -> bool:
    return section.lower().startswith("references")


# ---------------------------------------------------------------- checks
def check_tables(blocks: list[Block], tag: str) -> list[Finding]:
    f = []
    for k, b in enumerate(blocks):
        if b.kind != "table" or not b.rows or len(b.rows) < 4:
            continue
        cap = next((x.text for x in reversed(blocks[max(0, k - 3):k]) if x.kind == "caption"), "")
        where = f"{tag} {b.section} line {b.line} ({cap[:50]})"
        hdr, data = b.rows[0], b.rows[1:]
        for c, name in enumerate(hdr):
            vals = {r[c].strip().lower() for r in data if c < len(r)}
            if len(vals) == 1:
                v = vals.pop()
                # a status column is one whose VALUES are status words, or whose whole header is a status word;
                # "Seeds passing the check = 10" is a result, not a status column
                if v in STATUS_WORDS or re.fullmatch(r"\s*(status|ok|valid|check|checks?\s+ok|.*\bok)\s*", name, re.I):
                    f.append(Finding("A1", "FAIL", where, f"column '{name}' = '{v}' in all {len(data)} rows"))
                elif v and len(data) >= 3:
                    f.append(Finding("A2", "WARN", where, f"column '{name}' = '{v}' in all {len(data)} rows"))
        cells = " ".join(" ".join(r) for r in b.rows)
        for cell in sorted({c for r in b.rows for c in r}):
            probe = cell
            for rx in CFG["allowed_identifiers"]:
                probe = re.sub(rx, " ", probe)
            m = re.search(r"\b\w+_\w+\b|\bR\dxR\d\w*|\b\w+ ok( false| true)?$|\b(True|False)\b|->|\b[a-z]+=\S", probe)
            if m:
                f.append(Finding("A3", "FAIL", where, f"identifier in table cell: '{cell}'"))
        # A9: a numeric column prints one number of decimals (Python floats drop trailing zeros: 0.6 next to 0.799)
        for c, name in enumerate(hdr):
            nums = [r[c].strip() for r in data if c < len(r) and re.fullmatch(r"[−-]?\d+(?:\.\d+)?", r[c].strip())]
            decs = [len(x.split(".")[1]) for x in nums if "." in x]
            if decs:
                mode = max(set(decs), key=decs.count)
                short = [x for x in nums if (len(x.split(".")[1]) if "." in x else 0) < mode]
                if short:
                    f.append(Finding("A9", "WARN", where, f"column '{name}': {len(short)} cell(s) with fewer than {mode} "
                                                         f"decimals, e.g. {short[:3]}"))
        # caption promises absent content
        if cap:
            for word in ("unavailable", "not run", "n/a"):
                if word in cap.lower() and word not in cells.lower():
                    f.append(Finding("A4", "FAIL", where, f"caption mentions '{word}', no such cell in the table"))
            capR = set(re.findall(r"\bR\d\b", re.sub(r"\(.*?not run.*?\)", "", cap)))
            tabR = set(re.findall(r"\bR\d\b", cells))
            if tabR and capR - tabR:
                f.append(Finding("D4", "WARN", where, f"caption names {sorted(capR - tabR)} absent from the table"))
    # dedupe identical A3 per table
    seen, out = set(), []
    for x in f:
        key = (x.id, x.where, x.excerpt)
        if key not in seen:
            seen.add(key)
            out.append(x)
    return out


TEXT_RULES = [
    # (id, sev, regex, flags, reader_only)
    ("A3", "FAIL", r"[{\[]\s*[\"“'][A-Za-z0-9_]+[\"”']\s*:", 0, False),
    ("A3", "FAIL", r"\b\w+ (column|field)=\w+|\b[a-z]+_[A-Za-z0-9]+\b(?![./])|\b\w+==\w+|\boffset ok false\b|\bR\dxR\d\w*", 0, False),
    ("A5", "FAIL", r"\b[Dd]eviations? (file|log)\b|\bitem D\d+\b|\b[Mm]anifests?\b|\b[Ss]tage logs?\b|\bREGISTRATION\b|\b(?:in|from) the analysis output\b|\b[\w/.-]+\.(md|json|csv|yaml|parquet|py)\b", 0, True),
    ("A6", "WARN", r"\b[0-9a-f]{7,64}…", re.I, True),
    # internal arm/deviation codes and two-digit pipeline stages; "stage 1/2" of a labelling protocol is a reader term
    ("A8", "WARN", r"\b[ED]\d{1,2}\b(?![.,]\d)|\bstage[- ]\d{2}[a-z]?\b", 0, True),
    ("B1", "WARN", r"\bassert(s|ed)?\b|\brefuses? to (open|import|read)\b|\bat write time\b|\bthe (fitting|analysis) code\b|\bthe script\b", re.I, True),
    # clock durations read off run logs ("about an hour before the locked analysis"), anywhere including the Statements
    ("B3", "WARN", r"\b(?:about|roughly|some|nearly|almost|approximately)?\s*(?:an?|one|two|three|\d+)\s+(?:minutes?|hours?)\s+(?:before|after|later|earlier)\b", re.I, False),
    ("B2", "FAIL", r"every (table )?cell (was )?verified|is generated from the analysis outputs|generated from the analysis outputs|names which tier each number|Every number below names its tier|we say so rather than", re.I, False),
    ("D3", "FAIL", r"\bVersion \d+\b|\bin this version\b|\badded in this version\b|\bthis version\b", re.I, False),
    ("E1", "FAIL", r"\[[^\]]*(insert|to be|TBD|TODO|XXX|URL)[^\]]*\]|\bTBD\b|\bTODO\b|\bXXX\b|\?\?|([؀-ۿ])\1{3,}", 0, False),
    ("E3", "FAIL", r"\b20\d\d-(\d(?!\d)|\d\d-\d(?!\d))", 0, False),
    ("E4", "WARN", r"\b(\w+) \1\b|\s[,.;:](?!\d)|\.\.(?!\.)|\b(?:steps|items|roots|rows|labels|tables) (does|has|is|was) not\b", re.I, False),
    ("F2", "WARN", r"no guarantee is claimed for it|labelled as such in every table|labelled as post-lock wherever|wherever their numbers appear", re.I, False),
]
SENT_CONTRAST = re.compile(r",\s+not\s+(?!only|least|yet|just|necessarily\b)|\brather than\b|\bnot only\b|\bWe do not claim\b|\bis not an?\b", re.I)


def arabic_in_latin(t: str) -> bool:
    # a quoted Arabic example (straight, typographic or guillemet quotes, or inline code) is content, not a stray run
    return bool(re.search(r"[A-Za-z]{3,}[^\n]{0,40}[؀-ۿ]", t)) and not re.search(r"«|[\"“‘`]\s*[؀-ۿ]", t)


def check_text(blocks: list[Block], tag: str, cfg: dict, front: dict) -> list[Finding]:
    f = []
    names = re.split(r"\s+[—–-]\s+", front.get("author", ""))[0] if front else ""
    n_authors = len([a for a in re.split(r";|,(?![^()]*\))|\band\b", names) if a.strip()]) or 1
    words_by_sec, contrast_by_sec = {}, {}
    for b in blocks:
        if b.kind not in ("para", "caption", "note"):
            continue
        t, where = b.text, f"{tag} {b.section} line {b.line}"
        refs = is_refs(b.section)
        if refs:
            for m in re.finditer(TEXT_RULES[9][2], t):   # malformed dates matter in references too
                f.append(Finding("E3", "FAIL", where, clip(t, m.start(), m.end())))
            continue
        plain = re.sub(r"\]\([^)]*\)", "]", t)
        plain = re.sub(r"https?://\S+", "URL", plain)
        plain = re.sub(r"`[^`]*`", "CODE", plain)
        for rid, sev, rx, fl, reader_only in TEXT_RULES:
            if reader_only and is_exempt(b.section):
                continue
            if rid == "A3" and is_exempt(b.section):
                continue
            src = t if rid in ("A3", "E1", "A6") else plain  # hashes hide inside inline code: A6 reads the raw text
            for m in re.finditer(rx, src, fl):
                if rid == "E1" and m.group(0) in cfg["allowed_placeholders"]:
                    continue
                if rid == "A3" and any(re.fullmatch(rx, m.group(0)) for rx in cfg["allowed_identifiers"]):
                    continue
                if rid == "A5" and m.group(0) in cfg.get("domain_terms_a5", []):
                    continue        # Paper 4: "manifest" is the tool manifest of L3, a term of the study (PI ruling, 13R)
                if rid == "E4" and m.group(0).strip() in (".", ","):
                    continue
                if rid == "A8" and (m.group(0) in cfg.get("defined_codes", []) or src[max(0, m.start() - 1):m.start()] == "-"
                                    or re.match(r"\s*(encoder|model|embedding|question embedding|base|large)\b",
                                                src[m.end():m.end() + 22])):  # E5 is a model family name
                    continue
                f.append(Finding(rid, sev, where, clip(src, m.start(), m.end())))
        # an edit that removed "X is that" leaves a dangling ", and that ..." (Paper 1 §6.4, 2026-10-18)
        for sent in re.split(r"(?<=[.;])\s+", plain):
            k = sent.find(", and that ")
            # only the conjunction ("and that the X ...") dangles; "and that direction is ..." is a determiner
            opens_clause = re.match(r"(the|a|an|its|their|this|these|those|it|they|we|no|every|each|all|both)\b",
                                    sent[k + 11:])
            if k > 0 and opens_clause and not re.search(r"\bthat\b", sent[:k]):
                f.append(Finding("E4", "WARN", where, "dangling ', and that' (no earlier 'that' in the sentence): " + clip(sent, k, k + 11)))
        if arabic_in_latin(t) and b.section != "front matter":
            f.append(Finding("E1", "FAIL", where, "Arabic letters inside English text: " + clip(t, 0, 0, 80)))
        # brackets (ignore half-open intervals like [0.1, 0.2) )
        s = re.sub(r"[\[(]\s*[−-]?\d[\d.,\s−-]*[\])]", "", t)
        if s.count("(") != s.count(")") or s.count("[") != s.count("]") or re.search(r"\(\w+\(", s):
            f.append(Finding("E2", "FAIL", where, clip(t, 0, 0, 100)))
        # author count
        if n_authors == 1 and re.search(r"\b(an author|one of the authors|the authors|co-?authors?)\b", t, re.I):
            m = re.search(r"\b(an author|one of the authors|the authors|co-?authors?)\b", t, re.I)
            f.append(Finding("D1", "FAIL", where, clip(t, m.start(), m.end())))
        # agent vocabulary outside the Statements
        if not is_exempt(b.section):
            for m in re.finditer(AGENT_VOCAB, t):
                if m.group(0) in cfg["method_model_terms"] or any(m.group(0) in x for x in cfg["method_model_terms"]):
                    continue
                f.append(Finding("G1", "FAIL", where, "agent/model vocabulary in body: " + clip(t, m.start(), m.end())))
        # banned words
        for w in BANNED:
            if not is_refs(b.section) and re.search(rf"\b{re.escape(w)}\b", t, re.I):
                f.append(Finding("F4", "FAIL", where, w))
        # number density
        if b.kind == "para":
            nums = re.findall(r"(?<![\w.])[−-]?\d[\d,]*(?:\.\d+)?", t)
            cis = len(re.findall(r"\(\s*[−-]?\d[\d.]* to [−-]?\d", t)) + len(re.findall(r"\[\s*[−-]?\d[\d.]*,\s*[−-]?\d", t))
            if len(nums) > cfg["max_numbers_per_par"] or cis > 4:
                f.append(Finding("C3", "WARN", where, f"{len(nums)} numbers, {cis} intervals: " + clip(t, 0, 0, 70)))
            # contrastive endings
            hits = list(SENT_CONTRAST.finditer(t))
            words_by_sec[b.section] = words_by_sec.get(b.section, 0) + len(t.split())
            contrast_by_sec.setdefault(b.section, []).extend((b.line, clip(t, h.start(), h.end(), 45)) for h in hits)
            if len(hits) >= 2:
                f.append(Finding("F1", "WARN", where, f"{len(hits)} contrastive constructions in one paragraph"))
    for sec, hits in contrast_by_sec.items():
        w = max(words_by_sec.get(sec, 1), 1)
        rate = 1000 * len(hits) / w
        if rate > cfg["contrast_per_1000"] and not is_exempt(sec):
            f.append(Finding("F1", "WARN", f"{tag} {sec}", f"{len(hits)} contrastive constructions in {w} words "
                             f"({rate:.1f}/1000 > {cfg['contrast_per_1000']}): " +
                             " | ".join(f"l{l}: {x}" for l, x in hits[:6])))
    # synonym groups
    alltext = re.sub(r"\S*https?://\S+|\b[\w.-]+\.(com|org|io)/\S*", " ",
                     "\n".join(b.text for b in blocks if b.kind in ("para", "caption", "note")))
    for grp in cfg["synonym_groups"]:
        present = [g for g in grp if re.search(rf"\b{re.escape(g)}\b", alltext, re.I)]
        if len(present) > 1:
            f.append(Finding("D2", "FAIL", tag, f"one entity under several names: {present}"))
    # front matter version line
    if cfg["first_submission"] and re.search(r"Version \d", front.get("date", "")):
        f.append(Finding("D3", "FAIL", f"{tag} front matter", f"date line: {front['date']}"))
    return f


def check_structure(blocks: list[Block], tag: str) -> list[Finding]:
    """C1: within a ### subsection, outcome paragraphs (past tense) followed by a protocol paragraph (present tense)
    that re-introduces terms already used."""
    f, sub, paras = [], None, []

    def flush():
        if len(paras) >= 2:
            def tense(t):
                past = len(re.findall(r"\b(was|were|had|did|produced|returned|parsed|drew|dropped|covered|needed)\b", t))
                pres = len(re.findall(r"\b(is|are|uses?|consists?|compares?|requests?|counts?|asks?|covers?)\b", t))
                return past, pres
            last = paras[-1]
            lp, lr = tense(last.text)
            ep = sum(tense(p.text)[0] for p in paras[:-1])
            er = sum(tense(p.text)[1] for p in paras[:-1])
            # a protocol paragraph defines: it says what something consists of, how it is assigned, used, parsed
            defs = len(re.findall(r"\b(consists? of|is defined|are defined|are assigned|is assigned|are linked|is linked|"
                                  r"uses one|is greedy|are parsed|is parsed|are cached|is cached|are used|is used|"
                                  r"compares|requests|asks for|come from|comes from|is the containment|is the presence)\b",
                                  last.text))
            if lr > lp * 1.5 and ep > er and defs >= 2:
                f.append(Finding("C1", "WARN", f"{tag} {sub} (line {paras[0].line}-{last.line})",
                                 "closing paragraph is present-tense protocol after past-tense outcome paragraphs: "
                                 + clip(last.text, 0, 0, 70)))
    for b in blocks:
        if b.kind == "heading":
            flush()
            sub, paras = b.text, []
        elif b.kind == "para":
            paras.append(b)
    flush()
    return f


def check_references_exist(blocks: list[Block], tag: str, supp_tables: set[str]) -> list[Finding]:
    f = []
    caps = {re.match(r"\*\*(Table|Figure) ([\w]+)", b.text).group(2) for b in blocks
            if b.kind == "caption" and re.match(r"\*\*(Table|Figure) ([\w]+)", b.text)}
    has_appendix = any(b.kind == "heading" and b.text.lower().startswith("appendix") for b in blocks)
    for b in blocks:
        if b.kind != "para" or is_refs(b.section):
            continue
        if re.search(r"\bAppendix [A-Z]\b", b.text) and not has_appendix:
            f.append(Finding("C5", "WARN", f"{tag} {b.section} line {b.line}", "refers to an appendix that the build does not contain"))
        for m in re.finditer(r"(?<!Supplementary )\bTables? (S?\d+[ab]?)\b", b.text):
            t = m.group(1)
            if not t.startswith("S") and t not in caps and not any(c.startswith(t) for c in caps):
                f.append(Finding("C5", "WARN", f"{tag} {b.section} line {b.line}", f"Table {t} has no caption in the build"))
            if t.startswith("S") and supp_tables and t not in supp_tables:
                f.append(Finding("C5", "WARN", f"{tag} {b.section} line {b.line}", f"Table {t} not in the supplementary file"))
    return f


def check_duplication(md_blocks: list[Block], supp: list[Block] | None, cfg: dict) -> list[Finding]:
    if supp is None:
        return []
    appendix_caps = [b for b in md_blocks if b.kind == "caption" and b.section.lower().startswith("appendix")]
    supp_caps = [b for b in supp if b.kind == "caption"]
    if appendix_caps and supp_caps:
        return [Finding("C4", "FAIL", "main + supplementary",
                        f"{len(appendix_caps)} appendix captions in the main text and {len(supp_caps)} in the "
                        f"supplementary file (home configured: {cfg['supplementary_home']})")]
    return []


def check_disclosure(blocks: list[Block], cfg: dict, tag: str) -> list[Finding]:
    st = [b for b in blocks if b.section.lower().startswith("statements") and b.kind == "para"]
    disc = [b for b in st if re.search(r"\b(AI|language model|generative|Claude|LLM)\b", b.text) and
            re.search(r"^\**\s*(Use of|AI|Generative|Declaration)", b.text)]
    if not disc:
        return [Finding("G1", "FAIL", f"{tag} Statements", "no AI-use disclosure paragraph in the Statements")]
    n = len(disc[0].text.split())
    if n > cfg["disclosure_max_words"]:
        return [Finding("G1", "FAIL", f"{tag} Statements line {disc[0].line}",
                        f"disclosure has {n} words > {cfg['disclosure_max_words']} (owner rule: one short paragraph)")]
    return []


GENERIC_SECTIONS_SKIP = ("references", "tables and figures", "appendix", "supplementary", "front matter")


def check_genericity(blocks: list[Block], cfg: dict, tag: str) -> list[Finding]:
    """Family H (added 2026-10-18 from the Paper 1 AI-writing report): prose that reads as generic. Evidence from that
    report: flagged passages carried none of the paper's own terms, had an even mid-length rhythm, and clustered in
    inventories, wrap-ups and stacked assurances; dense result prose was not flagged. Severity INFO by default (listed,
    never blocking); WARN when the paper's config sets genericity_enforce = true."""
    sev = "WARN" if cfg.get("genericity_enforce") else "INFO"
    terms = [t.lower() for t in cfg.get("distinctive_terms", [])]
    f, seen = [], {}
    split = lambda t: [s for s in re.split(r"(?<=[.?!])\s+(?=[A-Z(“\"])", t) if s.strip()]
    for b in blocks:
        if b.kind not in ("para", "note", "caption"):
            continue
        sec = b.section.lower()
        plain = re.sub(r"`[^`]*`|\{\{num:[^}]+\}\}", " 0.5 ", b.text)
        for s in split(plain):  # H9 input: every sentence of 12+ words, wherever it sits
            if len(s.split()) >= 12:
                seen.setdefault(re.sub(r"\s+", " ", s.strip().lstrip("- ")), []).append(f"{b.section} line {b.line}")
        if b.kind != "para" or any(sec.startswith(x) for x in GENERIC_SECTIONS_SKIP):
            continue
        where = f"{tag} {b.section} line {b.line}"
        words = plain.split()
        sents = split(plain)
        lens = [len(s.split()) for s in sents]
        # H1: a paragraph of 80+ words with none of the paper's own terms
        if terms and len(words) >= 80 and not any(re.search(rf"\b{re.escape(t)}", plain, re.I) for t in terms):
            f.append(Finding("H1", sev, where, "no paper-specific term in " + str(len(words)) + " words: " + clip(plain, 0, 0, 70)))
        # H3: even rhythm in a paragraph of 4+ sentences
        if len(lens) >= 4:
            mean = sum(lens) / len(lens)
            cv = (sum((x - mean) ** 2 for x in lens) / len(lens)) ** 0.5 / mean if mean else 0
            band = sum(20 <= x <= 49 for x in lens) / len(lens)
            if cv < 0.35 or (band >= 0.8 and max(lens) < 45):
                f.append(Finding("H3", sev, where, f"even rhythm (sentence lengths {lens}, CV {cv:.2f}): " + clip(plain, 0, 0, 50)))
        for s in sents:
            # H6: enumerating inventory opener; H7: wrap-up restatement
            if re.match(r"(Two|Three|Four|Five|Several)( [a-z-]+){1,4} (were|are|was|is|contributed|underpin|apply|remain)\b", s):
                f.append(Finding("H6", sev, where, "inventory opener: " + s[:110]))
            if re.match(r"(In short|In sum|Taken together|Overall|To summari[sz]e|The (practical|scientific|main) conclusion is)\b", s):
                f.append(Finding("H7", sev, where, "wrap-up restatement: " + s[:110]))
        # H8: stacked assurances
        neg = re.findall(r"\b(never|none|nothing|no (?:item|batch|fitting|decision|other))\b", plain, re.I)
        if len(neg) >= 3:
            f.append(Finding("H8", sev, where, f"{len(neg)} assurance negatives ({', '.join(neg)}): " + clip(plain, 0, 0, 50)))
    # H9: the same 12+-word sentence in two places (main text and appendix notes, two sections)
    for s, locs in seen.items():
        if len(locs) >= 2:
            f.append(Finding("H9", sev, f"{tag} {locs[0]} (+{len(locs) - 1})", "duplicated sentence: " + s[:110]))
    return f


def provenance_paths(cfg: dict) -> list[Path]:
    out, skip = [], set()
    for g in cfg["provenance_files"]:
        out += [Path(p) for p in glob.glob(str(ROOT / g), recursive=True) if Path(p).is_file()]
    for g in cfg.get("provenance_exclude", []):  # files that tooling rewrites by design (test build logs)
        skip |= {Path(p) for p in glob.glob(str(ROOT / g), recursive=True)}
    return sorted(set(out) - skip)


def check_dates(blocks: list[Block], cfg: dict, tag: str) -> list[Finding]:
    paths = provenance_paths(cfg)
    corpus = ""
    for p in paths:
        try:
            corpus += p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            pass
    f = []
    for b in blocks:
        for m in re.finditer(r"\b20\d\d-\d\d-\d\d\b", b.text):
            if m.group(0) not in corpus:
                f.append(Finding("G2", "FAIL", f"{tag} {b.section} line {b.line}",
                                 f"date {m.group(0)} occurs in no provenance file: " + clip(b.text, m.start(), m.end())))
    return f


def check_baseline(cfg: dict, rebaseline: bool) -> tuple[list[Finding], str]:
    base = MS / "release_baseline.json"
    cur = {str(p.relative_to(ROOT)).replace("\\", "/"): hashlib.sha256(p.read_bytes()).hexdigest() for p in provenance_paths(cfg)}
    if rebaseline or not base.is_file():
        base.write_text(json.dumps(cur, indent=1, sort_keys=True), encoding="utf-8")
        return [], f"provenance baseline written ({len(cur)} files)"
    old = json.loads(base.read_text(encoding="utf-8"))
    f = [Finding("G3", "FAIL", k, "changed since baseline") for k, h in old.items() if k in cur and cur[k] != h]
    f += [Finding("G3", "FAIL", k, "missing since baseline") for k in old if k not in cur]
    return f, f"provenance baseline: {len(old)} files compared"


def docx_divergence(md_blocks: list[Block], dx: list[Block], front: dict | None = None) -> list[str]:
    def norm(s: str) -> str:  # compare words only: markup, quotes, dashes and spacing differ between Markdown and DOCX
        s = s.translate(str.maketrans({"“": '"', "”": '"', "‘": "'", "’": "'", "–": "-", "—": "-", " ": " "}))
        s = re.sub(r"^\s*[-*] ", "", s)  # list markers
        s = re.sub(r"\]\([^)]*\)|[`*_\[\]!]", "", s)
        return re.sub(r"\s+", " ", s).strip()
    md = {norm(b.text) for b in md_blocks if b.kind in ("para", "caption", "note", "heading")}
    for v in (front or {}).values():  # title, author and affiliation lines
        md |= {norm(x) for x in re.split(r"\s+[—–-]\s+", v)}
    md |= {re.sub(r"^\d+(\.\d+)*\s+", "", x) for x in md}  # numbered headings
    out = []
    for b in dx:
        if b.kind in ("para", "caption") and norm(b.text) not in md and len(b.text) > 20:
            out.append(f"{b.section} ¶{b.line}: {b.text[:160]}")
    return out


# ---------------------------------------------------------------- report
def load_rulings() -> list[dict]:
    p = MS / "release_rulings.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else []


def ruled(fd: Finding, rulings: list[dict]) -> dict | None:
    for r in rulings:
        # optional where_match: the ruling covers only findings whose location contains it (a section name), so a
        # generic excerpt such as "2 contrastive constructions in one paragraph" cannot cover every section at once
        if r.get("where_match") and r["where_match"] not in fd.where:
            continue
        if r.get("id") == fd.id and r.get("excerpt", "\0")[:40] in fd.excerpt and r.get("ruling") == "allow":
            return r
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--md", default=None)
    ap.add_argument("--docx", default=None, help="an owner-edited DOCX to check and diff against the Markdown")
    ap.add_argument("--supp", default=None, help="the supplementary DOCX (duplication and S-number checks)")
    ap.add_argument("--out", default=str(MS / "release_report.md"))
    ap.add_argument("--rebaseline", action="store_true")
    ap.add_argument("--extra", nargs="*", action="extend", default=[],
                    help="public text that ships with the paper (repository README, CITATION.cff): version language, "
                         "placeholders, broken brackets, malformed dates, production meta-sentences")
    a = ap.parse_args(argv)
    cfg = load_cfg()
    CFG.update(cfg)
    md_path = Path(a.md) if a.md else next(p for p in sorted(MS.glob("paper*.md")) if "anonym" not in p.name and "peerj" not in p.name)
    front, blocks = parse_md(md_path)
    supp = parse_docx(Path(a.supp)) if a.supp else None
    supp_tables = {re.match(r"Table (S\d+)", b.text).group(1) for b in (supp or []) if b.kind == "caption" and re.match(r"Table (S\d+)", b.text)}

    findings = []
    findings += check_tables(blocks, "md")
    findings += check_text(blocks, "md", cfg, front)
    findings += check_structure(blocks, "md")
    findings += check_references_exist(blocks, "md", supp_tables)
    # duplication is judged on the file that ships: the DOCX when one is given (the full Markdown keeps its appendix)
    findings += check_duplication(parse_docx(Path(a.docx)) if a.docx else blocks, supp, cfg)
    findings += check_disclosure(blocks, cfg, "md")
    findings += check_dates(blocks, cfg, "md")
    gfind, gmsg = check_baseline(cfg, a.rebaseline)
    findings += gfind
    diverg = []
    if a.docx:
        dx = parse_docx(Path(a.docx))
        findings += check_tables(dx, "docx")
        findings += [x for x in check_text(dx, "docx", cfg, {}) if x.id in ("E1", "E2", "E3", "E4", "D3", "B2", "A3")]
        findings += check_dates(dx, cfg, "docx")
        diverg = docx_divergence(blocks, dx, front)
    for ex in a.extra:
        pe = Path(ex)
        if pe.is_file():
            _, eb = parse_md(pe)
            findings += [x for x in check_text(eb, f"extra:{pe.name}", cfg, {}) if x.id in ("D3", "E1", "E2", "E3", "B2")]
    if supp:
        findings += check_tables(supp, "supp")
        findings += [x for x in check_text(supp, "supp", cfg, {}) if x.id in ("E1", "E2", "E3", "B2", "A3", "A5", "A8", "D3")]

    # E5: a caption glued to the line above it (no blank line) becomes part of the previous list item or paragraph in
    # the DOCX/PDF (Paper 1, 2026-10-18: "Other notes as for Table 2." swallowed the caption of Table S2)
    md_lines = md_path.read_text(encoding="utf-8").splitlines()
    for i in range(1, len(md_lines)):
        if re.match(r"\*\*(Supplementary Table|Table|Figure) S?\d", md_lines[i]) and md_lines[i - 1].strip() and not md_lines[i - 1].startswith("|"):
            findings.append(Finding("E5", "FAIL", f"md line {i + 1}", "caption glued to the line above: "
                                    + md_lines[i - 1][:60] + " ⏎ " + md_lines[i][:60]))
    if a.docx or a.supp:
        for label, path in (("docx", a.docx), ("supp", a.supp)):
            if not path:
                continue
            for b in parse_docx(Path(path)):
                m = re.search(r"\S\s*(?<!\()\b(Table S?\d+[a-z]?(?: \([^)]*\))?\. [A-Z])", b.text)
                if b.kind == "para" and m and re.match(r"(Other notes|- )", b.text):
                    findings.append(Finding("E5", "FAIL", f"{label} {b.section} ¶{b.line}", "caption inside a note: " + b.text[:110]))
    findings += check_genericity(blocks, cfg, "md")
    rulings = load_rulings()
    info_f = [x for x in findings if x.sev == "INFO"]          # family H in its default mode: reported, never blocking
    open_f = [x for x in findings if x.sev != "INFO" and not (x.sev == "WARN" and ruled(x, rulings))]
    n_fail = sum(x.sev == "FAIL" for x in open_f)
    n_warn = sum(x.sev == "WARN" for x in open_f)
    n_ruled = sum(x.sev == "WARN" for x in findings) - n_warn

    fam = {}
    for x in open_f:
        fam.setdefault(x.id, []).append(x)
    rep = [f"# Release report ({md_path.name})", "",
           f"FAIL {n_fail} · WARN unruled {n_warn} · WARN ruled-allowed {n_ruled} · {gmsg}", "",
           "Checks are defined in `researchers/skills/release-editing.md`. FAIL blocks the build; every WARN needs a fix "
           "or a ruling in `manuscript/release_rulings.json`.", "",
           "| id | severity | count | remedy |", "|---|---|---:|---|"]
    for k in sorted(fam):
        rep.append(f"| {k} | {fam[k][0].sev} | {len(fam[k])} | {REMEDY.get(k, '')} |")
    for k in sorted(fam):
        rep += ["", f"## {k} ({fam[k][0].sev})", ""]
        for x in fam[k]:
            rep.append(f"- **{x.where}**: {x.excerpt}")
    if info_f:
        rep += ["", f"## Information: generic prose (family H, {len(info_f)} items; does not block)",
                "Passages a reader, a referee or an AI-writing detector is likely to read as generic: no term specific to "
                "this paper, even sentence rhythm, inventory or wrap-up sentences, stacked assurances, duplicated sentences. "
                "The release editor reads each one and makes it more specific where that is possible without a new claim "
                "(skills/release-editing.md, family H).", ""]
        for x in info_f:
            rep.append(f"- **{x.id} {x.where}**: {x.excerpt}")
    if a.docx:
        rep += ["", f"## DOCX paragraphs that differ from the Markdown source ({len(diverg)})",
                "Each is classified adopt / adopt-with-fix / decline and back-ported to the section files.", ""]
        rep += [f"- {d}" for d in diverg]
    Path(a.out).write_text("\n".join(rep) + "\n", encoding="utf-8")
    print(f"[13R] FAIL={n_fail} WARN_unruled={n_warn} WARN_ruled={n_ruled} INFO={len(info_f)}; report: {a.out}")
    for k in sorted(fam):
        print(f"  {k:3} {fam[k][0].sev:4} {len(fam[k]):4}  {REMEDY.get(k, '')}")
    return 1 if (n_fail or n_warn) else 0


if __name__ == "__main__":
    raise SystemExit(main())
