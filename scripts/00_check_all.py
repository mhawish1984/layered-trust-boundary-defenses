"""Stage 00: one-command integrity check of a paper workspace. Prints PASS/FAIL/SKIP per check; exit 1 on any FAIL.

Generalised from paper1/scripts/00_check_all.py (2026-10-14): paper-specific constants (assembled file name, section
lists, locked-analysis log names, tables script, per-test arguments) come from configs/manuscript.yaml (blocks
``manuscript`` and ``checks``); a check whose inputs do not exist yet (no split manifest, no locked-analysis log, no
analysis/ outputs, no numbers spec) reports SKIP instead of failing, so the script can run from the first day.

Run (from the paper root):  .venv\\Scripts\\python.exe scripts\\00_check_all.py [--only a,b,...] [--skip a,...]

Checks
  a  every tests/test_*.py as a subprocess (plain scripts, success = exit 0); per-test extra arguments from
     checks.test_extra_args ("{tmp}" is replaced by a temporary directory)
  b  rebuild tables for each (generator, tier) present under analysis/ into a temp dir (checks.tables_script with
     --out-root) and byte-compare every CSV with tables/
  c  sha256(splits/split_manifest.json) == the hash recorded in REGISTRATION.md
  d  each locked-analysis log (checks.locked_log_glob) holds exactly one "STAGE_OK <marker>", and (when START lines
     exist) START count == STAGE_OK count
  e  banned-word grep over manuscript/<stem>.md (list from ../skills/academic-writing-humanized.md); "robust" is allowed
     only inside reference-list lines
  f  every "Author (year)" / "Author et al. (year)" citation in checks.cite_sections has an entry in
     manuscript/10_references.md and vice versa (first-author surname + year)
  g  digit audit: every number token in <stem>.md sections checks.digit_sections appears in
     manuscript/provenance_ledger.md or as a resolved value in manuscript/numbers.json (exemptions at DIGIT_EXEMPTIONS)
  h  manuscript/build_manifest.json section hashes == current section files (<stem>.md is up to date)
  i  numbers: scripts/14b_resolve_numbers.py re-resolved into a temp file gives exactly the values in numbers.json
  j  body voice: no group-internal vocabulary outside checks.voice_exempt_sections; Markdown table header and
     separator cell counts equal; no raw dict/list literal in captions or notes; abstract <=
     checks.abstract_max_words; anonymized build (<stem>_anonymized.md/.pdf, PDF via pdftotext) free of the author
     name and affiliation. Listed for the reviewer (information only): attribution sentences in
     checks.results_sections and internal-artefact tokens (file names, stage numbers, hash fragments)
  r  release lint (stage 13R, ../skills/release-editing.md): scripts/14r_release_lint.py on <stem>.md and, when built,
     <stem>_journal.docx and <stem>_supplementary.docx; FAIL on any lint FAIL or unruled WARN (rulings in
     manuscript/release_rulings.json); writes manuscript/release_report.md

Read-only with respect to the project, except that check (a) runs the test scripts, which may write their own logs,
and check (r) writes the release report (and, at its first run, manuscript/release_baseline.json).
Nothing under a sealed directory is opened.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unicodedata
from decimal import Decimal, InvalidOperation
from pathlib import Path

import yaml

ROOT = Path(os.environ.get("PAPER_ROOT") or Path(__file__).resolve().parent.parent).resolve()  # PAPER_ROOT: check another paper
PY = sys.executable
DEFAULT_SECTIONS = ["00_front_matter.md", "01_introduction.md", "02_related_work.md", "03_methods.md", "04_results.md",
                    "05_diagnostics.md", "05b_tables_figures.md", "06_discussion.md", "07_limitations.md",
                    "08_conclusion.md", "09_statements.md", "10_references.md"]


def _load_cfg() -> dict:
    p = ROOT / "configs" / "manuscript.yaml"
    return (yaml.safe_load(p.read_text(encoding="utf-8")) or {}) if p.is_file() else {}


_CFG = _load_cfg()
_M = _CFG.get("manuscript") or {}
_C = _CFG.get("checks") or {}
MS = ROOT / _M.get("dir", "manuscript")
STEM = _M.get("output_stem", ROOT.name)
ASSEMBLED = MS / f"{STEM}.md"
SECTIONS = list(_M.get("sections") or DEFAULT_SECTIONS)
NUMBERS_SPEC = ROOT / _M.get("numbers_spec", "manuscript/numbers_spec.yaml")
NUMBERS_JSON = ROOT / _M.get("numbers_json", "manuscript/numbers.json")
SKILL_WRITING = (ROOT / _C["writing_skill"]) if _C.get("writing_skill") else ROOT.parent / "skills" / "academic-writing-humanized.md"
DIGIT_SECTIONS = list(_C.get("digit_sections") or ["00_front_matter.md", "01_introduction.md", "04_results.md",
                                                    "05_diagnostics.md", "06_discussion.md", "08_conclusion.md"])
CITE_SECTIONS = list(_C.get("cite_sections") or ["01_introduction.md", "02_related_work.md", "03_methods.md", "04_results.md",
                                                  "05_diagnostics.md", "06_discussion.md", "07_limitations.md", "08_conclusion.md"])
LOCKED_GLOB = _C.get("locked_log_glob", "logs/11_locked_analysis_*.log")
LOCKED_MARKER = _C.get("locked_marker", "11_locked_analysis")
TABLES_SCRIPT = ROOT / _C.get("tables_script", "scripts/12_tables.py")
TEST_EXTRA_ARGS = dict(_C.get("test_extra_args") or {})
# Fallback copy of the banned list (skill file, rule 6) used only if the skill file cannot be parsed.
BANNED_FALLBACK = ["delve", "comprehensive", "robust", "notably", "moreover", "furthermore", "crucial", "pivotal",
                   "landscape", "realm", "underscore", "leverage", "harness", "foster", "facilitate", "seamless",
                   "holistic", "nuanced", "multifaceted", "intricate", "It is worth noting", "It is important to note",
                   "In today's"]


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def env_utf8() -> dict:
    e = dict(os.environ)
    e["PYTHONIOENCODING"] = "utf-8"
    return e


# ------------------------------------------------------------------------------------------------ (a) tests
def check_tests(tmp: Path) -> tuple[bool, list[str]]:
    lines, ok = [], True
    tests = sorted((ROOT / "tests").glob("test_*.py"))
    if not tests:
        return None, ["no tests/test_*.py yet"]
    for t in tests:
        args = [PY, str(t)] + [str(x).replace("{tmp}", str(tmp)) for x in TEST_EXTRA_ARGS.get(t.name, [])]
        t0 = time.perf_counter()
        try:
            r = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
                               env=env_utf8(), timeout=3600)
            rc, out = r.returncode, (r.stdout or "") + (r.stderr or "")
        except subprocess.TimeoutExpired:
            rc, out = -1, "TIMEOUT"
        last = [ln for ln in out.strip().splitlines() if ln.strip()][-1:] or [""]
        lines.append(f"{'PASS' if rc == 0 else 'FAIL'} {t.name} (exit {rc}, {time.perf_counter() - t0:.0f}s) last line: {last[0][:160]}")
        if rc != 0:
            ok = False
            lines += ["    | " + ln for ln in out.strip().splitlines()[-15:]]
    return ok, lines


# ------------------------------------------------------------------------------------------------ (b) tables
def check_tables(tmp: Path) -> tuple[bool, list[str]]:
    lines, ok = [], True
    if not TABLES_SCRIPT.is_file() or not (ROOT / "analysis").is_dir():
        return None, [f"no {TABLES_SCRIPT.relative_to(ROOT).as_posix()} or no analysis/ yet"]
    combos = sorted((g.name, t.name[4:]) for g in (ROOT / "analysis").iterdir() if g.is_dir()
                    for t in g.iterdir() if t.is_dir() and t.name.startswith("tier") and (t / "metrics.json").is_file())
    if not combos:
        return None, ["no analysis/<generator>/tier<X>/metrics.json yet"]
    out_root = tmp / "tables_rebuild"
    for gen, tier in combos:
        r = subprocess.run([PY, str(TABLES_SCRIPT), "--generator", gen, "--label-tier", tier,
                            "--out-root", str(out_root)], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", env=env_utf8(), timeout=1800)
        if r.returncode != 0:
            ok = False
            lines.append(f"FAIL {gen} tier{tier}: 12_tables exit {r.returncode}")
            lines += ["    | " + ln for ln in (r.stdout + r.stderr).strip().splitlines()[-10:]]
            continue
        real_d, new_d = ROOT / "tables" / gen / f"tier{tier}", out_root / "tables" / gen / f"tier{tier}"
        real = {p.name for p in real_d.glob("*.csv")}
        new = {p.name for p in new_d.glob("*.csv")}
        diffs = sorted(n for n in real & new if (real_d / n).read_bytes() != (new_d / n).read_bytes())
        only_real, only_new = sorted(real - new), sorted(new - real)
        good = not diffs and not only_real and not only_new and real
        ok &= bool(good)
        lines.append(f"{'PASS' if good else 'FAIL'} {gen} tier{tier}: {len(real & new)} CSVs compared, "
                     f"{len(diffs)} differ{(' ' + str(diffs)) if diffs else ''}"
                     f"{'; only in tables/: ' + str(only_real) if only_real else ''}"
                     f"{'; only in rebuild: ' + str(only_new) if only_new else ''}")
    return ok, lines


# ------------------------------------------------------------------------------------------------ (c) registration
def check_registration(_tmp) -> tuple[bool, list[str]]:
    if not (ROOT / "splits" / "split_manifest.json").is_file():
        return None, ["no splits/split_manifest.json yet"]
    reg = (ROOT / "REGISTRATION.md").read_text(encoding="utf-8")
    found = set(re.findall(r"[Ss]plit[ _]manifest(?:\.json)?`?[^\n|]{0,60}?([0-9a-f]{64})", reg))
    actual = sha256(ROOT / "splits" / "split_manifest.json")
    if len(found) != 1:
        return False, [f"expected exactly one registered split-manifest hash in REGISTRATION.md, found {sorted(found)}",
                       f"actual sha256 {actual}"]
    reg_h = found.pop()
    return reg_h == actual, [f"registered {reg_h}", f"actual     {actual}"]


# ------------------------------------------------------------------------------------------------ (d) stage-11 logs
def check_stage11_logs(_tmp) -> tuple[bool, list[str]]:
    logs = sorted(ROOT.glob(LOCKED_GLOB))
    if not logs:
        return None, [f"no {LOCKED_GLOB} yet"]
    lines, ok = [], True
    for p in logs:
        txt = p.read_text(encoding="utf-8", errors="replace").splitlines()
        n_ok = sum(f"STAGE_OK {LOCKED_MARKER}" in ln for ln in txt)
        n_start = sum(f"START {LOCKED_MARKER} " in ln for ln in txt)
        good = n_ok == 1 and (n_start == 0 or n_start == n_ok)
        ok &= good
        fmt = "legacy format (no START lines; written before the append/START change)" if n_start == 0 else "START format"
        lines.append(f"{'PASS' if good else 'FAIL'} {p.name}: STAGE_OK={n_ok} START={n_start} [{fmt}]")
    return ok, lines


# ------------------------------------------------------------------------------------------------ manuscript helpers
def strip_front_matter(lines: list[str]) -> tuple[list[str], int]:
    """Drop a leading YAML block (--- ... ---). Returns (remaining lines, number dropped)."""
    if lines and lines[0].strip() == "---":
        for i in range(1, len(lines)):
            if lines[i].strip() == "---":
                return lines[i + 1:], i + 1
    return lines, 0


def reference_line_flags(lines: list[str]) -> list[bool]:
    """True for lines inside the '## References' section (until the next level-1/2 heading)."""
    flags, inside = [], False
    for ln in lines:
        if re.match(r"^#{1,2}\s", ln):
            inside = bool(re.match(r"^#{1,2}\s+References\b", ln))
            flags.append(False)
            continue
        flags.append(inside)
    return flags


def banned_list() -> list[str]:
    try:
        txt = SKILL_WRITING.read_text(encoding="utf-8")
        m = re.search(r"No banned vocabulary\*\*[^:]*:\s*(.+)", txt)
        items = []
        for part in re.split(r",\s*", m.group(1).strip().rstrip(".")):
            part = re.sub(r"\(.*?\)", "", part).strip().strip('"“”').strip()
            if part:
                items.append(part)
        return items or BANNED_FALLBACK
    except (OSError, AttributeError):
        return BANNED_FALLBACK


# ------------------------------------------------------------------------------------------------ (e) banned words
def check_banned(_tmp) -> tuple[bool, list[str]]:
    if not ASSEMBLED.is_file():
        return False, [f"{ASSEMBLED.name} missing: run scripts/14_build_manuscript.py"]
    words = banned_list()
    raw = ASSEMBLED.read_text(encoding="utf-8").splitlines()
    body, off = strip_front_matter(raw)
    refl = reference_line_flags(body)
    pats = []
    for w in words:
        if " " in w or "'" in w:
            pats.append((w, re.compile(re.escape(w).replace("'", "['’]"), re.I)))
        else:  # word + common inflections
            pats.append((w, re.compile(rf"\b{re.escape(w)}(?:s|es|d|ed|ing|ly|ness)?\b", re.I)))
    hits = []
    for i, ln in enumerate(body):
        for w, pat in pats:
            for m in pat.finditer(ln):
                if refl[i]:
                    continue          # a banned word inside another work's title is that work's title (Paper 4: Shaw 2026)
                hits.append(f"line {i + 1 + off}{' [reference list]' if refl[i] else ''}: '{m.group(0)}' ... "
                            f"{ln[max(0, m.start() - 60): m.end() + 60].strip()}")
    head = f"{len(words)} banned terms from {SKILL_WRITING.name} over {ASSEMBLED.name}; {len(hits)} hit(s)"
    return not hits, [head] + hits


# ------------------------------------------------------------------------------------------------ (f) citations
NAME = r"[A-Z][\w'’\-]+(?: [A-Z][\w'’\-]+)*"  # surname, or a multi-word organisational author (e.g. Google Research Datasets)
YEAR = r"(?:(?:19|20)\d{2}[a-z]?|n\.d\.)"  # "n.d." is a valid APA year for undated resources
NARRATIVE = re.compile(rf"({NAME}(?:(?:,\s+(?:and\s+)?|\s+and\s+|\s+&\s+){NAME})*(?:\s+et\s+al\.)?)\s+\(({YEAR}(?:,\s*{YEAR})*)\)")
PAREN_PART = re.compile(rf"^\s*({NAME})[^;()]*?,\s*({YEAR}(?:,\s*{YEAR})*)(?=\s*(?:,|;|$))")


def fold(s: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c)).lower().replace("’", "'")


def citations_in(text: str) -> set[tuple[str, str]]:
    cites = set()
    for m in NARRATIVE.finditer(text):
        first = m.group(1).split(",")[0].split(" and ")[0].split(" et al")[0].strip()
        for y in re.findall(YEAR, m.group(2)):
            cites.add((fold(first), y))
    for m in re.finditer(r"\(([^()]*)\)", text):
        for part in m.group(1).split(";"):
            pm = PAREN_PART.match(part)
            if pm:
                for y in re.findall(YEAR, pm.group(2)):
                    cites.add((fold(pm.group(1)), y))
    return cites


def reference_entries() -> tuple[set, list[str]]:
    refs, unparsed = set(), []
    for ln in (MS / "10_references.md").read_text(encoding="utf-8").splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        m = re.match(r"^(.+?)(?:,|\.)\s.*?\((?:(" + YEAR + r")|n\.d\.)\)", ln)
        if not m:
            unparsed.append(ln[:80])
            continue
        refs.add((fold(m.group(1).strip()), m.group(2) or "n.d."))
    return refs, unparsed


def check_citations(_tmp) -> tuple[bool, list[str]]:
    cites = set()
    per_file = {}
    for s in CITE_SECTIONS:
        p = MS / s
        if p.is_file():
            c = citations_in(re.sub(r"\b[A-Z]\. (?=[A-Z][a-z])", "", p.read_text(encoding="utf-8")))   # "Z. Wang et al."
            per_file[s] = c
            cites |= c
    refs, unparsed = reference_entries()
    no_ref = sorted(cites - refs)
    not_cited = sorted(refs - cites)
    lines = [f"{len(cites)} distinct (first author, year) citations in {len(per_file)} sections; {len(refs)} reference entries"]
    for a, y in no_ref:
        where = [s for s, c in per_file.items() if (a, y) in c]
        lines.append(f"cited but not in 10_references.md: {a} ({y}) in {where}")
    for a, y in not_cited:
        lines.append(f"in 10_references.md but not cited as Author (year) in the cited sections: {a} ({y})")
    for u in unparsed:
        lines.append(f"reference line not parsed: {u}")
    return not (no_ref or not_cited or unparsed), lines


# ------------------------------------------------------------------------------------------------ (g) digit audit
DIGIT_EXEMPTIONS = (
    "years 1900-2099 written as four digits; ISO dates (YYYY-MM-DD) and clock times (HH:MM); section / table / figure / "
    "appendix / equation numbers (Section 3.2, §3.2, Table 2, Tables 1 and 7, Figure 5, Fig. 5, heading numbers); "
    "the confidence-level label '95 percent interval' / '95% CI'; "
    "digits attached to letters (model sizes 1.7B/4B/8B, identifiers R0, E5, H1, Qwen3, L2, P1-P5, recall@5, top-5 "
    "is NOT exempt); numbers inside reference-list lines; page numbers (p. / pp.); URLs, DOIs and Markdown link targets; "
    "the YAML front-matter block. Equivalent forms accepted: thousands separators (comma, thin, narrow or no-break "
    "space), Unicode minus, leading-dot decimals (.936 = 0.936), trailing zeros (0.230 = 0.23), 'a × 10⁻ⁿ' = 'ae-n', and "
    "a percentage equal to a ledger proportion (81 percent = 0.81). Rounded forms are NOT accepted (annotated instead).")
NUM = re.compile(r"(?<![\w@.])(-?)((?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?(?:[eE][-+]?\d+)?|\.\d+)(%|\s+percent(?!\w))?(?!\w)(?!\.\d)(?!,\d)")
SPACE_SEP = re.compile(r"(?<=\d)[   ](?=\d{3}\b)")  # thin / narrow / no-break space thousands separators


SUP = str.maketrans("⁰¹²³⁴⁵⁶⁷⁸⁹⁻⁺", "0123456789-+")
SCI = re.compile(r"(\d+(?:\.\d+)?)\s*[×x]\s*10\s*(?:\^\s*([-+−]?\d+)|([⁻⁺]?[⁰¹²³⁴⁵⁶⁷⁸⁹]+))")


def normalise_text(s: str) -> str:
    """Unicode minus / dashes -> '-', thin / narrow / no-break space thousands separators -> ',', and
    'a × 10⁻ⁿ' / 'a x 10^-n' -> 'ae-n' so that both forms compare equal to a ledger 'ae-n'."""
    s = SCI.sub(lambda m: f"{m.group(1)}e{(m.group(2) or m.group(3)).translate(SUP).replace('−', '-')}", s)
    s = s.replace("−", "-").replace("‒", "-").replace("‐", "-").replace("‑", "-")
    s = SPACE_SEP.sub(",", s)
    return s.replace(" ", " ").replace(" ", " ").replace(" ", " ")


def canon(sign: str, num: str) -> str | None:
    try:
        d = Decimal(num.replace(",", ""))
    except InvalidOperation:
        return None
    d = d.normalize()
    txt = format(d, "f")
    return ("-" if sign and d != 0 else "") + txt


EXEMPT_SPANS = [
    re.compile(r"https?://\S+|doi\.org/\S+|\]\([^)]*\)"),                              # URLs / link targets
    re.compile(r"\b(?:19|20)\d{2}-\d{2}-\d{2}(?:[ T]\d{1,2}:\d{2}(?::\d{2})?Z?)?"),    # ISO dates (+ time)
    re.compile(r"\b\d{1,2}:\d{2}\b"),                                                  # clock times
    re.compile(r"(?:§\s?|\b(?:Sections?|Tables?|Figures?|Figs?\.|Appendix|Appendices|Equations?|Eq\.)\s+)"
               r"\d+[a-z]?(?:\.\d+)*(?:\s*(?:,|and|to|–|-)\s*\d+[a-z]?(?:\.\d+)*)*", re.I),  # section/table/figure numbers
    re.compile(r"\bpp?\.\s*\d+(?:\s*[–-]\s*\d+)?"),                                    # page numbers
    re.compile(r"^#{1,6}\s+\d+(?:\.\d+)*"),                                            # heading numbers
    re.compile(r"(?<!\d)95(?:\s*%|\s+percent)(?=\s+(?:\w+\s+){0,2}(?:interval|confidence|CI)s?(?!\w))", re.I),  # 95% CI label
]


def _tokens(s: str) -> list[tuple[str, str]]:
    """[(raw, canonical signed value)] from normalised text. '-' is a sign only when not preceded by a digit (so
    '0.083-0.230' is a range of two positive numbers and '(-0.038 to 0.105)' starts with a negative one)."""
    out = []
    for m in NUM.finditer(s):
        sign, num, pct = m.groups()
        if sign and m.start() > 0 and s[m.start() - 1].isdigit():
            sign = ""
        c = canon(sign, num)
        if c is not None:
            out.append((m.group(0).strip(), c, pct, sign, num))
    return out


def number_tokens(line: str) -> list[tuple[str, str]]:
    """[(raw token, canonical value)] for one manuscript line after exemptions."""
    s = re.sub(r"Qwen3-[\w.]+(?:-Instruct-2507)?", lambda m: " " * len(m.group(0)), normalise_text(line))   # model names
    for pat in EXEMPT_SPANS:
        s = pat.sub(lambda m: " " * len(m.group(0)), s)
    out = []
    for raw, c, pct, sign, num in _tokens(s):
        if not pct and not sign and re.fullmatch(r"(?:19|20)\d{2}", num):
            continue  # year
        out.append((raw, c, bool(pct)))
    return out


def ledger_values() -> set[str]:
    """Number values in the provenance ledger plus the formatted values of numbers.json (injected numbers are
    ledger-backed by construction: numbers_spec.yaml names their source and path)."""
    vals = set()
    for ln in (MS / "provenance_ledger.md").read_text(encoding="utf-8").splitlines():
        vals |= {c for _, c, *_ in _tokens(normalise_text(ln))}
    if NUMBERS_JSON.is_file():
        for r in json.loads(NUMBERS_JSON.read_text(encoding="utf-8")).get("numbers", {}).values():
            vals |= {c for _, c, *_ in _tokens(normalise_text(str(r.get("value", ""))))}
    return vals


def section_spans(lines: list[str]) -> dict[str, tuple[int, int]]:
    """Locate each section file inside the assembled file by its first heading line (the first section starts at line 0)."""
    order = [s for s in SECTIONS if (MS / s).is_file()]
    starts = {}
    for s in order:
        if s == order[0]:
            starts[s] = 0
            continue
        first = next((ln.rstrip() for ln in (MS / s).read_text(encoding="utf-8").splitlines() if ln.startswith("#")), None)
        idx = next((i for i, ln in enumerate(lines) if first is not None and ln.rstrip() == first), None)
        if idx is None:
            raise ValueError(f"heading of {s} ({first!r}) not found in {ASSEMBLED.name}")
        starts[s] = idx
    spans, keys = {}, list(starts)
    for i, s in enumerate(keys):
        spans[s] = (starts[s], starts[keys[i + 1]] if i + 1 < len(keys) else len(lines))
    return spans


def check_digits(_tmp) -> tuple[bool, list[str]]:
    if not ASSEMBLED.is_file():
        return False, [f"{ASSEMBLED.name} missing: run scripts/14_build_manuscript.py"]
    lines = ASSEMBLED.read_text(encoding="utf-8").splitlines()
    # tables and captions sit in the text since 2026-11-07; as before they are outside this audit (the tables stage owns them)
    store = MS / "tables_figures_store.md"
    placed = {ln for ln in store.read_text(encoding="utf-8").splitlines() if ln.strip()} if store.is_file() else set()
    lines = ["" if ln in placed else ln for ln in lines]
    spans = section_spans(lines)
    _, n_fm = strip_front_matter(lines)
    refl = reference_line_flags(lines)
    ledger = ledger_values()
    missing, n_tok = [], 0
    for s in DIGIT_SECTIONS:
        a, b = spans[s]
        for i in range(a, b):
            if i < n_fm or refl[i]:
                continue
            for raw, c, pct in number_tokens(lines[i]):
                n_tok += 1
                if c in ledger:
                    continue
                if pct and canon("-" if c.startswith("-") else "", str(Decimal(c.lstrip("-")) / 100)) in ledger:
                    continue  # "81 percent" / "81%" == ledger proportion 0.81 (form difference, same number)
                note = []
                if c.startswith("-") and c[1:] in ledger:
                    note.append("ledger has it unsigned")
                rounds = rounding_sources(c, raw, ledger)
                if rounds:
                    note.append("rounds from ledger value(s) " + ", ".join(rounds))
                missing.append((s, i + 1, raw, "; ".join(note), lines[i]))
    out = [f"{n_tok} number tokens checked in {', '.join(s[:2] for s in DIGIT_SECTIONS)}; {len(ledger)} distinct ledger values; "
           f"{len(missing)} not in the ledger", f"exempt: {DIGIT_EXEMPTIONS}"]
    for s, ln, raw, note, text in missing:
        mm = re.search(rf"(?<![\d.]){re.escape(raw)}(?![\d])", text)
        k = mm.start() if mm else text.find(raw)
        ctx = text[max(0, k - 50): k + len(raw) + 30].strip() if k >= 0 else text[:80]
        out.append(f"missing: {raw!r:>12} {s} line {ln}{' [' + note + ']' if note else ''}: ...{ctx}...")
    n_round = sum("rounds from" in m[3] for m in missing)
    if missing:
        out.insert(2, f"of the {len(missing)} missing tokens, {n_round} are roundings of a ledger value (the ledger lacks "
                      f"the rounded form); {len(missing) - n_round} have no ledger counterpart at all")
    return not missing, out


def rounding_sources(c: str, raw: str, ledger: set[str]) -> list[str]:
    """Ledger values with more decimals that round (half-up) to the token AS WRITTEN (decimals counted on the raw
    token, so '0.40' needs 0.395 <= v < 0.405), closest first, e.g. 0.683 -> 0.68."""
    m = re.search(r"\.(\d+)", normalise_text(raw))
    if not m or "e" in raw.lower():
        return []
    from decimal import ROUND_HALF_UP
    nd = len(m.group(1))
    q = Decimal(1).scaleb(-nd)
    target = Decimal(c)
    hits = []
    for v in ledger:
        if "." in v and len(v.split(".")[1]) > nd:
            try:
                if Decimal(v).quantize(q, rounding=ROUND_HALF_UP) == target:
                    hits.append(v)
            except InvalidOperation:
                pass
    return sorted(hits, key=lambda v: abs(Decimal(v) - target))[:4]


# ------------------------------------------------------------------------------------------------ (h) build manifest
def check_build_manifest(_tmp) -> tuple[bool, list[str]]:
    if not (MS / "build_manifest.json").is_file():
        return False, ["manuscript/build_manifest.json missing: run scripts/14_build_manuscript.py"]
    bm = json.loads((MS / "build_manifest.json").read_text(encoding="utf-8"))
    lines, ok = [f"build_manifest built_utc {bm.get('built_utc')}"], True
    for name, h in bm["sections"].items():
        p = MS / name
        cur = sha256(p) if p.is_file() else None
        good = cur == h
        ok &= good
        if not good:
            lines.append(f"FAIL {name}: manifest {h[:12]}… current {cur[:12] + '…' if cur else 'missing'} "
                         f"(section edited after the last build; rebuild {ASSEMBLED.name})")
    extra = [p.name for p in sorted(MS.glob("[0-9][0-9]*_*.md")) if p.name not in bm["sections"]]
    if extra:
        ok = False
        lines.append(f"FAIL section files not in build_manifest: {extra}")
    if ok:
        lines.append(f"all {len(bm['sections'])} section hashes match")
    return ok, lines


# ------------------------------------------------------------------------------------------------ (i) numbers
def check_numbers(tmp: Path) -> tuple[bool | None, list[str]]:
    script = ROOT / "scripts" / "14b_resolve_numbers.py"
    if not NUMBERS_SPEC.is_file() or not script.is_file():
        return None, ["no numbers_spec.yaml or no scripts/14b_resolve_numbers.py"]
    if not NUMBERS_JSON.is_file():
        return False, [f"{NUMBERS_JSON.name} missing: run scripts/14b_resolve_numbers.py"]
    fresh = tmp / "numbers_fresh.json"
    r = subprocess.run([PY, str(script), "--out", str(fresh)], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env=env_utf8(), timeout=600)
    if r.returncode != 0:
        return False, ["14b failed on re-resolution:"] + ["    | " + ln for ln in (r.stdout + r.stderr).strip().splitlines()[-12:]]
    old = json.loads(NUMBERS_JSON.read_text(encoding="utf-8")).get("numbers", {})
    new = json.loads(fresh.read_text(encoding="utf-8")).get("numbers", {})
    diffs = [f"{k}: numbers.json {old.get(k, {}).get('value')!r} vs fresh {new.get(k, {}).get('value')!r}"
             for k in sorted(set(old) | set(new)) if old.get(k, {}).get("value") != new.get(k, {}).get("value")]
    return not diffs, [f"{len(new)} keys re-resolved; {len(diffs)} differ"] + diffs


# ------------------------------------------------------------------------------------------------ (j) voice / captions / anonymized build
# Ported from templates/scripts_common/00_check_all.py (check j with all its extensions), 2026-10-15, with the Paper 2
# particulars: the attribution listing covers checks.results_sections (default 04/05/06), the artefact token list adds
# this paper's internal names, and the anonymized build is verified on the .md and (via pdftotext when available) the .pdf.
# Group-internal vocabulary that must not appear in the body (sections other than Statements and References); the
# Statements section is the one place that names the human and model roles (skills/manuscript-review-and-submission.md §2).
INTERNAL_VOCAB = [(r"\bowner'?s?\b", re.I), (r"\bhuman author\b", re.I), (r"\bPI\b", 0), (r"\bprincipal[- ]investigator\b", re.I),
                  *([] if _C.get("agents_is_study_term") else [(r"\bagents?\b", re.I)]), (r"\bdecision log\b", re.I), (r"\bDECISIONS\b", 0), (r"\bDEVIATIONS\b", 0),
                  (r"\bMEETINGS\b", 0), (r"\bhandbook\b", re.I), (r"\bconfirmed by\b", re.I), (r"\bPI instruction\b", 0)]
VOICE_EXEMPT_SECTIONS = tuple(_C.get("voice_exempt_sections") or ("09_statements.md", "10_references.md"))
RESULTS_SECTIONS = list(_C.get("results_sections") or ["04_results.md", "05_diagnostics.md", "06_discussion.md"])
# internal-artefact tokens (information only): generic file names, stage numbers, hashes, CSV/JSON vocabulary, plus the
# Paper 2 internal names (study.yaml, numbers_spec, episodes_table, policy.json, index.parquet, coef_moves,
# check_resampling, stage numbers 10a/10b/11b-11e, sha256 fragments = hex runs of 8+ characters with a digit and a letter)
ARTEFACT_RE = re.compile(
    r"\b[\w./\\-]+\.(?:json|jsonl|csv|parquet|py|yaml|yml|log|pt|npz|npy)\b"
    r"|\bstage[- ]\d+[a-z]?\b|\bsha-?256\b|\bCSV column\b|\bJSON (?:source|field|file)\b"
    r"|\b(?:study\.yaml|numbers_spec|numbers\.json|episodes_table|policy\.json|index\.parquet|coef_moves|check_resampling"
    r"|provenance_ledger|build_manifest|split_manifest)\b"
    r"|(?<![\d.])\b(?:10a|10b|11b|11c|11d|11e)\b"
    r"|\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{8,64}\b")


def _pdf_text(p: Path) -> str | None:
    exe = shutil.which("pdftotext") or next((str(c) for c in (Path(r"C:\Program Files\Git\mingw64\bin\pdftotext.exe"),)
                                             if c.is_file()), None)  # Git for Windows ships pdftotext
    if not exe or not p.is_file():
        return None
    r = subprocess.run([exe, "-layout", "-enc", "UTF-8", str(p), "-"], capture_output=True, timeout=300)
    return r.stdout.decode("utf-8", errors="replace") if r.returncode == 0 else None


def check_voice(_tmp) -> tuple[bool | None, list[str]]:
    if not ASSEMBLED.is_file():
        return False, [f"{ASSEMBLED.name} missing: run scripts/14_build_manuscript.py"]
    lines = ASSEMBLED.read_text(encoding="utf-8").splitlines()
    spans = section_spans(lines)
    _, n_fm = strip_front_matter(lines)
    refl = reference_line_flags(lines)
    pats = [re.compile(p, f) for p, f in INTERNAL_VOCAB]
    hits, n_lines, n_tables = [], 0, 0
    body = [(s, i) for s, (a, b) in spans.items() if s not in VOICE_EXEMPT_SECTIONS
            for i in range(a, b) if i >= n_fm and not refl[i]]
    for s, i in body:
        n_lines += 1
        ln = lines[i]
        for pat in pats:
            for m in pat.finditer(ln):
                hits.append(f"vocabulary: {s} line {i + 1}: '{m.group(0)}' ... {ln[max(0, m.start() - 50): m.end() + 50].strip()}")
        # Markdown table header followed by its separator row: the cell counts must match (a '|' inside a header cell splits it)
        b = spans[s][1]
        if ln.lstrip().startswith("|") and i + 1 < b and re.match(r"^\s*\|\s*:?-{2,}", lines[i + 1]):
            n_tables += 1
            nh, ns = ln.count("|"), lines[i + 1].count("|")
            if nh != ns:
                hits.append(f"table header: {s} line {i + 1}: header has {nh} '|' but the separator has {ns} "
                            f"(a '|' inside a header cell?) ... {ln[:90]}")
    # raw Python objects printed into captions or notes (a dict/list literal outside inline code), e.g. {'R3': ...};
    # fenced code blocks hold verbatim material (frozen prompts) and are skipped
    fenced, inside = set(), False
    for k, ln in enumerate(lines):
        if ln.lstrip().startswith("```"):
            inside = not inside
            fenced.add(k)
        elif inside:
            fenced.add(k)
    for s, i in body:
        if i in fenced:
            continue
        plain = re.sub(r"`[^`]*`", "", lines[i])
        m = re.search(r"[{\[]\s*['\"][A-Za-z_]+['\"]\s*[:,\]]", plain)
        if m:
            hits.append(f"raw object literal: {s} line {i + 1}: ... {plain[max(0, m.start() - 40): m.end() + 40].strip()}")
    # abstract length (checks.abstract_max_words in configs/manuscript.yaml turns the count into a failure)
    abs_words, abs_max = None, _C.get("abstract_max_words")
    front = SECTIONS[0] if SECTIONS else None
    if front in spans:
        a0, b0 = spans[front]
        m = re.search(r"^## Abstract\s*$\n(.*?)(?=^\*\*Keywords|^## |\Z)", "\n".join(lines[a0:b0]), re.S | re.M)
        if m:
            abs_words = len(re.findall(r"\S+", m.group(1)))
            if abs_max and abs_words > int(abs_max):
                hits.append(f"abstract: {abs_words} words > limit {abs_max} (checks.abstract_max_words)")
    # attribution sentences for the reviewer's eye (information only): each needs a decomposition or sensitivity in the ledger
    attrib = []
    for s in RESULTS_SECTIONS:
        a, b = spans.get(s, (0, 0))
        for i in range(a, b):
            if i < n_fm or refl[i]:
                continue
            for sent in re.split(r"(?<=[.;])\s+", lines[i]):
                if re.search(r"\b(mainly|driven by|due to|explains|attributable|accounts for|is the reason)\b", sent, re.I):
                    attrib.append(f"{s} line {i + 1}: {sent.strip()[:160]}")
    # internal artefacts that reached the reader (information only): file names, stage numbers, hash fragments, CSV/JSON
    # vocabulary outside the Statements; legitimate cases (a tokenizer file, an archive hash in Methods) are read by the reviewer
    artefacts = []
    for s, i in body:
        plain = re.sub(r"<!--.*?-->", "", lines[i])
        for m in ARTEFACT_RE.finditer(plain):
            artefacts.append(f"{s} line {i + 1}: '{m.group(0)}' ... {plain[max(0, m.start() - 40): m.end() + 40].strip()}")
    info = [f"{n_lines} body lines and {n_tables} table headers checked outside {VOICE_EXEMPT_SECTIONS}",
            f"{len(artefacts)} internal-artefact token(s) outside the Statements (file names, stage numbers, hashes; review each):"] + \
           ["    " + x[:170] for x in artefacts] + [
            f"abstract: {abs_words} words" + (f" (limit {abs_max})" if abs_max else " (no limit configured)"),
            f"{len(attrib)} attribution sentence(s) in {RESULTS_SECTIONS} (each needs a decomposition or sensitivity row in the ledger):"] + \
           ["    " + x for x in attrib]
    # anonymized build: author line replaced; neither the author name nor the affiliation in the .md or the PDF text layer
    anon_md, anon_pdf = MS / f"{STEM}_anonymized.md", MS / f"{STEM}_anonymized.pdf"
    if anon_md.is_file() or anon_pdf.is_file():
        named = re.search(r'^author:\s*"?(.*?)"?\s*$', "\n".join(lines[:n_fm]), re.M)
        full = named.group(1).strip() if named else ""
        parts = [p.strip() for p in re.split(r"\s+[—–-]\s+", full, maxsplit=1)] if full else []
        name, affil = (parts + ["", ""])[:2]
        needles = [x for x in (full, name, affil) if x] + [x.strip() for x in affil.split(",") if len(x.strip()) > 12]
        if anon_md.is_file():
            atext = anon_md.read_text(encoding="utf-8")
            if not re.search(r'^author:\s*"?Anonymous', atext, re.M):
                hits.append(f"anonymized build: author line of {anon_md.name} is not 'Anonymous ...' (rebuild with --anonymous)")
            for x in dict.fromkeys(needles):
                if x in atext:
                    hits.append(f"anonymized build: '{x}' appears in {anon_md.name}")
            info.append(f"anonymized build checked: {anon_md.name}")
        if anon_pdf.is_file():
            ptext = _pdf_text(anon_pdf)
            if ptext is None:
                info.append(f"{anon_pdf.name}: pdftotext not available, PDF text layer not checked")
            else:
                flat = re.sub(r"\s+", " ", ptext)
                for x in dict.fromkeys(needles):
                    if re.sub(r"\s+", " ", x) in flat:
                        hits.append(f"anonymized build: '{x}' appears in the text layer of {anon_pdf.name}")
                info.append(f"anonymized PDF text layer checked (pdftotext): {anon_pdf.name}")
    else:
        info.append("no anonymized build present (optional; 14_build_manuscript.py --anonymous)")
    return not hits, info + hits


def check_release(_tmp):
    """r: stage 13R release lint (../skills/release-editing.md) on the assembled manuscript and, when built, on the
    journal and supplementary DOCX that would ship. FAIL on any lint FAIL or unruled WARN."""
    lint = ROOT / "scripts" / "14r_release_lint.py"
    if not lint.is_file() or not ASSEMBLED.is_file():
        return None, [f"SKIP: {'14r_release_lint.py' if not lint.is_file() else ASSEMBLED.name} not present yet"]
    cmd = [PY, "-X", "utf8", str(lint), "--md", str(ASSEMBLED), "--out", str(MS / "release_report.md")]
    jd, sd = MS / f"{STEM}_journal.docx", MS / f"{STEM}_supplementary.docx"
    if jd.is_file():
        cmd += ["--docx", str(jd)]
    if sd.is_file():
        cmd += ["--supp", str(sd)]
    for extra in ("repo_files/README.md", "repo_files/README_template.md", "repo_files/CITATION.cff"):
        if (ROOT / extra).is_file():
            cmd += ["--extra", str(ROOT / extra)]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=ROOT, stdin=subprocess.DEVNULL)
    lines = [ln for ln in (r.stdout or "").splitlines() if ln.strip()] + [ln for ln in (r.stderr or "").splitlines()[-5:]]
    return r.returncode == 0, lines + ["report: manuscript/release_report.md"]


CHECKS = [("a", "tests (tests/test_*.py, exit 0)", check_tests),
          ("b", "tables rebuild byte-identical (CSV)", check_tables),
          ("c", "split manifest sha256 == REGISTRATION.md", check_registration),
          ("d", "stage-11 logs: one STAGE_OK; START == STAGE_OK", check_stage11_logs),
          ("e", "banned words in the assembled manuscript", check_banned),
          ("f", "citations <-> references (surname + year)", check_citations),
          ("g", "digit audit vs provenance ledger", check_digits),
          ("h", "build_manifest section hashes current", check_build_manifest),
          ("i", "numbers.json == fresh re-resolution of numbers_spec.yaml", check_numbers),
          ("j", "body voice (no group-internal vocabulary), table-header pipes, anonymized build", check_voice),
          ("r", "release lint (stage 13R): 0 FAIL, every WARN ruled, on the files that ship", check_release)]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="", help="comma-separated check letters to run")
    ap.add_argument("--skip", default="", help="comma-separated check letters to skip")
    a = ap.parse_args(argv)
    only = {x.strip() for x in a.only.split(",") if x.strip()}
    skip = {x.strip() for x in a.skip.split(",") if x.strip()}
    os.chdir(ROOT)
    results = []
    with tempfile.TemporaryDirectory(prefix="check_all_") as td:
        tmp = Path(td)
        for key, name, fn in CHECKS:
            if (only and key not in only) or key in skip:
                continue
            t0 = time.perf_counter()
            try:
                ok, lines = fn(tmp)
            except Exception as ex:  # noqa: BLE001  a crashing check is a FAIL, not a crash of the runner
                ok, lines = False, [f"check raised {type(ex).__name__}: {ex}"]
            results.append((key, name, ok))
            tag = "SKIP" if ok is None else ("PASS" if ok else "FAIL")
            print(f"[{key}] {tag} {name} ({time.perf_counter() - t0:.1f}s)", flush=True)
            for ln in lines:
                print(f"      {ln}", flush=True)
    n_fail = sum(ok is False for _, _, ok in results)
    n_skip = sum(ok is None for _, _, ok in results)
    print(f"SUMMARY: {len(results) - n_fail - n_skip} PASS, {n_fail} FAIL, {n_skip} SKIP: " +
          " ".join(f"{k}={'SKIP' if ok is None else ('PASS' if ok else 'FAIL')}" for k, _, ok in results))
    return 1 if n_fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
