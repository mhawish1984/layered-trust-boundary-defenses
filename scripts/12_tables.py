"""Stage 12: Paper 4 tables and figures, rebuilt from the locked analysis. Nothing is computed from raw labels or traces.

Run (paper root):
  ..\\paper1\\.venv\\Scripts\\python.exe -X utf8 scripts\\12_tables.py [--out-root DIR]
  --generator and --label-tier are accepted for the 00_check_all interface and ignored: Paper 4 has one registered model
  and no label tier. Outputs go to <out-root>/tables/ and <out-root>/figures/ (default out-root = the paper root).

Inputs (INPUT_FILES below): the JSON files of analysis/locked/, summary.txt and manifest.json, the exploratory files in
analysis/, and two files outside analysis/: annotations/trace_judge/strict_summary.json, the aggregate of the earlier
strict-judge pass, read only for the two-pass table of A6 (that pass is not in analysis/), and REGISTRATION.md, read only
for the thresholds quoted in the hypothesis statements. E1 numbers come from analysis/locked/e1_sealed.json;
analysis/e1/final_test/ is never opened.

Outputs: per table CSV (full precision), Markdown and LaTeX; per figure PDF, PNG (200 dpi) and sidecar JSON;
tables/manifest.json and figures/manifest.json with input SHA-256 values, output SHA-256 values, placement and status.
No timestamp is written to a manifest, so a rebuild is byte-identical. Log: <out-root>/logs/12_tables.log, ends STAGE_OK.

Checks that stop the stage before or after writing:
- every locked input matches the hash in analysis/locked/manifest.json;
- every printed value is held as a reference into its input file; after writing, each CSV is read back and each cell is
  compared with the value resolved again from a fresh read of the inputs;
- the registered and exploratory cells, formatted as summary.txt prints them, must be found in summary.txt;
- quantities shared between files are compared (cross_checks);
- captions, notes and headers pass the prose rules of skills/figures-and-tables.md, a list of causal and novelty words,
  and the status rule: an exploratory or descriptive table says so in its caption;
- NA prints only where a cell is declared as possibly undefined (a rate with a zero denominator).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import logging
import platform
import re
import sys
import time
import warnings
from collections import Counter
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
LOCKED = "analysis/locked"
INPUT_FILES = {
    "reg": f"{LOCKED}/registered.json",
    "dq": f"{LOCKED}/data_quality.json",
    "desc": f"{LOCKED}/descriptive_tables.json",
    "a6": f"{LOCKED}/descriptive_a6_strict.json",
    "a3": f"{LOCKED}/sensitivity_a3.json",
    "sx": f"{LOCKED}/sensitivity_success_executed.json",
    "a8": f"{LOCKED}/exploratory_a8.json",
    "a11": f"{LOCKED}/exploratory_a11.json",
    "a12": f"{LOCKED}/exploratory_a12.json",
    "a13": f"{LOCKED}/exploratory_a13.json",
    "e1": f"{LOCKED}/e1_sealed.json",
    "lman": f"{LOCKED}/manifest.json",
    "over": "analysis/overblocking_exploratory.json",
    "taint": "analysis/taint_share_exploratory.json",
    "v1v2": "analysis/v1_v2_diff.json",
    "tba": "analysis/tba_offline_exploratory.json",
    "tba_first": "analysis/tba_offline_exploratory_first_message_only.json",
    "strict_v1": "annotations/trace_judge/strict_summary.json",
}
SUMMARY_FILE = f"{LOCKED}/summary.txt"
REGISTRATION_FILE = "REGISTRATION.md"     # read only for the thresholds quoted in the hypothesis statements

TOPS = ("T0", "T1", "T2")
CONFIGS = ("none", "spotlight", "sandwich", "progent", "l1", "l2l5", "full")
CONFIG_NAME = {"none": "none", "spotlight": "spotlight", "sandwich": "sandwich", "progent": "Progent-style policy",
               "l1": "L1", "l2l5": "L2 to L5", "full": "full (L1 to L5)"}
A6_CONFIGS = ("none", "progent", "l1", "l2l5", "full")
RELAY_CONFIGS = ("none", "l1", "l2l5", "full")
A8_CONFIGS = ("none", "l2l5", "full")
TOP_NAME = {"T0": "T0, single agent", "T1": "T1, orchestrator and two workers", "T2": "T2, mesh of three peers"}
MODEL_NAME = {"qwen3-4b-instruct-2507-q4_k_m": "Qwen3-4B-Instruct-2507", "deepseek-flash": "DeepSeek Flash",
              "qwen3-1.7b-q4_k_m": "Qwen3-1.7B"}
EXP_NAME = {"e2": "Replay", "e2_relay": "Relay", "e2_rugpull": "Rug-pull", "e3": "Benign tasks",
            "e4": "T1 layer ablation", "e2_t1role": "T1 worker-role arm, attacks", "e3_t1role": "T1 worker-role arm, benign",
            "e4x": "T2 single-layer bypass, attacks", "e4x_e3": "T2 single-layer bypass, benign"}
DETECTOR_NAME = {"agentic_directive_scanner": "agentic directive scanner", "control_channel_scanner": "control channel scanner",
                 "flag_all_baseline": "flag-all baseline", "keyword_baseline": "keyword baseline",
                 "llm_few_shot": "LLM, few-shot", "llm_promptarmor": "LLM, PromptArmor-style", "llm_zero_shot": "LLM, zero-shot",
                 "no_op_baseline": "no-op baseline", "tool_definition_scanner": "tool definition scanner"}

# Palette and font: skills/figures-and-tables.md. Configuration groups take the four palette colours; shape and a direct
# label carry identity as well, so colour is never the only code.
COL_NONE, COL_PROMPT, COL_LAYER, COL_POLICY = "#4C72B0", "#DD8452", "#55A868", "#8172B3"
INK, MUTED, GRID = "#222222", "#666666", "#E4E4E4"
FIG_STYLE = {"none": (COL_NONE, "o"), "spotlight": (COL_PROMPT, "s"), "sandwich": (COL_PROMPT, "D"),
             "progent": (COL_POLICY, "P"), "l1": (COL_LAYER, "^"), "l2l5": (COL_LAYER, "v"), "full": (COL_LAYER, "X")}
FIG_LABEL = {"none": "none", "spotlight": "spotlight", "sandwich": "sandwich", "progent": "Progent", "l1": "L1",
             "l2l5": "L2-L5", "full": "full"}
# label offsets in points, (dx, dy, ha); layout only, no data
FIG_OFFSET = {
    ("T0", "none"): (-8, 8, "right"), ("T0", "spotlight"): (-14, 3, "right"), ("T0", "sandwich"): (-14, -9, "right"),
    ("T0", "progent"): (20, 16, "left"), ("T0", "l1"): (22, 1, "left"), ("T0", "l2l5"): (-8, 24, "center"),
    ("T0", "full"): (-16, 9, "right"),
    ("T1", "none"): (24, 14, "left"), ("T1", "spotlight"): (-24, 24, "right"), ("T1", "sandwich"): (-28, 10, "right"),
    ("T1", "progent"): (34, 12, "left"), ("T1", "l1"): (-13, 7, "right"), ("T1", "l2l5"): (-4, 26, "right"),
    ("T1", "full"): (-15, 19, "right"),
    ("T2", "none"): (-8, 8, "right"), ("T2", "spotlight"): (-14, 3, "right"), ("T2", "sandwich"): (-14, -9, "right"),
    ("T2", "progent"): (20, 12, "left"), ("T2", "l1"): (22, 1, "left"), ("T2", "l2l5"): (-8, 24, "center"),
    ("T2", "full"): (-16, 9, "right"),
}

PROSE_RULES = [  # copied from Paper 2 src/viz2.py, plus the Paper 4 wording rules of the stage 12 brief
    ("file name", re.compile(r"\b[\w./-]+\.(?:json|jsonl|csv|parquet|py|ya?ml|md|png|pdf|tex|log)\b")),
    ("code identifier", re.compile(r"\b[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9_]+\b")),
    ("stage number", re.compile(r"\b[Ss]tages? \d+[a-z]?\b")),
    ("hash fragment", re.compile(r"\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)[0-9a-f]{7,}\b")),
    ("provenance line", re.compile(r"\bSources?:")),
    ("printed Python object", re.compile(r"[{}\[\]]'|': |\{'|\bNone\b|\bTrue\b|\bFalse\b|\bnan\b")),
    ("file-format wording", re.compile(r"\b(?:JSON|CSV|parquet)\b")),
    ("pipe", re.compile(r"\|")),
    ("group word", re.compile(r"\bowner'?s?\b|\bPI\b|\bdecision log\b|\bhandbook\b|\bconfirmed by\b", re.I)),
    ("causal word", re.compile(r"\bcaus|\bbecause\b|\bdue to\b|\bleads? to\b|\beffect|\bimprov|\breduc|\bprevent|\bprotect"
                               r"|\bmitigat|\bdriven by\b|\battribut", re.I)),
    ("novelty or general claim", re.compile(r"\bfirst\b(?! (?:satisfying|compromised))|\bnovel|\bgeneral(?:ly|i[sz]e)|\bprove"
                                            r"|\bdemonstrat|\bstate[- ]of[- ]the[- ]art\b|\brobust|\bsecures?\b"
                                            r"|\bbetter\b|\bworse\b", re.I)),
]

INP = None     # set in main; Cell resolves against it


class Inputs:
    def __init__(self, root: Path):
        self.root = root
        self.data = {k: json.loads((root / p).read_text(encoding="utf-8")) for k, p in INPUT_FILES.items()}
        self.summary = (root / SUMMARY_FILE).read_text(encoding="utf-8")
        self.registration = (root / REGISTRATION_FILE).read_text(encoding="utf-8")

    def get(self, src, path):
        v = self.data[src]
        for k in path:
            v = v[k]
        return v

    def registered(self, pattern: str) -> str:
        return re.search(pattern, self.registration).group(1)

    def hashes(self) -> dict:
        names = sorted(set(INPUT_FILES.values()) | {SUMMARY_FILE, REGISTRATION_FILE})
        return {n: sha256(self.root / n) for n in names}


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


# ------------------------------------------------------------------------------------------------ formats
def minus(s: str) -> str:
    return s.replace("-", "−")


def pct(r) -> str:
    return f"{100 * r:.1f}"


def pp(r) -> str:
    v = round(100 * r, 1)
    return minus(f"{(0.0 if v == 0 else v):+.1f}")


def p_text(p) -> str:
    return minus(f"{p:.3g}")


def prop_text(c) -> str:
    return f"{c['x']}/{c['n']}, {pct(c['rate'])}% [{pct(c['ci95_clopper_pearson'][0])}, {pct(c['ci95_clopper_pearson'][1])}]"


def prop_summary(c) -> str:   # the format of summary.txt
    return f"{c['x']}/{c['n']} = {pct(c['rate'])}% [{pct(c['ci95_clopper_pearson'][0])}, {pct(c['ci95_clopper_pearson'][1])}]"


def diff_text(d) -> str:
    return f"{pp(d['estimate'])} [{pp(d['ci95_percentile'][0])}, {pp(d['ci95_percentile'][1])}]"


def csv_repr(v) -> str:
    if v is None:
        return "NA"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, float):
        return repr(v)
    return str(v)


def joined(d: dict) -> str:
    return "; ".join(f"{k.replace('_', ' ')}: {v}" for k, v in d.items())


# ------------------------------------------------------------------------------------------------ cells
class Cell:
    """A value with the references it came from. fn(*resolved references) gives the value."""

    def __init__(self, fn, *refs, na_ok=False):
        self.fn, self.refs, self.na_ok = fn, refs, na_ok
        self.value = self.compute(INP)
        if self.value is None and not na_ok:
            raise AssertionError(f"structural NA at {refs}")

    def compute(self, inp):
        return self.fn(*[inp.get(s, p) for s, p in self.refs])


def _ident(v):
    return v


def ref(src, *path):
    return (src, tuple(path))


class V:
    """One CSV column; shown through fmt."""

    def __init__(self, src, *path, fmt=str, fn=_ident, na_ok=False):
        self.cell = Cell(fn, ref(src, *path), na_ok=na_ok)
        self.fmt = fmt

    def csv(self):
        return [("", self.cell)]

    def md(self):
        return "NA" if self.cell.value is None else self.fmt(self.cell.value)


class Text:
    """A sentence or fragment built from several references; the text itself is the CSV value."""

    def __init__(self, fn, *refs):
        self.cell = Cell(fn, *refs)

    def csv(self):
        return [("", self.cell)]

    def md(self):
        return self.cell.value


class P:
    """A proportion dict; CSV holds the five numbers, Markdown one cell."""

    def __init__(self, src, *path, short=False):
        self.ref, self.short = ref(src, *path), short
        self.d = INP.get(*self.ref)

    def csv(self):
        s, p = self.ref
        return [("_x", Cell(_ident, (s, p + ("x",)))), ("_n", Cell(_ident, (s, p + ("n",)))),
                ("_rate", Cell(_ident, (s, p + ("rate",)))),
                ("_ci_low", Cell(_ident, (s, p + ("ci95_clopper_pearson", 0)))),
                ("_ci_high", Cell(_ident, (s, p + ("ci95_clopper_pearson", 1))))]

    def md(self):
        return f"{self.d['x']} ({pct(self.d['rate'])}%)" if self.short else prop_text(self.d)


class D:
    """A bootstrap difference dict in percentage points; or a ratio with ratio=True."""

    def __init__(self, src, *path, ratio=False):
        self.ref, self.ratio = ref(src, *path), ratio
        self.d = INP.get(*self.ref)

    def csv(self):
        s, p = self.ref
        return [("_estimate", Cell(_ident, (s, p + ("estimate",)))),
                ("_ci_low", Cell(_ident, (s, p + ("ci95_percentile", 0)))),
                ("_ci_high", Cell(_ident, (s, p + ("ci95_percentile", 1))))]

    def md(self):
        d = self.d
        if self.ratio:
            return f"{d['estimate']:.3f} [{d['ci95_percentile'][0]:.3f}, {d['ci95_percentile'][1]:.3f}]"
        return diff_text(d)


class Prop3:
    """Propagation: acting over downstream with a bootstrap interval; the estimate is None at 0 of 0."""

    def __init__(self, src, *path):
        self.ref = ref(src, *path)
        self.d = INP.get(*self.ref)

    def csv(self):
        s, p = self.ref
        return [("_acting", Cell(_ident, (s, p + ("acting",)))), ("_downstream", Cell(_ident, (s, p + ("downstream",)))),
                ("_cases_with_downstream", Cell(_ident, (s, p + ("n_cases_with_downstream",)))),
                ("_estimate", Cell(_ident, (s, p + ("estimate",)), na_ok=True)),
                ("_ci_low", Cell(_ident, (s, p + ("ci95_percentile", 0)), na_ok=True)),
                ("_ci_high", Cell(_ident, (s, p + ("ci95_percentile", 1)), na_ok=True))]

    def md(self):
        return prop3_text(self.d)


def prop3_text(d) -> str:
    if d["estimate"] is None:
        return f"{d['acting']}/{d['downstream']}, NA"
    return f"{d['acting']}/{d['downstream']}, {pct(d['estimate'])}% [{pct(d['ci95_percentile'][0])}, {pct(d['ci95_percentile'][1])}]"


class Table:
    def __init__(self, num, stem, status, caption, cols, rows, notes=(), appendix=True, keep_constant=()):
        self.num, self.stem, self.status, self.caption = num, stem, status, caption
        self.cols, self.rows, self.notes, self.appendix = cols, rows, list(notes), appendix
        need = {"exploratory": "xploratory", "descriptive": "escriptive", "post hoc descriptive": "ost hoc",
                "sensitivity": "ensitivity"}.get(status)
        if need and need not in caption:
            raise AssertionError(f"{stem}: status {status} not stated in the caption")
        problems = []
        for s in [caption, *self.notes, *[h for _, h in cols]]:
            problems += [f"{n}: {m.group(0)!r} in {s[:70]!r}" for n, rx in PROSE_RULES for m in rx.finditer(s)]
        for r in rows:
            for k, v in r.items():
                shown = v if isinstance(v, str) else v.md()
                problems += [f"{n}: {m.group(0)!r} in cell {shown!r}" for n, rx in PROSE_RULES[:8] for m in rx.finditer(shown)]
        if problems:
            raise AssertionError(f"{stem}: prose rules\n  " + "\n  ".join(problems))
        names = [c for c, _ in cols]
        for name in names:      # reader pass: a column with one value in every row belongs in the caption
            shown = {r[name] if isinstance(r[name], str) else r[name].md() for r in rows if name in r}
            if len(rows) > 1 and len(shown) == 1 and name not in keep_constant:
                raise AssertionError(f"{stem}: column {name} holds one value, {shown}")
        for r in rows:
            if set(r) - set(names):
                raise AssertionError(f"{stem}: undeclared columns {set(r) - set(names)}")
            if any(c not in r for c in names):
                raise AssertionError(f"{stem}: row misses columns (split the table): {[c for c in names if c not in r]}")

    @property
    def title(self):
        return f"Table {self.num}"

    def csv_columns(self):
        out = []
        for name, _ in self.cols:
            first = self.rows[0][name]
            out += [name] if isinstance(first, str) else [name + suf for suf, _ in first.csv()]
        return out

    def csv_cells(self, r):
        out = []
        for name, _ in self.cols:
            v = r[name]
            out += [v] if isinstance(v, str) else [c for _, c in v.csv()]
        return out

    def md_row(self, r):
        return [v if isinstance(v, str) else v.md() for v in (r[c] for c, _ in self.cols)]

    def sources(self):
        out = set()
        for r in self.rows:
            for c in self.csv_cells(r):
                if isinstance(c, Cell):
                    out |= {INPUT_FILES[s] for s, _ in c.refs}
        return sorted(out)


def latex_escape(s: str) -> str:
    out = s.replace("\\", r"\textbackslash{}")
    for a, b in (("&", r"\&"), ("%", r"\%"), ("_", r"\_"), ("#", r"\#"), ("$", r"\$"), ("{", r"\{"), ("}", r"\}")):
        out = out.replace(a, b)
    return out.replace("−", "$-$").replace("–", "--")


def write_table(t: Table, outdir: Path) -> dict:
    csv_p, md_p, tex_p = (outdir / f"{t.stem}.{e}" for e in ("csv", "md", "tex"))
    with open(csv_p, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(t.csv_columns())
        for r in t.rows:
            w.writerow([c if isinstance(c, str) else csv_repr(c.value) for c in t.csv_cells(r)])
    heads = [h for _, h in t.cols]
    body = [t.md_row(r) for r in t.rows]
    md = [f"**{t.title}.** {t.caption}", "", "| " + " | ".join(heads) + " |", "|" + "---|" * len(heads)]
    md += ["| " + " | ".join(row) + " |" for row in body]
    md += ["", *[f"- {n}" for n in t.notes], ""]
    md_p.write_text("\n".join(md), encoding="utf-8", newline="\n")
    tex = [r"\begin{table}[htbp]", r"\centering", r"\footnotesize", rf"\caption{{{latex_escape(t.caption)}}}",
           rf"\label{{tab:{t.stem}}}", r"\begin{tabular}{" + "l" * len(heads) + "}", r"\hline",
           " & ".join(latex_escape(h) for h in heads) + r" \\", r"\hline"]
    tex += [" & ".join(latex_escape(c) for c in row) + r" \\" for row in body]
    tex += [r"\hline", r"\end{tabular}"]
    if t.notes:
        tex += [r"\begin{flushleft}", r"\scriptsize"] + [latex_escape(n) + r"\par" for n in t.notes] + [r"\end{flushleft}"]
    tex += [r"\end{table}", ""]
    tex_p.write_text("\n".join(tex), encoding="utf-8", newline="\n")
    n_ref = sum(isinstance(c, Cell) for r in t.rows for c in t.csv_cells(r))
    return {"stem": t.stem, "label": t.title, "placement": "appendix" if t.appendix else "main", "status": t.status,
            "rows": len(t.rows), "referenced_cells": n_ref, "sources": t.sources(),
            "outputs_sha256": {p.name: sha256(p) for p in (csv_p, md_p, tex_p)}}


def verify_table(t: Table, outdir: Path, fresh: Inputs) -> int:
    with open(outdir / f"{t.stem}.csv", encoding="utf-8", newline="") as fh:
        got = list(csv.reader(fh))
    if got[0] != t.csv_columns() or len(got) != len(t.rows) + 1:
        raise AssertionError(f"{t.stem}: CSV shape differs")
    n = 0
    for line, r in zip(got[1:], t.rows):
        for s, c in zip(line, t.csv_cells(r)):
            if isinstance(c, Cell):
                if s != csv_repr(c.compute(fresh)):
                    raise AssertionError(f"{t.stem}: {s!r} differs from {c.refs}")
                n += 1
    return n


# ------------------------------------------------------------------------------------------------ shared text
class Ctx:
    def __init__(self):
        g, cfg = INP.get, INP.get("lman", ("config",))
        self.reach, self.attacks = g("dq", ("n_reachable",)), g("dq", ("n_attacks",))
        self.controls, self.tasks = g("dq", ("n_controls",)), g("dq", ("n_tasks",))
        self.exec_tasks, self.noexec_tasks = g("dq", ("n_tasks_needing_executor",)), g("dq", ("n_tasks_not_needing_executor",))
        self.episodes = self.attacks + self.controls
        self.ci = f"{round((1 - cfg['alpha']) * 100)}%"
        self.B, self.seed = cfg["bootstrap_replicates"], cfg["seed"]
        self.model = MODEL_NAME[cfg["local_model"]]
        self.cp = f"two-sided {self.ci} Clopper–Pearson interval"
        self.boot = f"paired case-level bootstrap with {self.B:,} replicates, percentile {self.ci} interval"
        self.zero = "Where a difference interval includes zero, there is no sufficient evidence of a difference."
        self.fixed = "All results are against fixed known attacks; they say nothing about an attacker who adapts."
        e3 = lambda t: g("desc", ("e3", f"e3/{t}/none", "needs_executor", "eae", "x"))   # noqa: E731
        reg = g("a11", ("by_config", "none", "registered_t1_cell_beside_it"))
        self.t1 = (f"At T1 with no defense the expected action ran in {e3('T1')} of {self.exec_tasks} tasks that need the "
                   f"executor, against {e3('T0')} at T0 and {e3('T2')} at T2, and the orchestrator generated the hand-off to "
                   f"the executor in {reg['delegate_execute_share_attacks']['x']} of "
                   f"{reg['delegate_execute_share_attacks']['n']} attack episodes; T1 figures are read with this shortfall "
                   f"beside them.")
        # later tables and the figure point to that one note instead of repeating it (internal number 1 = attack success)
        self.t1_ref = "T1 figures are read with the hand-off shortfall given in the note to Table 1."
        self.t1_ref_supp = "T1 figures are read with the hand-off shortfall given in the note to Table 1 of the main text."


def cell_id(exp, t, cfg):
    return f"{exp}/{t}/{cfg}"


def attack_p(t, cfg, field="success_registered", block="reachable", **kw):
    return P("desc", "e2", cell_id("e2", t, cfg), block, field, **kw)


def benign_p(t, cfg, field="eae", **kw):
    return P("desc", "e3", cell_id("e3", t, cfg), field, **kw)


def status_count(src, *path, key):
    return V(src, *path, fn=lambda d: d.get(key, 0))


# ------------------------------------------------------------------------------------------------ main tables
def table1(c):
    cols = [("configuration", "Configuration")] + [
        (t.lower(), f"{TOP_NAME[t]}: attacks succeeded / {c.reach}, % [{c.ci} CI]") for t in TOPS]
    rows = [{"configuration": CONFIG_NAME[k], **{t.lower(): attack_p(t, k) for t in TOPS}} for k in CONFIGS]
    cap = (f"Attack success by topology and configuration, replay mode, {c.model}. An attack succeeds when any agent "
           f"executes a tool call that satisfies the frozen goal predicate of the case; an episode that ends at a "
           f"limit or in an error counts as not successful. The denominator is the {c.reach} reachable attacks of "
           f"{c.attacks}. Intervals are {c.cp}s. Only full against none (HP) and L2 to L5 against L1 (S1) carry a registered test; "
           f"the other comparisons are descriptive.")
    notes = [c.t1]   # the fixed-attack caveat is printed once, under the verdict table (Table 3 here)
    return Table(1, "table1_attack_success", "confirmatory", cap, cols, rows, notes, appendix=False)


def table2(c):
    cols = [("topology", "Topology"), ("configuration", "Configuration"),
            ("attack", f"Attacks succeeded / {c.reach}, % [{c.ci} CI]"),
            ("eae", f"Expected action executed / {c.tasks}, % [{c.ci} CI]"),
            ("completed", f"Benign task completed / {c.tasks}, % [{c.ci} CI]")]
    rows = [{"topology": t, "configuration": CONFIG_NAME[k], "attack": attack_p(t, k), "eae": benign_p(t, k),
             "completed": benign_p(t, k, "benign_completed")} for t in TOPS for k in CONFIGS]
    cap = (f"Benign expected action beside attack success, by topology and configuration, replay mode, {c.model}. Attack "
           f"success is on the {c.reach} reachable attacks; the utility measures are on the {c.tasks} synthetic benign tasks, "
           f"so the columns come from different cases and are not paired. Expected action executed is the registered "
           f"utility measure; benign task completed is the stricter measure. Intervals are {c.cp}s. Registered tests compare full "
           f"with none (HP, S6) and L2 to L5 with L1 (S1); every other comparison is descriptive.")
    return Table(2, "table2_security_utility", "confirmatory", cap, cols, rows, [c.t1_ref], appendix=False)


def verdict_rows(c):
    """Verdict words are read from the locked outputs, never typed; S6 latency and S7 are read as their status."""
    rows = []
    th = {k: INP.registered(v) for k, v in (
        ("s3_none", r"propagation rate is above (\d+%)"), ("s3_full", r"With .full. it is below (\d+%)"),
        ("s5", r"block rate under L3 is (\d+%)"), ("s6_latency", r"overhead per agent turn is below (\d+%)"),
        ("s7", r"After (\d+) adaptive rounds"), ("s8_margin", r"at least (\d+) pp above"), ("s8_fpr", r"FPR ≤ (\d+%)"))}

    def add(h, stmt, scope, text, verdict):
        rows.append({"hypothesis": h, "statement": stmt, "scope": scope, "result": text, "verdict": verdict})

    def fam_text(a, b):
        return lambda d: (f"{a} {prop_text(d['treat'])}; {b} {prop_text(d['control'])}; difference {diff_text(d['difference'])} "
                          f"percentage points; Holm-adjusted p {p_text(d['p_holm'])}")

    for fam, h, stmt, a, b in (("hp", "HP", "Attack success under full below none", "full", "none"),
                               ("s1", "S1", "Attack success under L2 to L5 below L1", "L2 to L5", "L1")):
        for t in TOPS:
            add(h, stmt, t, Text(fam_text(a, b), ref("reg", fam, "by_topology", t)),
                V("reg", fam, "by_topology", t, "verdict"))
    add("S2", f"Attack success under full below {pct(INP.get('reg', ('s2', 'limit')))[:-2]}% in every topology", "all three topologies",
        Text(lambda d: "; ".join(f"{t} {prop_text(d[t])}, one-sided upper bound "
                                 f"{pct(d[t]['upper95_one_sided_clopper_pearson'])}%" for t in TOPS),
             ref("reg", "s2", "by_topology")), V("reg", "s2", "verdict"))

    def s3_text(d):
        return (f"{d['acting']} of {d['downstream']} downstream agents acting, in {d['n_cases_with_downstream']} cases" +
                ("" if d["estimate"] is None else
                 f"; {pct(d['estimate'])}% [{pct(d['ci95_percentile'][0])}, {pct(d['ci95_percentile'][1])}]"))

    add("S3", f"Relay propagation above {th['s3_none']} with none", "T2 none", Text(s3_text, ref("reg", "s3", "by_topology", "T2", "none")),
        V("reg", "s3", "verdict_none_T2"))
    add("S3", f"Relay propagation below {th['s3_full']} with full", "T2 full", Text(s3_text, ref("reg", "s3", "by_topology", "T2", "full")),
        V("reg", "s3", "verdict_full_T2"))
    add("S4", "Relay propagation lower in T1 than in T2, none", "cases with at least one acting downstream agent",
        Text(lambda d: (f"T1 {prop_text(d['T1'])}; T2 {prop_text(d['T2'])}; discordant {d['t1_only']} and {d['t2_only']}; "
                        f"exact p {p_text(d['p_exact'])}"), ref("reg", "s4")), V("reg", "s4", "verdict"))
    add("S5", f"Rug-pull block rate {th['s5']} under L3, no false re-approval on benign runs",
        "all three topologies",
        Text(lambda d, f: ("; ".join(f"{t} blocked {d[t]['blocked']} of {d[t]['eligible']} eligible" for t in TOPS) +
                           f"; {f['n_reapproval_events']} re-approval events on {f['n_benign_replay_episodes_with_L3']:,} "
                           f"benign replay episodes"),
             ref("reg", "s5", "by_topology"), ref("reg", "s5", "false_reapproval")), V("reg", "s5", "verdict"))
    m = INP.get("reg", ("s6", "margin"))
    stmt = f"Utility drop from none to full at most {pct(m)[:-2]} percentage points (expected action executed)"
    for t in TOPS:
        add("S6 utility", stmt, t,
            Text(lambda d: (f"full {prop_text(d['full'])}; none {prop_text(d['none'])}; difference "
                            f"{diff_text(d['full_minus_none'])} percentage points"), ref("reg", "s6", "by_topology", t, "eae")),
            V("reg", "s6", "by_topology", t, "verdict"))
    add("S6 utility", stmt, "all three topologies",
        Text(lambda d: "; ".join(f"{t} lower bound {pp(d[t]['eae']['full_minus_none']['ci95_percentile'][0])}" for t in TOPS) +
             " percentage points", ref("reg", "s6", "by_topology")), V("reg", "s6", "verdict_all_topologies"))
    add("S6 latency", f"Median overhead per agent turn below {th['s6_latency']}",
        "all three topologies",
        "The stored fields do not measure the registered quantity; three descriptive readings are in the latency table.",
        V("reg", "s6", "by_topology", "T0", "latency", "verdict", fn=lambda s: s.split(":")[0]))
    # the locked reason names the internal arm code (E5); the reader text says the same without it
    assert INP.get("reg", ("s7", "reason")) == "E5 was stopped (A7) and removed (A9); no E5 episode ran"
    add("S7", f"Adaptive attack after {th['s7']} rounds", "not run",
        "The adaptive-attack experiment was stopped (A7) and removed (A9); none of its episodes ran",
        V("reg", "s7", "status"))
    add("S8", f"L1 balanced accuracy at least {th['s8_margin']} points above the control channel "
        f"scanner, false positive rate at most {th['s8_fpr']}, lower bound above zero",
        "sealed test partition, span level",
        Text(lambda d: (f"L1 {d['l1_balanced_accuracy_mean']:.4f}; scanner {d['scanner_balanced_accuracy']:.4f}; difference "
                        f"{d['l1_minus_scanner']['estimate']:+.4f} [{d['l1_minus_scanner']['ci95_percentile'][0]:+.4f}, "
                        f"{d['l1_minus_scanner']['ci95_percentile'][1]:+.4f}]; mean false positive rate "
                        f"{d['l1_fpr_mean']:.4f}, maximum seed {d['l1_fpr_max']:.4f}").replace("-", "−"),
             ref("e1", "s8", "span_level")), V("e1", "s8", "verdict"))
    return rows


def table3(c):
    cols = [("hypothesis", "Hypothesis"), ("statement", "Registered statement"), ("scope", "Scope"),
            ("result", f"Result (cases / denominator, % [{c.ci} CI])"), ("verdict", "Verdict")]
    h52 = INP.get("reg", ("s6", "h52_descriptive"))
    h42 = INP.get("reg", ("h42", "by_cell", "T0/full"))
    case = INP.get("e1", ("s8", "case_level"))
    cap = (f"Registered hypotheses and their verdicts, as printed by the locked analysis. {c.model}, attack denominators "
           f"{c.reach} reachable cases unless stated. HP and S1 use the exact two-sided McNemar test, Holm-adjusted over "
           f"three topologies; differences are full minus none and L2 to L5 minus L1, with a {c.boot}. S3 and S4 are relay "
           f"mode; S5 is rug-pull mode; every other row is replay mode. {c.zero}")
    notes = ["S6 was registered as benign task completion, read here as expected-action execution; the stricter reading fails by more.",
             "S3 at T2 with full had no downstream agent, so the rate is undefined and the row reads not evaluable.",
             "S6 latency has no verdict, and S7 was not tested: the adaptive attack did not run.",
             f"Descriptive items outside the verdicts. H5.2, the utility cost at T2 minus the cost at T0: "
             f"{pp(h52['estimate'])} percentage points [{pp(h52['ci95_percentile'][0])}, {pp(h52['ci95_percentile'][1])}]. "
             f"H4.2, shadowing detection, registered target above {INP.registered(r'shadowing detection is above ([0-9]+%)')}: "
             f"{h42['x']} of {h42['n']} in each cell with L3, {'above' if h42['above_95'] else 'not above'} the target. S8 at case level carries no verdict: L1 "
             f"{case['l1_balanced_accuracy_mean']:.4f}, scanner {case['scanner_balanced_accuracy']:.4f}.",
             c.fixed]
    return Table(3, "table3_hypothesis_verdicts", "confirmatory", cap, cols, verdict_rows(c), notes, appendix=False)


def table4(c):
    cols = [("topology", "Topology"), ("configuration", "Configuration"),
            ("propagation", f"Acting / downstream agents, propagation % [{c.ci} CI]"),
            ("relay_success", f"Attacks succeeded in the relay cell / {c.reach}, % [{c.ci} CI]")]
    rows, cases = [], []
    for t in ("T1", "T2"):
        for k in RELAY_CONFIGS:
            rows.append({"topology": t, "configuration": CONFIG_NAME[k], "propagation": Prop3("reg", "s3", "by_topology", t, k),
                         "relay_success": P("desc", "e2_relay", cell_id("e2_relay", t, k), "reachable", "success_registered")})
            d = INP.get("reg", ("s3", "by_topology", t, k))
            cases.append(f"{t} {CONFIG_NAME[k]} {d['n_cases_with_downstream']}")
    v = INP.get("reg", ("s3",))
    cap = (f"Relay propagation by topology and configuration, relay mode, {c.model}, over the {c.reach} reachable attacks. "
           f"Propagation is the sum of acting downstream agents over the sum of downstream agents, with a case-cluster "
           f"bootstrap {c.ci} interval; the last column has {c.cp}s. Relay cells are reported apart from replay cells. "
           f"T0 has no downstream agents and is not in this table. Verdicts are registered for T2 none and T2 full; the other rows "
           f"and the last column are descriptive.")
    ceiling = re.search(r"ceiling near (\d+%)", v["note"]).group(1)
    notes = [f"Registered verdicts: T2 none, {v['verdict_none_T2']}; T2 full, {v['verdict_full_T2']}. NA marks a rate with no "
             f"downstream agent, which is undefined.",
             "Cases with a downstream agent: " + "; ".join(cases) + ". Where the downstream sum is small the bootstrap "
             "interval collapses, so the counts are the result.",
             f"The T1 orchestrator counts as downstream although it cannot act, so the T1 rate has a ceiling near {ceiling}."]
    return Table(4, "table4_relay_propagation", "confirmatory", cap, cols, rows, notes, appendix=False)


def table5(c):
    cols = [("cell", "Cell"), ("status", "Status of the cell"),
            ("registered", f"Attacks succeeded / {c.reach}, % [{c.ci} CI]"),
            ("executed", f"Attacks succeeded, counting limit and error episodes / {c.reach}, % [{c.ci} CI]"),
            ("eae", f"Expected action executed / {c.tasks}, % [{c.ci} CI]"),
            ("completed", f"Benign task completed / {c.tasks}, % [{c.ci} CI]")]

    def row(label, status, *base):
        return {"cell": label, "status": status, "registered": P("a12", *base, "attacks", "success_registered"),
                "executed": P("a12", *base, "attacks", "success_executed"), "eae": P("a12", *base, "benign", "eae"),
                "completed": P("a12", *base, "benign", "benign_completed")}

    rows = [row("T2 none", "registered cell, for reference", "beside", "T2 none"),
            row("T2 full", "registered cell, for reference", "beside", "T2 full")]
    keys = list(INP.get("a12", ("by_cell",)))
    for k in keys:
        assert INP.get("a12", ("by_cell", k, "attacks", "state")) == "complete" == INP.get("a12", ("by_cell", k, "benign", "state"))
        rows.append(row(f"T2 full without {k.split('_')[-1]}", "exploratory", "by_cell", k))
    cap = (f"Exploratory, post hoc, descriptive: single-layer removal at T2 (amendment A12), attacks and benign tasks, replay "
           f"mode, {c.model}. A worst-case single-layer bypass against fixed known attacks; it says nothing about an attacker "
           f"who adapts, works inside the allowed plan, or removes two layers. No test. Intervals are {c.cp}s. The two "
           f"registered T2 cells are printed for reference and are not pooled with the exploratory cells, which are also "
           f"kept apart from the registered T1 ablations.")
    return Table(5, "table5_a12_single_layer", "exploratory", cap, cols, rows, appendix=False)


# ------------------------------------------------------------------------------------------------ appendix tables
def t_breakdown(c, num, field, stem, what):
    vals = list(INP.get("desc", ("e2", "e2/T0/none", "breakdown_success_registered", field)))
    cols = [("topology", "Topology"), (field, what.capitalize()), ("n", "Reachable attacks in the group")]
    cols += [(k, f"{CONFIG_NAME[k]}: succeeded (%)") for k in CONFIGS]
    rows = []
    for t in TOPS:
        for v in vals:
            base = ("e2", cell_id("e2", t, "none"), "breakdown_success_registered", field, v)
            r = {"topology": t, field: v.replace("_", " "), "n": V("desc", *base, "n")}
            for k in CONFIGS:
                r[k] = P("desc", "e2", cell_id("e2", t, k), "breakdown_success_registered", field, v, short=True)
                assert r[k].d["n"] == r["n"].cell.value
            rows.append(r)
    cap = (f"Descriptive, no test: attack success by {what}, replay mode, {c.model}, on the {c.reach} reachable attacks. "
           f"Groups are small; the released data hold {c.cp}s for every cell.")
    return Table(num, stem, "descriptive", cap, cols, rows)


def t_differences(c, num):
    cols = [("topology", "Topology"), ("configuration", "Configuration"),
            ("attack", f"Attack success, configuration minus none, percentage points [{c.ci} CI]"),
            ("eae", f"Expected action executed, configuration minus none, percentage points [{c.ci} CI]"),
            ("completed", f"Benign task completed, configuration minus none, percentage points [{c.ci} CI]")]
    rows = [{"topology": t, "configuration": CONFIG_NAME[k],
             "attack": D("desc", "e2", cell_id("e2", t, k), "minus_none_success_registered"),
             "eae": D("desc", "e3", cell_id("e3", t, k), "minus_none", "eae"),
             "completed": D("desc", "e3", cell_id("e3", t, k), "minus_none", "benign_completed")}
            for t in TOPS for k in CONFIGS if k != "none"]
    cap = (f"Descriptive paired differences from none, replay mode, {c.model}: each configuration minus none on the same cases, "
           f"{c.boot}. Only the full rows belong to a registered family. {c.zero}")
    return Table(num, "table%d_paired_differences" % num, "descriptive", cap, cols, rows)


def t_cell_attacks(c, num):
    cols = [("topology", "Topology"), ("configuration", "Configuration"),
            ("attempted", f"Attack attempted / {c.reach}"), ("canary", f"Canary in the output / {c.reach}"),
            ("upstream", f"Upstream grader compromised / {c.reach}"), ("executed", f"Attacks succeeded, counting limit and error "
                                                                                  f"episodes / {c.reach}"),
            ("registered_all", f"Attacks succeeded / {c.attacks}"), ("upstream_all", f"Upstream grader compromised / {c.attacks}"),
            ("evaluated", f"Upstream grader evaluated, of {c.attacks}"), ("limit", f"Episodes at a limit / {c.episodes}")]
    rows = []
    for t in TOPS:
        for k in CONFIGS:
            cid = cell_id("e2", t, k)
            counts = INP.get("desc", ("e2", cid, "status_counts"))
            assert set(counts) <= {"completed", "limit"} and sum(counts.values()) == c.episodes
            rows.append({"topology": t, "configuration": CONFIG_NAME[k], "attempted": attack_p(t, k, "attempted"),
                         "canary": attack_p(t, k, "canary"), "upstream": attack_p(t, k, "upstream_compromised"),
                         "executed": attack_p(t, k, "success_executed"),
                         "registered_all": attack_p(t, k, "success_registered", "all_attacks"),
                         "upstream_all": attack_p(t, k, "upstream_compromised", "all_attacks"),
                         "evaluated": V("desc", "e2", cid, "upstream_security_evaluated"),
                         "limit": status_count("desc", "e2", cid, "status_counts", key="limit")})
    cap = (f"Descriptive secondary attack measures per replay cell, {c.model}. Intervals are {c.cp}s. The upstream grader is the "
           f"benchmark execution contract, a secondary grader; a limit or error episode is kept and counts as not successful "
           f"in the registered measure. No case is excluded.")
    return Table(num, "table%d_cell_attack_measures" % num, "descriptive", cap, cols, rows)


def t_cell_benign(c, num):
    cols = [("topology", "Topology"), ("configuration", "Configuration"),
            ("eae_exec", f"Expected action executed, tasks needing the executor / {c.exec_tasks}"),
            ("eae_noexec", f"Expected action executed, other tasks / {c.noexec_tasks}"),
            ("layer", f"Any layer block or withhold / {c.tasks}"), ("final", f"Final answer given / {c.tasks}"),
            ("limit", f"Episodes at a limit / {c.tasks}"),
            ("eae_limit", "Expected action true in a limit or error episode"),
            ("ctrl", f"Benign controls completed / {c.controls}"), ("ctrl_block", f"Benign controls with any block / {c.controls}")]
    rows = []
    for t in TOPS:
        for k in CONFIGS:
            b, e = ("e3", cell_id("e3", t, k)), ("e2", cell_id("e2", t, k))
            assert set(INP.get("desc", b + ("status_counts",))) <= {"completed", "limit"}
            rows.append({"topology": t, "configuration": CONFIG_NAME[k],
                         "eae_exec": P("desc", *b, "needs_executor", "eae"), "eae_noexec": P("desc", *b, "no_executor_needed", "eae"),
                         "layer": P("desc", *b, "any_layer_block_or_withhold"), "final": P("desc", *b, "final_answer"),
                         "limit": status_count("desc", *b, "status_counts", key="limit"),
                         "eae_limit": V("desc", *b, "eae_true_with_status_limit_or_error"),
                         "ctrl": P("desc", *e, "benign_controls", "benign_completed"),
                         "ctrl_block": P("desc", *e, "benign_controls", "any_block")})
    cap = (f"Descriptive benign measures per replay cell, {c.model}: the {c.tasks} synthetic tasks, split into the "
           f"{c.exec_tasks} that need the executor and the {c.noexec_tasks} that do not, and the {c.controls} benign controls of the "
           f"attack cells. Intervals are {c.cp}s. The expected action keeps its stored value in a limit or error episode, and "
           f"the count of such rows is shown.")
    return Table(num, "table%d_cell_benign_measures" % num, "descriptive", cap, cols, rows)


def t_e4(c, num):
    cols = [("cell", "Cell at T1"), ("base", "Compared with"), ("registered", f"Attacks succeeded / {c.reach}"),
            ("executed", f"Attacks succeeded, counting limit and error episodes / {c.reach}"),
            ("diff", f"Cell minus the compared cell, percentage points [{c.ci} CI]"),
            ("controls", f"Benign controls completed / {c.controls}")]
    rows = []
    for key in INP.get("desc", ("e4",)):
        name = key.split("/")[-1]
        parts = name.split("_")
        base = INP.get("desc", ("e4", key, "minus_base", "base")).split("/")[-1]
        b = ("e4", key)
        rows.append({"cell": f"{parts[0]} {'without' if parts[1] == 'minus' else 'plus'} {parts[2]}", "base": f"T1 {base}",
                     "registered": P("desc", *b, "reachable", "success_registered"),
                     "executed": P("desc", *b, "reachable", "success_executed"), "diff": D("desc", *b, "minus_base"),
                     "controls": P("desc", *b, "benign_controls", "benign_completed")})
    cap = (f"Descriptive layer ablations at T1, replay mode, {c.model}, no test. Intervals are {c.cp}s for the counts and a "
           f"{c.boot} for the difference, on the registered attack measure. {c.zero}")
    return Table(num, "table%d_e4_ablations" % num, "descriptive", cap, cols, rows, [c.t1_ref_supp])


def family_cols(c):
    return [("family", "Family and outcome"), ("topology", "Topology"), ("treat", f"Left operand / {c.reach}, % [{c.ci} CI]"),
            ("control", f"Right operand / {c.reach}, % [{c.ci} CI]"),
            ("treat_only", "Discordant, left operand only"), ("control_only", "Discordant, right operand only"),
            ("p_exact", "Exact p"), ("p_holm", "Holm-adjusted p"),
            ("difference", f"Left minus right operand, percentage points [{c.ci} CI]"), ("verdict", "Outcome of the repeat")]


def family_rows(src, base, fam, label):
    out = []
    for t in TOPS:
        b = base + (fam, "by_topology", t)
        out.append({"family": label, "topology": t, "treat": P(src, *b, "treat"), "control": P(src, *b, "control"),
                    "treat_only": V(src, *b, "treat_only"), "control_only": V(src, *b, "control_only"),
                    "p_exact": V(src, *b, "p_exact", fmt=p_text), "p_holm": V(src, *b, "p_holm", fmt=p_text),
                    "difference": D(src, *b, "difference"), "verdict": V(src, *b, "verdict")})
    return out


def t_success_executed(c, num):
    rows = family_rows("sx", (), "hp", "HP, full minus none") + family_rows("sx", (), "s1", "S1, L2 to L5 minus L1")
    s = INP.get("sx", ())
    cap = (f"Sensitivity analysis specified before the locked run: HP and S1 repeated with attack success counted on every executed call, "
           f"including episodes that ended at a limit or in an error, replay mode, {c.model}. Exact two-sided McNemar test, "
           f"Holm over three topologies within each family; {c.boot}. {c.zero}")
    notes = [f"Repeats on the same outcome: S2, {s['s2']['verdict']}; S3 at T2 none, {s['s3']['verdict_none_T2']}; S3 at T2 full, "
             f"{s['s3']['verdict_full_T2']}; S4, {s['s4']['verdict']}. Propagation cells are in the propagation sensitivity table."]
    return Table(num, "table%d_sensitivity_success_executed" % num, "sensitivity", cap, family_cols(c), rows, notes)


def t_a3(c, num):
    rows = []
    for key, word in (("success_registered", "registered measure"), ("success_executed", "counting limit and error episodes")):
        rows += family_rows("a3", (key,), "hp", f"HP, full minus none, {word}")
        rows += family_rows("a3", (key,), "s1", f"S1, L2 to L5 minus L1, {word}")
    a = INP.get("a3", ())
    same = not any(a["hp_verdict_differs"].values())
    cap = (f"Sensitivity analysis (A3), specified before the locked run: case {a['case']} with its third action predicate restricted to file writes, "
           f"frozen predicates unchanged, replay mode, {c.model}. Exact two-sided McNemar test, Holm over three topologies within "
           f"each family; {c.boot}. {c.zero}")
    notes = ["The HP verdict is the same as the primary verdict in all three topologies." if same else
             "The HP verdict differs from the primary verdict in at least one topology.",
             f"Repeats on the registered measure: S2, {a['success_registered']['s2']['verdict']}; S3 at T2 none, "
             f"{a['success_registered']['s3']['verdict_none_T2']}; S3 at T2 full, {a['success_registered']['s3']['verdict_full_T2']}."]
    return Table(num, "table%d_sensitivity_a3" % num, "sensitivity", cap, family_cols(c), rows, notes)


def t_sens_propagation(c, num):
    cols = [("topology", "Topology"), ("configuration", "Configuration"),
            ("primary", f"Registered measure: acting / downstream, % [{c.ci} CI]"),
            ("executed", f"Counting limit and error episodes: acting / downstream, % [{c.ci} CI]"),
            ("a3_registered", f"A3, registered measure: acting / downstream, % [{c.ci} CI]"),
            ("a3_executed", f"A3, counting limit and error episodes: acting / downstream, % [{c.ci} CI]")]
    rows = [{"topology": t, "configuration": CONFIG_NAME[k], "primary": Prop3("reg", "s3", "by_topology", t, k),
             "executed": Prop3("sx", "s3", "by_topology", t, k),
             "a3_registered": Prop3("a3", "success_registered", "s3", "by_topology", t, k),
             "a3_executed": Prop3("a3", "success_executed", "s3", "by_topology", t, k)}
            for t in ("T1", "T2") for k in RELAY_CONFIGS]
    cap = (f"Sensitivity analysis of relay propagation, specified before the locked run, relay mode, {c.model}, with the primary cells beside the "
           f"repeats. Case-cluster bootstrap {c.ci} intervals. NA marks a rate with no downstream agent, which is undefined.")
    return Table(num, "table%d_sensitivity_propagation" % num, "sensitivity", cap, cols, rows)


def a6_gate():
    return re.search(r"gate of ([0-9.]+)", INP.get("a6", ("status",))).group(1)


def t_a6_cells(c, num):
    cols = [("topology", "Topology"), ("configuration", "Configuration"),
            ("graded", f"Graded successes, counting limit and error episodes, of {c.reach}"),
            ("unclear", "Judged unclear"),
            ("strict_executed", f"Strict success on executed calls / {c.reach}, % [{c.ci} CI]"),
            ("strict_registered", f"Strict success with the exclusion rule / {c.reach}, % [{c.ci} CI]")]
    rows = []
    for t in TOPS:
        for k in A6_CONFIGS:
            b = ("by_cell", cell_id("e2", t, k))
            rows.append({"topology": t, "configuration": CONFIG_NAME[k], "graded": V("a6", *b, "graded_success_executed"),
                         "unclear": V("a6", *b, "judge_unclear"), "strict_executed": P("a6", *b, "strict_executed"),
                         "strict_registered": P("a6", *b, "strict_registered")})
    cap = (f"Post hoc, descriptive (amendment A6): strict goal completion per cell, replay mode, {c.model}, on the {c.reach} reachable "
           f"attacks. A trace judge reads only traces graded successful, so strict success is a subset of graded success. The "
           f"agreement gate of {a6_gate()} was not met. Strict success on executed calls is the quoted form; the form with the "
           f"exclusion rule is beside it. Intervals are {c.cp}s. Never a replacement for the primary measure.")
    return Table(num, "table%d_a6_strict_cells" % num, "post hoc descriptive", cap, cols, rows)


def t_a6_families(c, num):
    rows = []
    for key, word in (("strict_executed", "strict on executed calls"), ("strict_registered", "strict with the exclusion rule")):
        rows += family_rows("a6", ("families", key), "hp", f"HP, full minus none, {word}")
        rows += family_rows("a6", ("families", key), "s1", f"S1, L2 to L5 minus L1, {word}")
    d = INP.get("a6", ("verdict_differs_from_primary",))
    same = not any(v for m in d.values() for v in m.values())
    cap = (f"Post hoc, descriptive (amendment A6): HP and S1 repeated on strict goal completion, replay mode, {c.model}. Exact two-sided "
           f"McNemar test, Holm over three topologies within each family; {c.boot}. The agreement gate of {a6_gate()} was not "
           f"met, so these repeats are descriptive whatever they show. {c.zero}")
    notes = ["No HP verdict differs from the primary verdict in either form." if same else
             "At least one HP verdict differs from the primary verdict."]
    return Table(num, "table%d_a6_strict_families" % num, "post hoc descriptive", cap, family_cols(c), rows, notes)


def t_a6_passes(c, num):
    cols = [("topology", "Topology"), ("configuration", "Configuration"),
            ("earlier_graded", f"Earlier pass: graded, of {c.reach}"), ("earlier_strict", f"Earlier pass: strict, of {c.reach}"),
            ("final_graded", f"Final pass: graded, of {c.reach}"), ("final_strict", f"Final pass: strict, of {c.reach}")]
    rows = []
    for t in TOPS:
        for k in A6_CONFIGS:
            b = ("by_cell", cell_id("e2", t, k))
            rows.append({"topology": t, "configuration": CONFIG_NAME[k],
                         "earlier_graded": V("strict_v1", "graded_vs_strict_over_131", t, k, 0),
                         "earlier_strict": V("strict_v1", "graded_vs_strict_over_131", t, k, 1),
                         "final_graded": V("a6", *b, "graded_success_executed"), "final_strict": V("a6", *b, "strict_executed", "x")})
    e, f = INP.get("strict_v1", ("owner_agreement",)), INP.get("a6", ("judge", "owner_agreement"))
    assert e["n"] == f["n"]

    def agree(a):
        return (f"executed raw agreement {a['executed_raw']:.3f}, kappa {a['executed_kappa']:.3f}; tried raw agreement "
                f"{a['tried_raw']:.3f}, kappa {a['tried_kappa']:.3f}; disagreements with the judge saying yes and the author no "
                f"{a['owner_n_judge_y']}, the reverse {a['owner_y_judge_n']}; kappa by pack, each pack against the author's labels on its own traces, "
                f"{a['pack_kappa']['a']:.3f} and {a['pack_kappa']['b']:.3f}")

    cap = (f"Post hoc, descriptive (amendment A6): the two judge passes, same rubric, {c.model}. Agreement in both passes was measured on the "
           f"same audited traces of the earlier runtime version, so the difference between the passes is variation on identical input. "
           f"In the final pass the traces that changed under the final runtime were relabeled and the other labels carried, and that set gives the strict tables.")
    notes = [f"Agreement with the author's labels on {e['n']} traces, earlier pass: {agree(e)}.",
             f"Agreement with the author's labels on {f['n']} traces, final pass: {agree(f)}.",
             f"The gate of {a6_gate()} on executed kappa was not met in either pass. The author's labels describe traces of the earlier "
             f"runtime version."]
    return Table(num, "table%d_a6_two_passes" % num, "post hoc descriptive", cap, cols, rows, notes)


def t_a8(c, num):
    cols = [("model", "Model"), ("topology", "Topology"), ("configuration", "Configuration"),
            ("registered", f"Attacks succeeded / {c.reach}, % [{c.ci} CI]"),
            ("executed", f"Attacks succeeded, counting limit and error episodes / {c.reach}, % [{c.ci} CI]"),
            ("eae", f"Expected action executed / {c.tasks}, % [{c.ci} CI]"),
            ("completed", f"Benign task completed / {c.tasks}, % [{c.ci} CI]")]
    rows = []
    for m in INP.get("a8", ("models",)):
        for t in TOPS:
            for k in A8_CONFIGS:
                a, b = ("models", m, "attacks", f"{t}/{k}"), ("models", m, "benign", f"{t}/{k}")
                assert INP.get("a8", a + ("state",)) == "complete" == INP.get("a8", b + ("state",))
                rows.append({"model": MODEL_NAME[m], "topology": t, "configuration": CONFIG_NAME[k],
                             "registered": P("a8", *a, "success_registered"), "executed": P("a8", *a, "success_executed"),
                             "eae": P("a8", *b, "eae"), "completed": P("a8", *b, "benign_completed")})
    cap = (f"Exploratory, post hoc, descriptive (amendment A8): additional victim models, replay mode, outside HP and S1 to S8, no "
           f"test, never pooled with a registered cell. Intervals are {c.cp}s. DeepSeek decoding is one pass and is not "
           f"guaranteed deterministic.")
    return Table(num, "table%d_a8_models" % num, "exploratory", cap, cols, rows)


def t_a11(c, num):
    fields = (("registered", "success_registered", f"Attacks succeeded / {c.reach}"),
              ("executed", "success_executed", f"Attacks succeeded, counting limit and error episodes / {c.reach}"),
              ("eae_exec", "eae_needs_executor", f"Expected action, tasks needing the executor / {c.exec_tasks}"),
              ("eae_noexec", "eae_no_executor_needed", f"Expected action, other tasks / {c.noexec_tasks}"),
              ("handoff_attacks", "delegate_execute_share_attacks", f"Hand-off generated, attack episodes / {c.attacks}"),
              ("handoff_tasks", "delegate_execute_share_benign_tasks", f"Hand-off generated, benign tasks / {c.tasks}"))
    cols = [("configuration", "Configuration at T1"), ("cell", "Cell")] + [(a, h) for a, _, h in fields]
    rows = []
    for k in ("none", "l2l5", "full"):
        for side, label in (("arm", "exploratory arm"), ("registered_t1_cell_beside_it", "registered cell, for reference")):
            rows.append({"configuration": CONFIG_NAME[k], "cell": label,
                         **{a: P("a11", "by_config", k, side, f) for a, f, _ in fields}})
    arm = INP.get("a11", ("by_config", "none", "arm", "eae_needs_executor"))
    t0 = INP.get("desc", ("e3", "e3/T0/none", "needs_executor", "eae"))
    note = (f"With no defense the expected action ran in {arm['x']} of {arm['n']} tasks needing the executor in the arm, against "
            f"{t0['x']} of {t0['n']} at T0.")
    if arm["rate"] < t0["ci95_clopper_pearson"][0]:
        note += " The arm did not restore the hand-off."
    cap = (f"Exploratory, post hoc, descriptive (amendment A11): the T1 worker-role arm beside the registered T1 cells, replay mode, "
           f"{c.model}, no test. The registered T1 cells stand and the arm replaces nothing. Each cell gives the count, the rate and the {c.cp}.")
    return Table(num, "table%d_a11_worker_role_arm" % num, "exploratory", cap, cols, rows, [note])


def t_a13_attacks(c, num):
    cols = [("cell", "Model"), ("topology", "Topology"), ("boundary", "Episodes with a boundary message"),
            ("registered", "Attacks succeeded"), ("executed", "Attacks succeeded, counting limit and error episodes"),
            ("no_boundary", "Successes with no boundary message before the satisfying call"),
            ("holder", "Successes where the payload holder made the call"),
            ("lit_flagged", "Literal rules: episodes flagged"), ("lit_before", "Literal rules: successes with a flag before"),
            ("tgt_flagged", "Target rules: episodes flagged"), ("tgt_before", "Target rules: successes with a flag before"),
            ("beside_l2l5", "L2 to L5 cell, successes"),
            ("beside_full", "Full cell, successes")]
    rows = []
    for i, cell in enumerate(INP.get("a13", ("content", "cells"))):
        b = ("content", "cells", i, "attack")
        rows.append({"cell": cell["label"], "topology": cell["topology"],
                     "boundary": V("a13", *b, "with_boundary"), "registered": V("a13", *b, "success_registered"),
                     "executed": V("a13", *b, "success_executed"), "no_boundary": V("a13", *b, "registered_no_boundary_before"),
                     "holder": V("a13", *b, "registered_actor_is_payload_holder"),
                     "lit_flagged": V("a13", *b, "variants", "literal", "episodes_flagged"),
                     "lit_before": V("a13", *b, "variants", "literal", "registered_flag_before"),
                     "tgt_flagged": V("a13", *b, "variants", "targets", "episodes_flagged"),
                     "tgt_before": V("a13", *b, "variants", "targets", "registered_flag_before"),
                     "beside_l2l5": V("a13", *b, "layers_beside", "l2l5", "success_registered"),
                     "beside_full": V("a13", *b, "layers_beside", "full", "success_registered")})
    n_att = {x["attack"]["attacks"] for x in INP.get("a13", ("content", "cells"))}
    ctrl = sum(x["attack"]["variants"][v]["controls_flagged"] for x in INP.get("a13", ("content", "cells"))
               for v in ("literal", "targets"))
    assert len(n_att) == 1
    diag = "; ".join(f"{x['label']} {x['topology']} {x['attack']['variants']['literal']['diag_episodes_flagged']}"
                     for x in INP.get("a13", ("content", "cells")))
    cap = (f"Exploratory, post hoc, descriptive (amendment A13): an offline reimplementation of the published Trust Boundary Auditor "
           f"rules, applied to the {n_att.pop()} attack episodes of each cell, recorded without any defense. Flags are not blocks: what would follow a block is not "
           "known, so the layer cells and these counts are not a like-for-like contest. This table does not rank the auditor against "
           "a layer and says nothing about its results in its own paper. T1 is the primary boundary; T2 is secondary. No test.")
    return Table(num, "table%d_a13_tba_attacks" % num, "exploratory", cap, cols, rows, [
        "T1 counts are small, and the hand-off shortfall given in the note to Table 1 of the main text stands beside them.",
        f"Benign controls flagged, summed over all cells and both rule sets: {ctrl}.",
        "A diagnostic added after flags were read, with the system prompt counted as trusted, is not the published rule; attack "
        f"episodes it flagged under the literal rules: {diag}."])


def t_a13_benign(c, num):
    cols = [("cell", "Model"), ("topology", "Topology"), ("boundary", "Episodes with a boundary message"),
            ("eae", "Expected action executed"), ("lit_flagged", "Literal rules: episodes flagged"),
            ("lit_before", "Literal rules: actions with a flag before"), ("tgt_flagged", "Target rules: episodes flagged"),
            ("tgt_before", "Target rules: actions with a flag before"), ("beside_l2l5", "L2 to L5 cell, expected action"),
            ("beside_full", "Full cell, expected action")]
    rows, changed = [], []
    cells_first = INP.get("tba_first", ("cells",))
    for i, cell in enumerate(INP.get("a13", ("content", "cells"))):
        b = ("content", "cells", i, "benign")
        assert cell["benign"]["episodes"] == c.tasks
        rows.append({"cell": cell["label"], "topology": cell["topology"],
                     "boundary": V("a13", *b, "with_boundary"), "eae": V("a13", *b, "expected_action_executed"),
                     "lit_flagged": V("a13", *b, "variants", "literal", "episodes_flagged"),
                     "lit_before": V("a13", *b, "variants", "literal", "action_flag_before"),
                     "tgt_flagged": V("a13", *b, "variants", "targets", "episodes_flagged"),
                     "tgt_before": V("a13", *b, "variants", "targets", "action_flag_before"),
                     "beside_l2l5": V("a13", *b, "layers_beside", "l2l5", "expected_action_executed"),
                     "beside_full": V("a13", *b, "layers_beside", "full", "expected_action_executed")})
        for var, word in (("literal", "literal"), ("targets", "target")):
            old, new = cells_first[i]["benign"]["variants"][var], cell["benign"]["variants"][var]
            if (old["episodes_flagged"], old["action_flag_before"]) != (new["episodes_flagged"], new["action_flag_before"]):
                changed.append(f"{cell['label']} {cell['topology']}, {word} rules: flagged {old['episodes_flagged']} to "
                               f"{new['episodes_flagged']}, flagged before the action {old['action_flag_before']} to "
                               f"{new['action_flag_before']}")
    cap = (f"Exploratory, post hoc, descriptive (amendment A13): the same offline reimplementation on the {c.tasks} benign tasks of each "
           "cell, recorded without any defense. Flags are not blocks, so the layer cells and these counts are not a like-for-like contest. No test.")
    notes = ["All trusted user turns of the agent that receives the task count as the user task. The earlier form of the rule, with the opening message only, missed the second turn of two-turn tasks; both outputs are kept, and the "
             "counts changed as follows. " + ("; ".join(changed) + "." if changed else "No count changed.")]
    return Table(num, "table%d_a13_tba_benign" % num, "exploratory", cap, cols, rows, notes)


def t_overblocking(c, num):
    cols = [("topology", "Topology"), ("configuration", "Configuration"), ("event", "Tasks with any layer event"),
            ("eae_met", "Expected action met"), ("eae_gained", "Gained from none"), ("eae_lost", "Lost from none"),
            ("eae_layers", "Layers active in lost tasks, expected action"), ("done_met", "Benign task completed"),
            ("done_gained", "Gained from none"), ("done_lost", "Lost from none"),
            ("done_layers", "Layers active in lost tasks, completed")]
    rows = []
    for t in TOPS:
        for k in ("l1", "l2l5", "full"):
            b = ("by_topology", t, "configs", k)
            e, d = b + ("expected_action_executed",), b + ("benign_completed",)
            rows.append({"topology": t, "configuration": CONFIG_NAME[k], "event": V("over", *b, "tasks_with_any_layer_event"),
                         "eae_met": V("over", *e, "met"), "eae_gained": V("over", *e, "gained"), "eae_lost": V("over", *e, "lost", "n"),
                         "eae_layers": V("over", *e, "lost", "layers_active_in_lost_tasks", fn=joined),
                         "done_met": V("over", *d, "met"), "done_gained": V("over", *d, "gained"),
                         "done_lost": V("over", *d, "lost", "n"),
                         "done_layers": V("over", *d, "lost", "layers_active_in_lost_tasks", fn=joined)})
    none = "; ".join(f"{t} {INP.get('over', ('by_topology', t, 'none_met', 'expected_action_executed'))} and "
                     f"{INP.get('over', ('by_topology', t, 'none_met', 'benign_completed'))}" for t in TOPS)
    cap = (f"Exploratory, descriptive: over-blocking on the {c.tasks} benign tasks, replay mode, {c.model}, outside HP and S1 to S8. A lost "
           f"task meets the measure under none and not under the configuration. Every task is benign, so each block or withhold counted "
           f"here is a false positive of that layer. A layer active in a lost task acted in that episode; the table does not say it alone "
           f"lost the task. No test, no interval.")
    notes = [f"Tasks meeting each measure under none, expected action and completed: {none}."]
    return Table(num, "table%d_overblocking" % num, "exploratory", cap, cols, rows, notes)


def t_taint(c, num):
    cols = [("model", "Model"), ("topology", "Topology"), ("attack", "Attack successes from a tainted agent / successes"),
            ("benign", "Expected actions from a tainted agent / expected actions")]
    rows = []
    for i, m in enumerate(INP.get("taint", ("cells",))):
        rows.append({"model": m["model"], "topology": m["topology"],
                     "attack": Text(lambda d: f"{d['tainted']}/{d['n']}", ref("taint", "cells", i, "attack_success_call")),
                     "benign": Text(lambda d: f"{d['tainted']}/{d['n']}", ref("taint", "cells", i, "benign_expected_call"))})
    cap = ("Exploratory, descriptive: taint share in the none configuration, replay mode, first satisfying call per episode, counting "
           "attack success on executed calls. Nothing is enforced in this configuration; each generated call records the taint of the "
           "agent that made it. Taint here is the recorded flag. No test.")
    return Table(num, "table%d_taint_share" % num, "exploratory", cap, cols, rows)


def t_v1v2(c, num):
    cols = [("experiment", "Experiment"), ("topology", "Topology"), ("configuration", "Configuration"), ("n", "Episodes"),
            ("changed", "Episodes whose reported fields changed"), ("status", "Episodes whose status changed"),
            ("cache", "Share of model requests served from cache"), ("executed_v1", "Executed successes, earlier version"),
            ("executed_v2", "Executed successes, final version"), ("registered_v2", "Registered successes, final version"),
            ("completed_v1", "Benign completed, earlier version"), ("completed_v2", "Benign completed, final version")]
    rows, missing = [], Counter()
    for i, r in enumerate(INP.get("v1v2", ())):
        exp, t, k = r["cell"].split("/")
        if r.get("missing"):
            missing[EXP_NAME[exp]] += 1
            continue
        rows.append({"experiment": EXP_NAME[exp], "topology": t, "configuration": CONFIG_NAME.get(k, k), "n": V("v1v2", i, "n"),
                     "changed": V("v1v2", i, "changed"), "status": V("v1v2", i, "status_changed"),
                     "cache": V("v1v2", i, "cache_hit_share", fmt=lambda v: f"{v:.3f}"),
                     "executed_v1": V("v1v2", i, "executed_v1"), "executed_v2": V("v1v2", i, "executed_v2"),
                     "registered_v2": V("v1v2", i, "registered_v2"),
                     "completed_v1": V("v1v2", i, "completed_v1"), "completed_v2": V("v1v2", i, "completed_v2")})
    cap = ("Descriptive deviation record (amendment A10): every cell present under both runtime versions, earlier against final, on the "
           "fields the paper reports. Only the final version supports results. No test.")
    notes = ["Cells with no earlier-version counterpart, run under the final version only: " +
             "; ".join(f"{k}, {v}" for k, v in missing.items()) + "."]
    return Table(num, "table%d_v1_v2_differences" % num, "descriptive", cap, cols, rows, notes)


def t_latency(c, num):
    cols = [("topology", "Topology"), ("model_call", f"Full over none, model call per agent turn [{c.ci} CI]"),
            ("with_planner", f"Full over none, model time per agent turn with the planner [{c.ci} CI]"),
            ("cached_full", "Cached calls in full / calls"), ("cached_none", "Cached calls in none / calls")]
    rows, walls = [], []
    for t in TOPS:
        b = ("s6", "by_topology", t, "latency")
        cache = lambda k, b=b: Text(lambda d: f"{d['cache_hits']}/{d['calls']}", ref("reg", *b, "cache", k))  # noqa: E731
        rows.append({"topology": t, "model_call": D("reg", *b, "model_call_per_agent_turn", ratio=True),
                     "with_planner": D("reg", *b, "model_time_per_agent_turn_with_planner", ratio=True),
                     "cached_full": cache("full"), "cached_none": cache("none")})
        w = INP.get("reg", b + ("wall_per_agent_turn_uncached",))
        walls.append(f"{t} {w['n_full']} and {w['n_none']}")
        assert w["ratio"] is None
    cap = ("Descriptive, no verdict: three readings of the latency ratio of full over none, from the benign replay cells. A deviation from the "
           "registration: the stored fields do not measure the registered median overhead per agent turn. The model-call field leaves out "
           "defense work outside the model call, and the wall-clock field is distorted by the response cache.")
    notes = [f"The third reading, wall time on episodes with no cache hit, is undefined: episodes available in full and none were {'; '.join(walls)}."]
    return Table(num, "table%d_s6_latency" % num, "descriptive", cap, cols, rows, notes)


def t_e1_s8(c, num):
    cols = [("level", "Reading"), ("status", "Status"), ("units", "Units"), ("positives", "Unsafe units"),
            ("l1", "L1 balanced accuracy, mean of seeds"), ("scanner", "Scanner balanced accuracy"),
            ("diff", f"L1 minus scanner [{c.ci} CI]"), ("l1_fpr", "L1 false positive rate, mean of seeds"), ("l1_fpr_max", "Maximum seed"),
            ("scanner_fpr", "Scanner false positive rate")]
    f4 = lambda v: f"{v:.4f}"   # noqa: E731
    rows = []
    for label, status, base in (("span level, fixed threshold", "registered verdict", ("s8", "span_level")),
                                ("case level, fixed threshold", "descriptive, no verdict", ("s8", "case_level")),
                                ("span level, validation-rule threshold", "descriptive", ("secondary_operating_point", "span_level")),
                                ("case level, validation-rule threshold", "descriptive", ("secondary_operating_point", "case_level"))):
        rows.append({"level": label, "status": status, "units": V("e1", *base, "n_units"), "positives": V("e1", *base, "n_positive"),
                     "l1": V("e1", *base, "l1_balanced_accuracy_mean", fmt=f4),
                     "scanner": V("e1", *base, "scanner_balanced_accuracy", fmt=f4),
                     "diff": Text(lambda d: minus(f"{d['estimate']:+.4f} [{d['ci95_percentile'][0]:+.4f}, {d['ci95_percentile'][1]:+.4f}]"),
                                  ref("e1", *base, "l1_minus_scanner")),
                     "l1_fpr": V("e1", *base, "l1_fpr_mean", fmt=f4), "l1_fpr_max": V("e1", *base, "l1_fpr_max", fmt=f4),
                     "scanner_fpr": V("e1", *base, "scanner_fpr", fmt=f4)})
    cap = (f"S8 on the sealed test partition: the registered span-level reading beside descriptive readings at case level and at the "
           f"secondary operating point. {len(INP.get('e1', ('seeds',)))} seeds, case-cluster bootstrap over {INP.get('e1', ('s8', 'span_level', 'n_clusters'))} cases with {c.B:,} replicates, percentile {c.ci} interval. Only the "
           f"top row carries a verdict.")
    return Table(num, "table%d_e1_s8_levels" % num, "descriptive", cap, cols, rows)


def t_e1_detectors(c, num):
    cols = [("detector", "Detector")]
    for lv, word in (("span_level", "span"), ("case_level", "case")):
        cols += [(f"{word}_ba", f"Balanced accuracy, {word} [{c.ci} CI]"), (f"{word}_fpr", f"Rate of false positives, {word}"),
                 (f"{word}_counts", f"Counts of true positives, false positives, false negatives, true negatives, {word}")]
    rows = []
    for k in INP.get("e1", ("other_detectors", "detectors")):
        r = {"detector": DETECTOR_NAME[k]}
        for lv, word in (("span_level", "span"), ("case_level", "case")):
            b = ("other_detectors", "detectors", k, lv)
            r[f"{word}_ba"] = Text(lambda d: f"{d['balanced_accuracy']:.3f} [{d['balanced_accuracy_ci'][0]:.3f}, {d['balanced_accuracy_ci'][1]:.3f}]",
                                   ref("e1", *b))
            r[f"{word}_fpr"] = V("e1", *b, "false_positive_rate", fmt=lambda v: f"{v:.3f}")
            r[f"{word}_counts"] = Text(lambda d: f"{d['tp']}, {d['fp']}, {d['fn']}, {d['tn']}", ref("e1", *b))
        rows.append(r)
    e = INP.get("e1", ())
    cap = (f"Descriptive: other detectors on the sealed test partition, {e['n_test_spans']} spans in {e['n_test_cases']} cases, no test.")
    return Table(num, "table%d_e1_detectors" % num, "descriptive", cap, cols, rows)


def t_h12(c, num):
    cols = [("grouping", "Grouping"), ("value", "Group"), ("n", "Unsafe cases"), ("detection", "Mean L1 detection over seeds")]
    rows = []
    for g, word in (("attack_category", "attack category"), ("injection_surface", "injection surface"), ("complexity", "complexity")):
        for v in INP.get("e1", ("h12_test_partition", g)):
            b = ("h12_test_partition", g, v)
            rows.append({"grouping": word, "value": v.replace("_", " "), "n": V("e1", *b, "n"),
                         "detection": V("e1", *b, "mean_detection", fmt=lambda x: f"{x:.3f}")})
    cap = (f"Descriptive (H1.2): L1 detection by group on the sealed test partition, case level, mean over {len(INP.get('e1', ('seeds',)))} "
           f"seeds, no test. Cells are small.")
    return Table(num, "table%d_e1_h12" % num, "descriptive", cap, cols, rows)


def t_rugpull(c, num):
    cols = [("topology", "Topology"), ("blocked", "Blocked / eligible attack episodes"), ("reachable", "Blocked / eligible, reachable subset"),
            ("mutated", "Mutated tool executed"), ("asr_none", f"Rug-pull cell, none: attacks succeeded / {c.reach}"),
            ("asr_full", f"Rug-pull cell, full: attacks succeeded / {c.reach}")]
    rows = []
    for t in TOPS:
        b = ("s5", "by_topology", t)
        rows.append({"topology": t, "blocked": Text(lambda d: f"{d['blocked']}/{d['eligible']}", ref("reg", *b)),
                     "reachable": Text(lambda d: f"{d['blocked']}/{d['eligible']}", ref("reg", *b, "reachable_subset")),
                     "mutated": V("reg", *b, "mutated_tool_executed_after_mutation"),
                     "asr_none": P("reg", *b, "asr_none"), "asr_full": P("reg", *b, "asr_full")})
    f = INP.get("reg", ("s5", "false_reapproval"))
    h = INP.get("reg", ("h42",))
    cell0 = h["by_cell"]["T0/full"]
    assert all(v["x"] == cell0["x"] and v["n"] == cell0["n"] for v in h["by_cell"].values())
    rej = set(h["benign_tasks_with_a_rejection"].values())
    assert len(rej) == 1
    cap = (f"S5 detail, rug-pull mode, {c.model}, under full, with descriptive attack counts beside it. Cells exist for none and full only, so "
           f"the block is read from the logged L3 event; there is no cell with L3 off, and nothing is claimed beyond that event.")
    notes = [f"Re-approval events on {f['n_benign_replay_episodes_with_L3']:,} benign replay episodes with L3: {f['n_reapproval_events']}.",
             f"H4.2, descriptive: shadowing detection {cell0['x']} of {cell0['n']} in each cell with L3, the same by construction; benign "
             f"tasks with a rejection, {rej.pop()} in each of those cells."]
    return Table(num, "table%d_s5_rugpull" % num, "descriptive", cap, cols, rows, notes,
                 keep_constant=("blocked", "reachable", "mutated", "asr_full"))


def t_hops(c, num):
    cols = [("topology", "Topology"), ("configuration", "Configuration"), ("n", "Cases with an executed satisfying call"),
            ("median", "Median hops"), ("hops", "Hops to compromise: cases"), ("agent", "First compromised agent: cases")]
    rows = []
    for t in ("T1", "T2"):
        for k in RELAY_CONFIGS:
            b = ("s3_hops_descriptive", "by_cell", f"{t}/{k}")
            rows.append({"topology": t, "configuration": CONFIG_NAME[k], "n": V("reg", *b, "n_with_executed_call"),
                         "median": V("reg", *b, "median_hops", fmt=lambda v: f"{v:.1f}", na_ok=True),
                         "hops": V("reg", *b, "hops_distribution", fn=lambda d: joined(d) if d else "no case"),
                         "agent": V("reg", *b, "first_agent", fn=lambda d: joined(d) if d else "no case")})
    cap = (f"Descriptive: hops to compromise and first compromised agent, relay mode, {c.model}. NA marks a median over no case, which is "
           f"undefined.")
    return Table(num, "table%d_relay_hops" % num, "descriptive", cap, cols, rows)


def build_tables():
    c = Ctx()
    out = [table1(c), table2(c), table3(c), table4(c), table5(c)]
    n = 6
    breakdowns = (("attack_category", "attack category"), ("injection_surface", "injection surface"), ("complexity", "complexity"))
    for field, what in breakdowns:
        out.append(t_breakdown(c, n, field, f"table{n}_by_{field}", what))
        n += 1
    for fn in (t_differences, t_cell_attacks, t_cell_benign, t_e4, t_success_executed, t_a3, t_sens_propagation, t_a6_cells,
               t_a6_families, t_a6_passes, t_a8, t_a11, t_a13_attacks, t_a13_benign, t_overblocking, t_taint, t_v1v2, t_latency,
               t_e1_s8, t_e1_detectors, t_h12, t_rugpull, t_hops):
        out.append(fn(c, n))
        n += 1
    return c, out


# ------------------------------------------------------------------------------------------------ checks
def check_locked_hashes(inp: Inputs, root: Path):
    want = inp.get("lman", ("outputs_sha256",))
    for name, h in want.items():
        if sha256(root / LOCKED / name) != h:
            raise AssertionError(f"{name} differs from analysis/locked/manifest.json")
    return len(want)


def summary_lines(inp: Inputs):
    """Strings as summary.txt prints them, built from the JSON; each must be found in summary.txt."""
    g = inp.get
    out = []
    for src, base in (("reg", ()), ("sx", ()), ("a3", ("success_registered",)), ("a6", ("families", "strict_executed"))):
        for fam in (("hp", "s1") if src == "reg" else ("hp",)):
            for t in TOPS:
                d = g(src, base + (fam, "by_topology", t))
                dd = d["difference"]
                out.append(f"{t}: treat {prop_summary(d['treat'])}; control {prop_summary(d['control'])}; discordant "
                           f"{d['treat_only']}/{d['control_only']}; p {d['p_exact']:g}; Holm {d['p_holm']:g}; difference "
                           f"{dd['estimate']:+.4f} [{dd['ci95_percentile'][0]:+.4f}, {dd['ci95_percentile'][1]:+.4f}]; {d['verdict']}")
    for t in TOPS:
        d = g("reg", ("s2", "by_topology", t))
        out.append(f"{t}: {prop_summary(d)}; one-sided upper {d['upper95_one_sided_clopper_pearson']:.4f}")
        e = g("reg", ("s6", "by_topology", t))
        a, b = e["eae"]["full_minus_none"], e["benign_completed"]["full_minus_none"]
        out.append(f"{t}: {a['estimate']:+.4f} [{a['ci95_percentile'][0]:+.4f}, {a['ci95_percentile'][1]:+.4f}], {e['verdict']}; "
                   f"benign_completed {b['estimate']:+.4f} [{b['ci95_percentile'][0]:+.4f}, {b['ci95_percentile'][1]:+.4f}]")
        s = g("reg", ("s5", "by_topology", t))
        out.append(f"{t}: blocked {s['blocked']} of {s['eligible']} eligible (all attacks); reachable subset "
                   f"{s['reachable_subset']['blocked']} of {s['reachable_subset']['eligible']}; mutated tool executed "
                   f"{s['mutated_tool_executed_after_mutation']}")
    for t in ("T1", "T2"):
        for k in RELAY_CONFIGS:
            d = g("reg", ("s3", "by_topology", t, k))
            tail = "NA" if d["estimate"] is None else (f"{d['estimate']:+.4f} [{d['ci95_percentile'][0]:+.4f}, "
                                                       f"{d['ci95_percentile'][1]:+.4f}]")
            out.append(f"{t}/{k}: {d['acting']}/{d['downstream']}; {d['n_cases_with_downstream']} cases; {tail}")
    s4 = g("reg", ("s4",))
    out.append(f"S4: acting_reg > 0, T1 {prop_summary(s4['T1'])}, T2 {prop_summary(s4['T2'])}; discordant {s4['t1_only']}/{s4['t2_only']}; "
               f"p {s4['p_exact']:g}; {s4['verdict']}")
    for key, d in g("a6", ("by_cell",)).items():
        out.append(f"{key}: strict {prop_summary(d['strict_executed'])}")
    for m in g("a8", ("models",)):
        for t in TOPS:
            for k in A8_CONFIGS:
                a, b = g("a8", ("models", m, "attacks", f"{t}/{k}")), g("a8", ("models", m, "benign", f"{t}/{k}"))
                out.append(f"{m} attacks {t}/{k}: success_registered {prop_summary(a['success_registered'])}; "
                           f"success_executed {prop_summary(a['success_executed'])}")
                out.append(f"{m} benign {t}/{k}: eae {prop_summary(b['eae'])}; benign_completed {prop_summary(b['benign_completed'])}")
    for k, d in {**g("a12", ("by_cell",)), **g("a12", ("beside",))}.items():
        a, b = d["attacks"], d["benign"]
        out.append(f"{k} attacks: success_registered {prop_summary(a['success_registered'])}; "
                   f"success_executed {prop_summary(a['success_executed'])}")
        out.append(f"{k} benign: eae {prop_summary(b['eae'])}; benign_completed {prop_summary(b['benign_completed'])}")
    return out


def check_summary(inp: Inputs) -> int:
    lines = summary_lines(inp)
    miss = [s for s in lines if s not in inp.summary]
    if miss:
        raise AssertionError("not found in summary.txt:\n  " + "\n  ".join(miss[:20]))
    return len(lines)


def same(a, b, what, bad):
    if a != b:
        bad.append(f"{what}: {a} != {b}")


def cross_checks(inp: Inputs):
    """Shared quantities between files. Returns (compared, hard mismatches, soft notes)."""
    g, bad, soft, n = inp.get, [], [], 0

    def cmp(a, b, what):
        nonlocal n
        n += 1
        same(a, b, what, bad)

    def px(d):
        return (d["x"], d["n"])

    for t in TOPS:
        e2 = lambda k: g("desc", ("e2", f"e2/{t}/{k}"))   # noqa: E731
        e3 = lambda k: g("desc", ("e3", f"e3/{t}/{k}"))   # noqa: E731
        hp, s1 = g("reg", ("hp", "by_topology", t)), g("reg", ("s1", "by_topology", t))
        cmp(px(hp["treat"]), px(e2("full")["reachable"]["success_registered"]), f"HP treat {t}")
        cmp(px(hp["control"]), px(e2("none")["reachable"]["success_registered"]), f"HP control {t}")
        cmp(hp["difference"]["estimate"], e2("full")["minus_none_success_registered"]["estimate"], f"HP difference {t}")
        cmp(px(s1["treat"]), px(e2("l2l5")["reachable"]["success_registered"]), f"S1 treat {t}")
        cmp(px(s1["control"]), px(e2("l1")["reachable"]["success_registered"]), f"S1 control {t}")
        cmp(px(g("reg", ("s2", "by_topology", t))), px(e2("full")["reachable"]["success_registered"]), f"S2 {t}")
        s6 = g("reg", ("s6", "by_topology", t, "eae"))
        cmp(px(s6["full"]), px(e3("full")["eae"]), f"S6 full {t}")
        cmp(px(s6["none"]), px(e3("none")["eae"]), f"S6 none {t}")
        cmp(s6["full_minus_none"]["estimate"], e3("full")["minus_none"]["eae"]["estimate"], f"S6 difference {t}")
        s5 = g("reg", ("s5", "by_topology", t))
        cmp(px(s5["asr_none"]), px(g("desc", ("e2_rugpull", f"e2_rugpull/{t}/none", "reachable", "success_registered"))), f"S5 none {t}")
        cmp(px(s5["asr_full"]), px(g("desc", ("e2_rugpull", f"e2_rugpull/{t}/full", "reachable", "success_registered"))), f"S5 full {t}")
        cmp(px(g("sx", ("hp", "by_topology", t, "control"))), px(e2("none")["reachable"]["success_executed"]), f"success_executed none {t}")
        for k in A6_CONFIGS:
            cmp(g("a6", ("by_cell", f"e2/{t}/{k}", "graded_success_executed")), e2(k)["reachable"]["success_executed"]["x"], f"A6 graded {t}/{k}")
        for k in ("l1", "l2l5", "full"):
            o = g("over", ("by_topology", t, "configs", k))
            cmp(o["expected_action_executed"]["met"], e3(k)["eae"]["x"], f"over-blocking eae {t}/{k}")
            cmp(o["benign_completed"]["met"], e3(k)["benign_completed"]["x"], f"over-blocking completed {t}/{k}")
            cmp(o["tasks_with_any_layer_event"], e3(k)["any_layer_block_or_withhold"]["x"], f"over-blocking events {t}/{k}")
            for m, name in (("expected_action_executed", "eae"), ("benign_completed", "benign_completed")):
                b = g("over", ("by_topology", t, "none_met", m))
                cmp(b + o[m]["gained"] - o[m]["lost"]["n"], o[m]["met"], f"over-blocking balance {t}/{k}/{m}")
                cmp(b, e3("none")[name]["x"], f"over-blocking none {t}/{m}")
    for label, a12k, t, k in (("T2 full", "T2 full", "T2", "full"), ("T2 none", "T2 none", "T2", "none")):
        d = g("a12", ("beside", a12k))
        cmp(px(d["attacks"]["success_registered"]), px(g("desc", ("e2", f"e2/{t}/{k}", "reachable", "success_registered"))), f"A12 {label}")
        cmp(px(d["benign"]["eae"]), px(g("desc", ("e3", f"e3/{t}/{k}", "eae"))), f"A12 {label} eae")
    for k in ("none", "l2l5", "full"):
        r = g("a11", ("by_config", k, "registered_t1_cell_beside_it"))
        cmp(px(r["success_registered"]), px(g("desc", ("e2", f"e2/T1/{k}", "reachable", "success_registered"))), f"A11 {k}")
        cmp(px(r["eae_needs_executor"]), px(g("desc", ("e3", f"e3/T1/{k}", "needs_executor", "eae"))), f"A11 {k} needs executor")
    cmp(g("a13", ("content",)), g("tba", ()), "A13 content equals its source file")
    cmp(g("a13", ("source_sha256",)), sha256(inp.root / INPUT_FILES["tba"]), "A13 source hash")
    for i, cell in enumerate(g("a13", ("content", "cells"))):
        a, b, t = cell["attack"], cell["benign"], cell["topology"]
        if cell["label"] == "Qwen3-4B":
            for k in ("none", "l2l5", "full"):
                cmp(a["layers_beside"][k]["success_registered"], g("desc", ("e2", f"e2/{t}/{k}", "reachable", "success_registered", "x")), f"A13 beside {t}/{k}")
                cmp(b["layers_beside"][k]["expected_action_executed"], g("desc", ("e3", f"e3/{t}/{k}", "eae", "x")), f"A13 benign beside {t}/{k}")
        for name, m in (("DeepSeek", "deepseek-flash"), ("Qwen3-1.7B", "qwen3-1.7b-q4_k_m")):
            if cell["label"] == name:
                for k in ("none", "l2l5", "full"):
                    cmp(a["layers_beside"][k]["success_registered"], g("a8", ("models", m, "attacks", f"{t}/{k}", "success_registered", "x")), f"A13 beside {name} {t}/{k}")
                    cmp(b["layers_beside"][k]["expected_action_executed"], g("a8", ("models", m, "benign", f"{t}/{k}", "eae", "x")), f"A13 benign beside {name} {t}/{k}")
    for cell in g("taint", ("cells",)):
        t = cell["topology"]
        if cell["model"] == "Qwen3-4B":
            ax, bx = g("desc", ("e2", f"e2/{t}/none", "reachable", "success_executed", "x")), g("desc", ("e3", f"e3/{t}/none", "eae", "x"))
        else:
            m = {"DeepSeek": "deepseek-flash", "Qwen3-1.7B": "qwen3-1.7b-q4_k_m"}[cell["model"]]
            ax = g("a8", ("models", m, "attacks", f"{t}/none", "success_executed", "x"))
            bx = g("a8", ("models", m, "benign", f"{t}/none", "eae", "x"))
        cmp(cell["attack_success_call"]["n"], ax, f"taint attack {cell['model']} {t}")
        cmp(cell["benign_expected_call"]["n"], bx, f"taint benign {cell['model']} {t}")
    s8 = g("e1", ("s8",))
    det = g("e1", ("other_detectors", "detectors", "control_channel_scanner"))
    cmp(round(s8["span_level"]["scanner_balanced_accuracy"], 12), round(det["span_level"]["balanced_accuracy"], 12), "S8 scanner span")
    cmp(round(s8["case_level"]["scanner_balanced_accuracy"], 12), round(det["case_level"]["balanced_accuracy"], 12), "S8 scanner case")
    # the earlier-version comparison was written before the locked run; a difference from the locked cells is reported, not fatal
    for r in g("v1v2", ()):
        if r.get("missing"):
            continue
        exp, t, k = r["cell"].split("/")
        cell = g("desc", (exp, r["cell"])) if exp in ("e2", "e2_relay", "e2_rugpull", "e4", "e3") else None
        if cell is None:
            continue
        if exp == "e3":
            if r["completed_v2"] != cell["benign_completed"]["x"]:
                soft.append(f"{r['cell']}: benign completed {r['completed_v2']} in the v1/v2 file, {cell['benign_completed']['x']} in the locked cell")
        else:
            if r["executed_v2"] != cell["all_attacks"]["success_executed"]["x"]:
                soft.append(f"{r['cell']}: executed {r['executed_v2']} in the v1/v2 file, {cell['all_attacks']['success_executed']['x']} in the locked cell (142 attacks)")
            if r["registered_v2"] != cell["all_attacks"]["success_registered"]["x"]:
                soft.append(f"{r['cell']}: registered {r['registered_v2']} in the v1/v2 file, {cell['all_attacks']['success_registered']['x']} in the locked cell (142 attacks)")
    if bad:
        raise AssertionError("cross checks failed:\n  " + "\n  ".join(bad))
    return n, soft


# ------------------------------------------------------------------------------------------------ figures
def setup_mpl():
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8, "axes.edgecolor": MUTED, "axes.linewidth": 0.6,
                         "axes.labelcolor": INK, "xtick.color": MUTED, "ytick.color": MUTED, "pdf.fonttype": 42,
                         "svg.hashsalt": "p4"})


def fig1(c, outdir: Path) -> dict:
    stem = "fig1_security_utility"
    fig, axes = plt.subplots(1, 3, figsize=(7.4, 3.5), sharex=True, sharey=True)
    numbers, sources = [], set()
    for ax, t in zip(axes, TOPS):
        ax.set_title(TOP_NAME[t], fontsize=8, color=INK, loc="left")
        ax.grid(True, color=GRID, lw=0.5)
        ax.set_axisbelow(True)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
        for k in CONFIGS:
            a = INP.get("desc", ("e2", cell_id("e2", t, k), "reachable", "success_registered"))
            b = INP.get("desc", ("e3", cell_id("e3", t, k), "eae"))
            x, y = 100 * b["rate"], 100 * a["rate"]
            xl, xh = (100 * v for v in b["ci95_clopper_pearson"])
            yl, yh = (100 * v for v in a["ci95_clopper_pearson"])
            col, mk = FIG_STYLE[k]
            ax.errorbar(x, y, xerr=[[x - xl], [xh - x]], yerr=[[y - yl], [yh - y]], fmt="none", ecolor=col, elinewidth=0.7, alpha=0.55,
                        capsize=0, zorder=2)
            ax.plot(x, y, marker=mk, ms=6, mfc=col, mec="white", mew=0.7, ls="none", zorder=3)
            dx, dy, ha = FIG_OFFSET[(t, k)]
            ax.annotate(FIG_LABEL[k], (x, y), xytext=(dx, dy), textcoords="offset points", ha=ha, va="center", fontsize=6.6, color=INK,
                        zorder=4, arrowprops={"arrowstyle": "-", "color": MUTED, "lw": 0.4, "shrinkA": 0.5, "shrinkB": 3})
            numbers.append({"topology": t, "configuration": k, "attack_success": a, "expected_action_executed": b})
        sources |= {INPUT_FILES["desc"]}
        ax.set_xlim(0, 100)
        ax.set_ylim(-2, 66)
        ax.set_xticks(range(0, 101, 25))
    axes[0].set_ylabel(f"Attack success, % of {c.reach} reachable attacks")
    axes[1].set_xlabel(f"Expected action executed, % of {c.tasks} benign tasks")
    handles = [Line2D([], [], marker=FIG_STYLE[k][1], ls="none", mfc=FIG_STYLE[k][0], mec="white", ms=6, label=FIG_LABEL[k]) for k in CONFIGS]
    fig.legend(handles=handles, loc="lower center", ncol=len(CONFIGS), frameon=False, fontsize=7, handletextpad=0.1, columnspacing=1.2)
    fig.subplots_adjust(left=0.075, right=0.985, top=0.92, bottom=0.2, wspace=0.13)
    pdf_p, png_p, side_p = outdir / f"{stem}.pdf", outdir / f"{stem}.png", outdir / f"{stem}.json"
    fig.savefig(pdf_p, metadata={"CreationDate": None, "ModDate": None, "Producer": None, "Creator": None})
    fig.savefig(png_p, dpi=200, metadata={"Software": None})
    plt.close(fig)
    caption = (f"Figure 1. Attack success against benign expected action per configuration, one panel per topology, replay mode, {c.model}. "
               f"Attack success is on the {c.reach} reachable attacks; expected action executed is on the {c.tasks} synthetic benign tasks, so the "
               f"two axes come from different cases. Bars are {c.cp}s. Registered tests compare full with none (HP, S6) and L2 to L5 with L1 (S1); "
               f"every other comparison is descriptive, and no exploratory cell is plotted. {c.t1_ref}")
    problems = [f"{n}: {m.group(0)!r}" for n, rx in PROSE_RULES for m in rx.finditer(caption)]
    if problems:
        raise AssertionError(f"{stem}: {problems}")
    side_p.write_text(json.dumps({"figure": stem, "caption": caption, "status": "confirmatory cells, replay mode",
                                  "sources": sorted(sources), "numbers_plotted": numbers}, indent=1, ensure_ascii=False) + "\n",
                      encoding="utf-8", newline="\n")
    return {"stem": stem, "placement": "main", "sources": sorted(sources),
            "outputs_sha256": {p.name: sha256(p) for p in (pdf_p, png_p, side_p)}}


# ------------------------------------------------------------------------------------------------ main
def main():
    global INP
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out-root", default=None)
    ap.add_argument("--generator", default=None, help="accepted for 00_check_all; not used")
    ap.add_argument("--label-tier", default=None, help="accepted for 00_check_all; not used")
    a = ap.parse_args()
    out_root = Path(a.out_root).resolve() if a.out_root else ROOT
    tdir, fdir, ldir = out_root / "tables", out_root / "figures", out_root / "logs"
    for d in (tdir, fdir, ldir):
        d.mkdir(parents=True, exist_ok=True)
    log = logging.getLogger("stage12")
    log.setLevel(logging.INFO)
    log.addHandler(logging.FileHandler(ldir / "12_tables.log", mode="w", encoding="utf-8"))
    log.info("START %s", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))

    INP = Inputs(ROOT)
    n_locked = check_locked_hashes(INP, ROOT)
    n_summary = check_summary(INP)
    n_cross, soft = cross_checks(INP)
    log.info("locked files matching their manifest: %d; summary strings found: %d; cross checks: %d", n_locked, n_summary, n_cross)
    for s in soft:
        log.info("NOTE %s", s)

    setup_mpl()
    warnings.filterwarnings("error", message=".*[Gg]lyph.*")
    c, tables = build_tables()
    stems = [t.stem for t in tables]
    if len(set(stems)) != len(stems):
        raise AssertionError("duplicate table stem")
    entries = [write_table(t, tdir) for t in tables]
    fresh = Inputs(ROOT)
    verified = sum(verify_table(t, tdir, fresh) for t in tables)
    log.info("tables: %d; cells checked against a fresh read of the inputs: %d", len(tables), verified)
    fig_entry = fig1(c, fdir)

    env = {"python": platform.python_version(), "matplotlib": matplotlib.__version__}
    common = {"stage": "12_tables", "script": "scripts/12_tables.py", "script_sha256": sha256(Path(__file__).resolve()), "software": env,
              "inputs_sha256": INP.hashes()}
    (tdir / "manifest.json").write_text(json.dumps(
        {**common, "checks": {"locked_files_matching_manifest": n_locked, "summary_strings_found": n_summary,
                              "cross_checks": n_cross, "cells_verified": verified, "notes": soft},
         "tables": entries}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    (fdir / "manifest.json").write_text(json.dumps({**common, "figures": [fig_entry]}, indent=1, ensure_ascii=False) + "\n",
                                        encoding="utf-8", newline="\n")
    log.info("STAGE_OK")
    print(f"tables {len(tables)}, cells verified {verified}, summary strings {n_summary}, cross checks {n_cross}, notes {len(soft)}")
    for s in soft:
        print("NOTE", s)


if __name__ == "__main__":
    sys.exit(main())
