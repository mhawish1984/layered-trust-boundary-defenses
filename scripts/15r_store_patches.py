"""IJIES revision: caption and note edits to locked tables, applied to manuscript_ijies/tables_figures_store.md after
14a (14a rebuilds the store from tables/, whose files are shared with the other versions and stay unchanged).
Each edit must match exactly the expected number of times, or the script exits 2. New text carries the {.rev} mark.
Run from paper4/ after 14a:  python -I -X utf8 scripts/15r_store_patches.py
"""
from __future__ import annotations

import sys
from pathlib import Path

STORE = Path(__file__).resolve().parents[1] / "manuscript_ijies" / "tables_figures_store.md"

EDITS = [  # (old, new, expected count)
    ("- S3 at T2 with full had no downstream agent, so the rate is undefined and the row reads not evaluable.",
     "- S3 at T2 with full had no downstream agent, so the rate is undefined and the row reads not evaluable.\n"
     "- [S4 compares the orchestrator with the mesh as registered; the hand-off shortfall and the definitional ceiling "
     "at T1 (Section 4.5) mean the verdict is not evidence about the orchestrator architecture.]{.rev}", 1),
    ("| Utility drop from none to full at most 5 percentage points (expected action executed) |",
     "| [Drop in benign task completion from none to full at most 5 percentage points (read as expected action "
     "executed; ruling of 2026-11-05, before the freeze)]{.rev} |", 4),
    ("- S6 was registered as benign task completion, read here as expected-action execution; the stricter reading fails "
     "by more.",
     "- [S6 was registered as a drop in benign task completion. Its primary reading, expected-action execution, was "
     "fixed by a ruling of 2026-11-05, before the registration freeze, and the registration text did not restate it. "
     "S6 also fails under the stricter reading (Supplementary Table 28).]{.rev}", 1),
    ("Expected action executed is the registered utility measure; benign task completed is the stricter measure.",
     "[Expected action executed is the registered utility endpoint as operationalized before the registration freeze "
     "(ruling of 2026-11-05, not restated in the registration text); benign task completed is the stricter reading, "
     "and S6 fails under both (Supplementary Table 28).]{.rev}", 1),
]

text = STORE.read_text(encoding="utf-8")
for old, new, n in EDITS:
    if new in text:
        continue                      # already applied
    c = text.count(old)
    if c != n:
        sys.exit(f"store patch: expected {n} match(es), found {c}: {old[:70]}")
    text = text.replace(old, new)
STORE.write_text(text, encoding="utf-8")
print(f"store patches applied: {len(EDITS)}")
