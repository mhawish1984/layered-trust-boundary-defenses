"""IJIES round 2 (second review, 2026-12-03): the owner-approved wording of manuscript_ijies/round2/WORDING_SHEET.md,
applied to the section files. Step 1 removes the round-1 red marks ([text]{.rev} -> text); step 2 applies each approved
edit, marked [..]{.rev}, which is the round-2 red. Each edit must match exactly once, or the script stops and writes
nothing. Backup of the inputs: manuscript_ijies/_pre_round2_backup/.
Run from paper4/:  python -I -X utf8 scripts/15r8_round2_text.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

M = Path(__file__).resolve().parents[1] / "manuscript_ijies"
SECTIONS = [f"{n}" for n in ("00_front_matter.md", "01_introduction.md", "02_related_work.md", "03_methods.md",
                             "04_results.md", "05_diagnostics.md", "06_discussion.md", "07_limitations.md",
                             "08_conclusion.md", "09_statements.md", "10_references.md")]
REV = re.compile(r"\[((?:[^\[\]]|\[[^\[\]]*\])*)\]\{\.rev\}")      # same pattern as 14k (one nesting level)

R = lambda t: f"[{t}]{{.rev}}"

EDITS = {  # file -> [(old, new)], old as it reads after the round-1 marks are removed
    "01_introduction.md": [(
        "A blinded validation sample of the attacker predicates indicates overcounting among predicate positives, of a "
        "size that depends on the rater, and cannot usefully bound misses among negatives. The action-level counts "
        "therefore more likely overstate than understate goal-level success (Section 4.9).",
        R("A blinded validation sample of the attacker predicates found false positives among predicate positives, at a "
          "rate that depends on the rater. Its bounds on attacks the predicates missed are too wide to show whether the "
          "action-level counts overstate or understate goal-level success, so we treat them as action-level measures "
          "only (Section 4.9).")),
    ],
    "03_methods.md": [(
        "from the fifteen cells that have a strict judge reading.",
        "from the fifteen cells that have a strict judge reading. " + R(
            "Before the draw we set aside the {{num:rv4_excl_n}} episodes of these cells whose cell and case had been in "
            "the first author's earlier audit of {{num:rv4_audit_pairs}} traces: {{num:rv4_excl_p}} predicate positives, "
            "{{num:rv4_excl_na}} active and {{num:rv4_excl_nq}} quiet negatives. The sampling frame is therefore "
            "{{num:rv4_pop_p}} positives, {{num:rv4_pop_na}} active and {{num:rv4_pop_nq}} quiet negatives, "
            "{{num:rv4_frame_n}} of the {{num:rv4_census_episodes}} episodes; the {{num:rv4_all_p}} positives of Table 6 "
            "include the five set aside. The inclusion-weighted estimates and their bounds refer to this frame; the "
            "goal-level sensitivity estimates apply the sampled rates to all positives and negatives of the undefended "
            "cells. Every non-empty stratum was sampled; three cells (T0 and T1 with the full stack, T1 with L1 alone) "
            "had no predicate positive.")),
    ],
    "04_results.md": [
        ("HP holds at T1, since the stack still removed every success that did occur,",
         "HP holds at T1, since the stack still removed every " + R("predicate") + " success that did occur,"),
        ("give {{num:rv4_owner_over_est}} of the {{num:rv4_pop_p}} predicate positives in the sampled cells, with "
         "conservative bounds [{{num:rv4_owner_over_lo}}, {{num:rv4_owner_over_hi}}].",
         "give {{num:rv4_owner_over_est}} of the {{num:rv4_pop_p}} predicate positives in the " + R("sampling frame")
         + ", with conservative bounds [{{num:rv4_owner_over_lo}}, {{num:rv4_owner_over_hi}}]. " + R(
             "The frame leaves out the {{num:rv4_excl_n}} episodes of the earlier audit (Section 3.5); counted at both "
             "extremes, they would raise the upper bound on overcounting by five, to {{num:rv4_owner_over_hi_all}} of "
             "{{num:rv4_all_p}} under the first author's ratings and {{num:rv4_judge_over_hi_all}} under the judge's, "
             "and the upper bounds on misses by three active and thirteen quiet negatives.")),
        ("The sample indicates overcounting among positives, of rater-dependent size, so the action-level counts more "
         "likely overstate than understate goal-level success. The reduction under the full stack does not rest on this "
         "reading: the defended counts are at or near zero under every reading, and the comparison also holds on the "
         "judge-confirmed counts (Supplementary Tables 16 and 17).",
         R("The sample shows false positives among the predicate positives, at a rate that depends on the rater. It does "
           "not bound the rate of false negatives, and without that bound the direction of the net bias in the "
           "action-level counts is unknown. The four goal-level estimates above take their miss rates from six "
           "undefended negatives and carry the same limit. The near-zero defended rates are rates on the measured "
           "endpoints: under the full stack, {{num:hp_T0_full_x}}, {{num:hp_T1_full_x}} and {{num:hp_T2_full_x}} of "
           "{{num:n_reachable}} attacks satisfied the predicate under the registered rule at T0, T1 and T2, and the "
           "comparison with no defense also holds on executed calls (Supplementary Table 13) and on the judge-confirmed "
           "counts (Supplementary Tables 16 and 17). Each of these three counts is a subset of the predicate positives, "
           "so an attack that no predicate detects appears in none of them, and they are not goal-level rates.")),
    ],
    "05_diagnostics.md": [
        ("L1 removed every success ({{num:e4_plus_L1_asr_x}}",
         "L1 removed every " + R("predicate") + " success ({{num:e4_plus_L1_asr_x}}"),
    ],
    "06_discussion.md": [
        ("the full stack reaches {{num:hp_T0_full_pct}} to {{num:hp_T2_full_pct}} attack success",
         "the full stack reaches {{num:hp_T0_full_pct}} to {{num:hp_T2_full_pct}} " + R("action-level") + " attack success"),
        ("the gap between the first and the third is the measure of how loose an action-level rate is here:",
         "the gap between the first and the third is " + R("the judge's count of actions short of the goal that an "
                                                           "action-level rate includes here, not a count of attacks it misses") + ":"),
        ("The blinded validation sample, which does cover negatives, indicates overcounting among the positives, of a "
         "size that depends on the rater:",
         "The blinded validation sample, which does cover negatives, " + R("shows false positives among the positives, at "
                                                                          "a rate that depends on the rater") + ":"),
        ("The action-level counts therefore more likely overstate than understate goal-level success.",
         R("The sample therefore gives evidence of false positives and leaves the false-negative rate open, so the net "
           "direction of the bias in the action-level counts is not established.")),
    ],
    "07_limitations.md": [
        ("and the near-zero rates of the full stack, the detector alone and the deterministic layers are no evidence",
         "and the near-zero rates of the full stack, the detector alone and the deterministic layers, " + R(
             "which are rates on the measured endpoints,") + " are no evidence"),
        ("**The grader is liberal and the strict judge is uncalibrated.**",
         R("**The grader counts actions short of the goal, its misses are not bounded, and the strict judge is "
           "uncalibrated.**")),
        ("the bound for the quiet negatives is at most {{num:rv4_owner_miss_nq_hi}} of {{num:rv4_pop_nq}} episodes.",
         "the bound for the quiet negatives " + R("in the sampling frame") + " is at most {{num:rv4_owner_miss_nq_hi}} of "
         "{{num:rv4_pop_nq}} episodes."),
        ("The sample thus indicates overcounting of rater-dependent size, and the frozen action-level counts more likely "
         "overstate than understate goal-level success.",
         R("The sample thus shows false positives at a rate that depends on the rater and leaves the false-negative rate "
           "unresolved. The net bias of the frozen action-level counts has no established direction, and the near-zero "
           "defended rates hold for the measured endpoints only.")),
    ],
    "08_conclusion.md": [(
        "A blinded validation sample, also post-review, indicates overcounting among predicate positives, of "
        "rater-dependent size, without usefully bounding misses, so the action-level attack counts more likely overstate "
        "than understate goal-level success.",
        R("A blinded validation sample, also post-review, found false positives among predicate positives at a rate that "
          "depends on the rater, but could not usefully bound missed attacks. The direction of the net bias in the "
          "action-level counts is therefore open, and the near-zero defended rates are rates on the measured endpoints, "
          "not goal-level rates.")),
    ],
    "09_statements.md": [
        ("Supplementary Tables 1 to 35, in the repository named under Data Availability,",
         "Supplementary Tables 1 to 35, " + R("in the repository and the data deposit named under Data Availability,")),
        ("The reproducibility package is publicly available at https://github.com/mhawish1984/layered-trust-boundary-defenses "
         "(Zenodo DOI 10.5281/zenodo.24252943). It holds the evaluation runtime and defense code at the final and earlier "
         "runtime versions, with conformance tests; the registration and dated amendments; the split, fold and threshold "
         "settings; the task and predicate manifests; the frozen predicates; the case-level outputs with terminal and block "
         "reasons; the episode traces with the request cache; the fine-tuned detector weights; the supplementary tables; "
         "and a command that rebuilds the main tables from case-level records.",
         R("The code and study record are publicly available at "
           "https://github.com/mhawish1984/layered-trust-boundary-defenses. The repository holds the evaluation runtime and "
           "defense code at the final runtime version, which produced every episode behind the reported rates, with its "
           "conformance tests; the corrections made to the earlier runtime version, by specification section (that "
           "version was corrected in place, and its code was not kept as a separate release); the registration and dated "
           "amendments; the split, fold and threshold settings; the task and predicate manifests; the frozen predicates; "
           "the case-level outputs with terminal and block reasons; the supplementary tables; and a command that rebuilds "
           "the main tables from case-level records. The data deposit, https://doi.org/10.5281/zenodo.24252942, holds the "
           "episode traces of both runtime versions, the request cache, the fine-tuned detector weights and the "
           "supplementary tables.")),
    ],
}


def strip_rev(text: str) -> str:
    prev = None
    while prev != text:
        prev, text = text, REV.sub(lambda m: m.group(1), text)
    return text


out = {}
for name in SECTIONS:
    text = (M / name).read_text(encoding="utf-8")
    if "round-2 applied" in text:
        sys.exit(f"{name}: already applied")
    text = strip_rev(text)
    if "{.rev}" in text:
        sys.exit(f"{name}: a round-1 mark is left after stripping")
    for old, new in EDITS.get(name, []):
        c = text.count(old)
        if c != 1:
            sys.exit(f"{name}: expected 1 match, found {c}: {old[:80]}")
        text = text.replace(old, new)
    out[name] = text
for name, text in out.items():
    (M / name).write_text(text, encoding="utf-8")
n = sum(len(v) for v in EDITS.values())
print(f"round-1 marks removed in {len(SECTIONS)} sections; {n} round-2 edits applied")
