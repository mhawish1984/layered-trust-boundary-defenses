"""Arabic text normalization (copied unchanged in behaviour from paper1/src/textnorm.py).

Shared by intake, BM25 analysis, and automatic labels.

Every transform is documented here because the manifest cites this module.
The authoritative text is never modified in place; callers store ``text`` and
``text_norm`` side by side.
"""
from __future__ import annotations

import re
import unicodedata

TATWEEL = "ـ"
# Arabic diacritics (harakat), superscript alef, and the Quranic marks that occur in Wikipedia text
_DIACRITICS = re.compile(r"[ؐ-ًؚ-ٰٟۖ-ۭ]")
_ALEF_VARIANTS = str.maketrans({"آ": "ا", "أ": "ا", "إ": "ا", "ٱ": "ا"})
_LETTER_FOLD = str.maketrans({"ى": "ي", "ة": "ه"})  # alef maqsura -> ya, ta marbuta -> ha
_DIGITS = str.maketrans({**{chr(0x660 + i): str(i) for i in range(10)}, **{chr(0x6F0 + i): str(i) for i in range(10)}})
_PUNCT = re.compile(r"[،؛؟٪-٭۔!-/:-@\[-`{-~«»‐-‧‰-⁞]")
_WS = re.compile(r"\s+")
_TOKEN = re.compile(r"[\w]+", re.UNICODE)

STEPS = [
    "unicode NFC",
    "digit folding (Arabic-Indic and Extended Arabic-Indic to ASCII)",
    "tatweel removal",
    "diacritic removal (U+0610-061A, U+064B-065F, U+0670, U+06D6-06ED)",
    "alef folding (آ أ إ ٱ -> ا)",
    "alef maqsura -> ya, ta marbuta -> ha",
    "punctuation removal",
    "whitespace collapse and strip",
]


def nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text)


def light_norm(text: str) -> str:
    """NFC + whitespace collapse only. Used for duplicate detection of raw passages."""
    return _WS.sub(" ", nfc(text)).strip()


def search_norm(text: str) -> str:
    """Full search normalization (all STEPS). Used for BM25, dedup keys, and label matching."""
    t = nfc(text)
    t = t.translate(_DIGITS)
    t = t.replace(TATWEEL, "")
    t = _DIACRITICS.sub("", t)
    t = t.translate(_ALEF_VARIANTS)
    t = t.translate(_LETTER_FOLD)
    t = _PUNCT.sub(" ", t)
    t = _WS.sub(" ", t).strip()
    return t


def tokenize(text: str) -> list[str]:
    """Deterministic tokenizer over search-normalized text: maximal runs of word characters."""
    return _TOKEN.findall(search_norm(text))


def strip_definite_article(token: str) -> str:
    return token[2:] if token.startswith("ال") and len(token) > 3 else token


def answer_aliases(answer: str) -> set[str]:
    """Aliases of a reference answer used by the automatic correctness label."""
    base = search_norm(answer)
    toks = base.split()
    out = {base}
    if toks:
        out.add(" ".join(strip_definite_article(t) for t in toks))
    out.add(base.replace(" ", ""))
    return {a for a in out if a}


def token_f1(pred: str, ref: str) -> float:
    p, r = tokenize(pred), tokenize(ref)
    if not p or not r:
        return float(p == r)
    from collections import Counter

    common = sum((Counter(p) & Counter(r)).values())
    if common == 0:
        return 0.0
    prec, rec = common / len(p), common / len(r)
    return 2 * prec * rec / (prec + rec)
