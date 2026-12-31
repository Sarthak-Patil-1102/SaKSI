"""Smart Change Check: is a correction a real typo, a legal transfer, or a swap disguised as a typo?

Built from explainable rules + spelling similarity (no machine learning, works offline).
It ADVISES and asks for more proof; the result is written into the log with the change,
so the decision itself becomes evidence. It never silently approves or deletes anything.
"""
from __future__ import annotations

import difflib
import re
import unicodedata

IDENTITY_FIELDS = {"owner", "student", "applicant", "holder", "awarded_to"}
PROTECTED_FIELDS = {"survey_no", "university", "degree", "year", "cgpa_x100", "licence_type", "amount_lakh"}
TYPO_WORDS = re.compile(r"typo|clerical|spelling|section\s*155|s\.?\s*155|kalam\s*155", re.I)


def _norm(name: str) -> str:
    s = unicodedata.normalize("NFKD", str(name)).lower()
    s = re.sub(r"[^a-z\u0900-\u097f]", "", s)
    return re.sub(r"(.)\1+", r"\1", s)            # "Paatil" -> "patil"


def similarity(a: str, b: str) -> float:
    na, nb = _norm(a), _norm(b)
    if not na or not nb:
        return 0.0
    if sorted(str(a).lower().split()) == sorted(str(b).lower().split()):
        return 1.0                                  # same words, different order
    return difflib.SequenceMatcher(None, na, nb).ratio()


# Real names that are one or two letters apart. Spelling similarity alone would call these typos.
KNOWN_NAMES = set("""asha usha isha nisha ravi rani ramesh suresh naresh mahesh ganesh dinesh rajesh sanjay sanjana
vijay ajay vikas vikram sunita sunil anita anil amita amit kavita savita lalita rohit mohit rahul rohan sohan mohan
pooja puja meera neera sita gita rita patil patel pawar jadhav yadav shinde more mane kale kadam
आशा उषा निशा सुनीता अनिता सुनील अनिल रमेश सुरेश गणेश महेश पाटील पटेल पवार जाधव यादव""".split())
SAME_NAME = [{"pooja", "puja"}]


def different_person(a: str, b: str) -> bool:
    """True when a word was swapped for another real name, or its first letter changed."""
    wa, wb = str(a).lower().split(), str(b).lower().split()
    if sorted(wa) == sorted(wb):
        return False
    if len(wa) != len(wb):
        return False                                    # initials or a middle name added: similarity decides
    for x, y in zip(wa, wb):
        x, y = unicodedata.normalize("NFC", x), unicodedata.normalize("NFC", y)
        if x == y or {x, y} in SAME_NAME:
            continue
        if x[0] != y[0] or (x in KNOWN_NAMES and y in KNOWN_NAMES):
            return True
    return False


REQUIRED = {"LOW": [], "MEDIUM": ["deed_no", "owner_otp"],
            "HIGH": ["deed_no", "owner_otp", "second_officer"]}


def check(old: dict, new: dict, reason: str, approvals: dict | None = None) -> dict:
    approvals = approvals or {}
    claimed_typo = bool(TYPO_WORDS.search(reason or ""))
    reasons, risk, category = [], "LOW", "update"

    def bump(level):
        nonlocal risk
        order = ["LOW", "MEDIUM", "HIGH"]
        if order.index(level) > order.index(risk):
            risk = level

    changed = sorted(k for k in set(old) | set(new) if old.get(k) != new.get(k))
    for f in changed:
        if f in IDENTITY_FIELDS:
            sim = similarity(old.get(f, ""), new.get(f, ""))
            if sim >= 0.8 and not different_person(old.get(f, ""), new.get(f, "")):
                category = "typo"
                reasons.append(f"'{f}' changed slightly (similarity {sim:.2f}): looks like a spelling fix")
            elif claimed_typo:
                category = "swap"
                bump("HIGH")
                reasons.append(f"'{f}' replaced by a different name (similarity {sim:.2f}) "
                               f"but filed as a typo/clerical fix")
            else:
                category = "transfer"
                bump("MEDIUM")
                reasons.append(f"'{f}' changed to a different person (similarity {sim:.2f}): ownership transfer")
        elif f in PROTECTED_FIELDS:
            bump("HIGH")
            reasons.append(f"protected field '{f}' changed")
        elif f == "area_are":
            o, n = old.get(f) or 0, new.get(f) or 0
            pct = abs(n - o) / o * 100 if o else 100
            if pct > 10:
                bump("HIGH" if claimed_typo else "MEDIUM")
                reasons.append(f"area changed by {pct:.0f}%")
            else:
                reasons.append(f"area changed by {pct:.0f}% (small)")
        else:
            reasons.append(f"'{f}' changed")

    missing = [r for r in REQUIRED[risk] if not approvals.get(r)]
    allowed = not missing
    expl = "; ".join(reasons) or "no field changed"
    if missing:
        expl += f". Needs: {', '.join(missing)}"
    return {"risk": risk, "category": category, "changed_fields": changed, "claimed_typo": claimed_typo,
            "reasons": reasons, "required": REQUIRED[risk], "missing": missing,
            "allowed": allowed, "explanation": expl}
