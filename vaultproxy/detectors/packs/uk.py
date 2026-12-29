"""United Kingdom (``uk``) locale detector pack.

Official references:
- NINO (National Insurance Number): HMRC / GOV.UK format specification
  https://www.gov.uk/hmrc-internal-manuals/national-insurance-manual/nim39110
  Two prefix letters (excluding D,F,I,Q,U,V; O in position 2; pairs BG,GB,KN,NK,NT,TN,ZZ),
  six digits, suffix A, B, C, or D.
- NHS Number: NHS Data Model and Dictionary (10 digits, modulus-11 weights 10..2)
  https://www.datadictionary.nhs.uk/attributes/nhs_number.html
"""

from __future__ import annotations

import re

from vaultproxy.detectors import Span
from vaultproxy.detectors.base import DetectorSpec, has_context_word

_UK_NINO_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z][ ]?\d{2}[ ]?\d{2}[ ]?\d{2}[ ]?[A-D])(?![A-Za-z0-9])",
    re.IGNORECASE,
)
_FORBIDDEN_NINO_PREFIXES = frozenset({"BG", "GB", "KN", "NK", "NT", "TN", "ZZ"})


def validate_uk_nino(raw: str) -> bool:
    """Validate HMRC NINO structure and forbidden prefixes (no checksum exists)."""
    compact = raw.replace(" ", "").upper()
    if len(compact) != 9:
        return False
    if compact[:2] in _FORBIDDEN_NINO_PREFIXES:
        return False
    if compact[0] in "DFIQUV" or compact[1] in "DFIOQUV":
        return False
    return compact[2:8].isdigit() and compact[8] in "ABCD"


_UK_NHS_RE = re.compile(
    r"(?<!\d)(\d{3}([ -]?)\d{3}\2\d{4})(?!\d)"
)


def validate_uk_nhs(raw: str) -> bool:
    """Validate 10-digit UK NHS Number using NHS modulus-11 check digit."""
    digits = re.sub(r"\D", "", raw)
    if len(digits) != 10 or len(set(digits)) == 1:
        return False
    total = sum((ord(digits[i]) - 48) * (10 - i) for i in range(9))
    rem = total % 11
    check = 11 - rem
    if check == 11:
        check = 0
    if check == 10:
        return False
    return check == (ord(digits[9]) - 48)


_UK_NHS_CTX = ("nhs", "health", "patient", "medical", "clinic", "hospital", "gp")


def detect_uk_nhs(text: str) -> list[Span]:
    """Detect UK NHS numbers; require context words for unspaced 10-digit runs."""
    spans: list[Span] = []
    for match in _UK_NHS_RE.finditer(text):
        raw = match.group(1)
        start, end = match.start(1), match.end(1)
        if not validate_uk_nhs(raw):
            continue
        is_formatted = (" " in raw) or ("-" in raw)
        if not is_formatted and not has_context_word(text, start, end, _UK_NHS_CTX, (40, 24)):
            continue
        spans.append(Span(start=start, end=end, type="UK_NHS", source="rule", score=0.95))
    return spans


UK_DETECTORS: tuple[DetectorSpec, ...] = (
    DetectorSpec(
        name="UK_NINO",
        locale="uk",
        regex=_UK_NINO_RE,
        validator=validate_uk_nino,
        confidence=0.98,
    ),
    DetectorSpec(
        name="UK_NHS",
        locale="uk",
        regex=_UK_NHS_RE,
        validator=validate_uk_nhs,
        detect_fn=detect_uk_nhs,
        confidence=0.95,
    ),
)
