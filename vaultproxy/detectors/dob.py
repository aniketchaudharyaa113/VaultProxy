"""Contextual Date of Birth (DOB) detector with calendar validation."""

from __future__ import annotations

import datetime
import re

from vaultproxy.detectors import Span

_MONTH_MAP: dict[str, int] = {
    "jan": 1, "january": 1,
    "feb": 2, "february": 2,
    "mar": 3, "march": 3,
    "apr": 4, "april": 4,
    "may": 5,
    "jun": 6, "june": 6,
    "jul": 7, "july": 7,
    "aug": 8, "august": 8,
    "sep": 9, "sept": 9, "september": 9,
    "oct": 10, "october": 10,
    "nov": 11, "november": 11,
    "dec": 12, "december": 12,
}

_MONTH_NAMES = (
    r"Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
    r"Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?"
)

_DOB_CTX = (
    r"(?:d\.?o\.?b\.?|date[ \t]+of[ \t]+birth|birth[ \t]*date|born)"
    r"(?:[ \t]+(?:is|was|on))?[ \t]*[:=]?[ \t]*"
)

_DOB_ISO_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9]){_DOB_CTX}(?P<date>(?P<y>(?:19|20)\d{{2}})[/\-.](?P<m>\d{{1,2}})[/\-.](?P<d>\d{{1,2}}))(?![\d])"
)
_DOB_NUM_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9]){_DOB_CTX}(?P<date>(?P<a>\d{{1,2}})[/\-.](?P<b>\d{{1,2}})[/\-.](?P<y>(?:19|20)\d{{2}}))(?![\d])"
)
_DOB_MDY_TEXT_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9]){_DOB_CTX}(?P<date>(?P<mon>{_MONTH_NAMES})[ \t]+(?P<d>\d{{1,2}}),?[ \t]+(?P<y>(?:19|20)\d{{2}}))(?![\d])"
)
_DOB_DMY_TEXT_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9]){_DOB_CTX}(?P<date>(?P<d>\d{{1,2}})[ \t]+(?P<mon>{_MONTH_NAMES}),?[ \t]+(?P<y>(?:19|20)\d{{2}}))(?![\d])"
)


def _is_valid_birth_date(year: int, month: int, day: int) -> bool:
    max_year = max(datetime.date.today().year, 2026)
    if not (1900 <= year <= max_year):
        return False
    try:
        datetime.date(year, month, day)
        return True
    except ValueError:
        return False


def detect_dob(text: str) -> list[Span]:
    """Detect dates of birth preceded by an explicit DOB / birth-date / born cue."""
    low = text.lower()
    if not any(cue in low for cue in ("dob", "d.o.b", "birth", "born")):
        return []
    spans: list[Span] = []

    for m in _DOB_ISO_RE.finditer(text):
        if _is_valid_birth_date(int(m.group("y")), int(m.group("m")), int(m.group("d"))):
            spans.append(Span(m.start("date"), m.end("date"), "DOB", "rule", 0.95))

    for m in _DOB_NUM_RE.finditer(text):
        a, b, y = int(m.group("a")), int(m.group("b")), int(m.group("y"))
        if _is_valid_birth_date(y, b, a) or _is_valid_birth_date(y, a, b):
            spans.append(Span(m.start("date"), m.end("date"), "DOB", "rule", 0.95))

    for m in _DOB_MDY_TEXT_RE.finditer(text):
        mon = _MONTH_MAP.get(m.group("mon").lower())
        if mon and _is_valid_birth_date(int(m.group("y")), mon, int(m.group("d"))):
            spans.append(Span(m.start("date"), m.end("date"), "DOB", "rule", 0.95))

    for m in _DOB_DMY_TEXT_RE.finditer(text):
        mon = _MONTH_MAP.get(m.group("mon").lower())
        if mon and _is_valid_birth_date(int(m.group("y")), mon, int(m.group("d"))):
            spans.append(Span(m.start("date"), m.end("date"), "DOB", "rule", 0.95))

    return spans
