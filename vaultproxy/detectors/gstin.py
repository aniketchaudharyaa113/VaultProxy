"""Indian GSTIN (Goods and Services Tax Identification Number) detector."""

from __future__ import annotations

import re

from vaultproxy.detectors import Span

_GSTIN_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_VALID_STATE_CODES = {
    *(f"{i:02d}" for i in range(1, 39)),
    "97",
    "99",
}

# 2-digit state code + 10-char PAN + entity number [1-9A-Z] + 'Z' + mod-36 check char
GSTIN_REGEX = re.compile(
    r"\b\d{2}[A-Z]{3}[PCHFABLJGT][A-Z]\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b",
    re.IGNORECASE,
)


def compute_gstin_checksum(prefix14: str) -> str:
    """Compute the official mod-36 GSTIN check character for the first 14 chars."""
    upper = prefix14.upper()
    if len(upper) != 14:
        raise ValueError("GSTIN prefix must be exactly 14 characters.")
    total = 0
    for i, ch in enumerate(upper):
        val = _GSTIN_CHARSET.index(ch)
        factor = 2 if i % 2 == 1 else 1
        product = val * factor
        total += (product // 36) + (product % 36)
    return _GSTIN_CHARSET[(36 - (total % 36)) % 36]


def validate_gstin(value: str) -> bool:
    """Validate GSTIN layout, Indian state/UT code, and mod-36 check character."""
    upper = value.upper()
    if len(upper) != 15:
        return False
    if upper[:2] not in _VALID_STATE_CODES:
        return False
    if upper[13] != "Z":
        return False
    if not all(ch in _GSTIN_CHARSET for ch in upper):
        return False
    return compute_gstin_checksum(upper[:14]) == upper[14]


def detect_gstin(text: str) -> list[Span]:
    """Detect Indian GSTIN identifiers with strict state code and checksum checks."""
    spans: list[Span] = []
    for match in GSTIN_REGEX.finditer(text):
        raw = match.group(0)
        if validate_gstin(raw):
            spans.append(
                Span(
                    start=match.start(),
                    end=match.end(),
                    type="GSTIN",
                    source="rule",
                    score=1.0,
                )
            )
    return spans
